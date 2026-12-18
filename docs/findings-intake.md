# Findings intake

Inputs: no issue tracker export and no analyzer report were given. The
findings come from a manual review of OneWifi develop at f456b39 and of
rdk-wifi-hal develop at 049d6ff (H-n), and from the runs of this suite. Status comes from runs, not from reading.

| ID | Component | CWE | Status | Fix | Tests |
|---|---|---|---|---|---|
| F-1 | source/stats/wifi_monitor.c `ie_parse_rsn()` | CWE-191, CWE-125 | confirmed, fixed on aob/rsn-ie-short | ca0664d | rsn/short_ie, rsn/short_ie_open |
| F-2 | source/core/wifi_ctrl.c `get_gas_init_frame_evt_params()` | CWE-125 | confirmed, fixed on aob/public-action-len | 05d8da7 | action/gas_init |
| F-3 | he_bus `set_bus_object_payload_data()`, `convert_he_bus_raw_data_to_buffer()` | CWE-131, CWE-787, CWE-125 | confirmed at every start of an ASan build, fixed on aob/he-bus-lengths | 76ef95f | deployment/dut_up san=asan |
| F-4 | source/utils/collection.c `hash_map_get_next()`, walks of `radio->interface_map` in the HAL | CWE-362 | crash seen once in 7 starts; race confirmed with TSan, fixed on aob/hash-map-itr | c8725e3 | race/vap_cycles san=tsan, deployment/dut_up |
| F-5 | he_bus `convert_buffer_to_raw_data()`, `convert_buffer_to_bus_data_object()` | CWE-125, CWE-130 | confirmed from a local unprivileged process, fixed on aob/he-bus-lengths | 1ec96f2, 29316c7 | bus/value_len |
| F-6 | he_bus `ipc_unix_broadcast_server_start()` and `get_client_broadcast_fd()` | CWE-362, CWE-416 | TSan report, fixed on aob/he-bus-map | ea3adf5 | race/bus_clients |
| H-1 | rdk-wifi-hal src/wifi_hal_nl80211.c `nl80211_connect_sta()` | CWE-131, CWE-787 | confirmed from an AP in radio range, fixed on rdk-wifi-hal branch aob/sta-bss-size | 781783e | sta/backhaul_ies |
| H-3 | rdk-wifi-hal src/wifi_hal_nl80211.c `parse_ies()` | CWE-125, CWE-193 | confirmed from an AP in radio range, fixed on local rdk-wifi-hal branch aob/scan-ie-bounds | 8b2636e | sta/scan_ies, sta/scan_ies_upstream |
| H-4 | rdk-wifi-hal src/wifi_hal_nl80211.c `parse_eht_oper()` | CWE-125 | read past the element, not seen: the byte is inside the netlink message; fixed on aob/scan-ie-bounds | 8b2636e | sta/scan_ies elems=eht_short |
| H-8 | rdk-wifi-hal platform/banana-pi/platform.c, platform/raspberry-pi/platform_pi.c `MAX_KEYPASSPHRASE_LEN` | CWE-787, CWE-193 | confirmed at every start of a node, fixed on rdk-wifi-hal branch aob/keypassphrase-len | e61ed68 | sta/node_start |
| H-9 | rdk-wifi-hal src/wifi_hal_nl80211.c `wifi_drv_set_operstate()`, src/wifi_hal_hostapd.c `wpa_sm_eapol_send()` | CWE-456, CWE-755 | seen in the lab: EAPOL frames sent on file descriptor 0 after a failed registration (D-20); not fixed | | sta/backhaul_connect (trace) |

## F-1 RSN element shorter than its version

`ie_parse_rsn()` reads the 2-byte version and computes `left = len - 2` in
an unsigned int. An element of 0 or 1 byte makes `left` wrap to about 4G,
every later length check passes, and the cipher and AKM counts of the
station move `pos` forward in 4-byte steps. The frame lies in
`assoc_dev_data_t` (6260 bytes) on the stack of the HAL thread
`nl_recv_func`, at offset 4157.

Path: association request, `process_frame_mgmt()` (rdk-wifi-hal),
`device_associated()`, `parse_assoc_ies()`, `ie_parse_rsn()`. hostapd
validates only the last RSN element of the request and none on an open
VAP, so a short element followed by a valid one reaches the parser on a
WPA3 VAP, and any short element on an open VAP.

Observed on the vuln build (this suite, wpa_supplicant 2.11 station):

| Case | Plain | ASan |
|---|---|---|
| len1 | version read past the element | same |
| len0_near | AKM and capabilities read past the element (`rsn_capabilities[0x18ac]` from the next element) | same |
| len0_edge (count 480) | parsed, no crash | stack-buffer-overflow READ of 1 byte in `WPA_GET_LE16` from `ie_parse_rsn` (wifi_monitor.c:4763) |
| len0_far (count 43000) | SIGSEGV, OneWifi ends with 139 | parsed, no report: the reads land in memory ASan does not poison |

The fixed build rejects every short case ("RSN IE is too short") and keeps
the station associated. Variant hunt: `parse_assoc_ies()` handles only the
RSN element, and OneWifi has no other `len - <header>` computation on an
element length (`git grep` for `WPA_GET_LE16`, `left = len`, `len - 2`
over source/). The other element parsers sit in rdk-wifi-hal and hostap,
outside this suite.

## F-2 GAS Initial Request read past the frame

`get_gas_init_frame_evt_params()` reads the dialog token and the
advertisement protocol element before it checks the frame length. With
an element length below 2 it reads `adv_proto_id`, and below 8 the vendor
tuple length and OUI, past the element and past the frame.

Path: public action frame from any station in range, before
authentication, `process_frame_mgmt()`, `mgmt_wifi_frame_recv()`
(wifi_ctrl.c:1324), `get_action_frame_evt_params()` (1438),
`get_gas_init_frame_evt_params()` (1360).

Observed on the vuln build:

| Case | Body | Plain | ASan |
|---|---|---|---|
| gas_empty | `04 0a` | "advertisement proto element id:0 length:0", then rejected | heap-buffer-overflow READ of 1 byte in `get_gas_init_frame_evt_params` |
| gas_token | `04 0a 01` | same | same |
| gas_adv0 | ANQP element of length 0 | accepted as an ANQP request of length 0 | same, no report: the read stays in the buffer |
| gas_dpp6 | vendor element of length 6, 282 bytes after | accepted as a DPP request of 282 bytes | same, no report: the read stays in the buffer |

The fixed build drops all four and still answers a valid ANQP request.
The category-only frame (25 bytes) is dropped by the kernel (D-13).

## F-3 he_bus buffer sizes at start

At every start OneWifi sets a boolean over its own bus
(`captive_portal_check()` → `bus_set()` → `he_bus_set_data()`).
`set_bus_object_payload_data()` sizes the message with `raw_data_len`,
and a scalar value carries 0 there. `convert_he_bus_raw_data_to_buffer()`
still writes the value, so the write ends 1 byte past the buffer, and
`send()` reads that byte too. The ASan build reports a heap-buffer-overflow
WRITE in `convert_he_bus_raw_data_to_buffer()` and a READ in
`ipc_unix_send_data_and_wait_for_res()`. A float is copied with the size
of a double. The fix sizes a scalar by its type and copies a float by its
own size. Verified: dut_up san=asan fails on the upstream build with the
two reports and passes on the fixed one.

## F-4 Race on the iterator of a hash map

One plain vuln start of seven ended with SIGSEGV at address 8 in the main
thread, right after the HAL brought the VAP up again for the new
configuration. The faulting instruction is `mov 0x8(%rax),%rdx` in
`hash_map_get_next()` (collection.c:293): it reloads `map->itr` after the
NULL check and reads `itr->next`. The iterator lives in the map, one for
all walks.

race/vap_cycles sets the VAP 80 times in a row. In the first runs the
plain and ASan builds did not crash in it: the window is a few
instructions wide. In the full run of 2026-12-17 the upstream ASan build
crashed there: "AddressSanitizer SEGV in hash_map_get_next while the VAP
was set again". The fixed builds did not crash. The
TSan builds (D-18) show the cause at every run of the upstream build:
two threads write `map->itr` of `radio->interface_map` with no common
lock, for example `update_hostap_interfaces()` on the main thread (under
`hapd_lock`) against `prepare_interface_fdset()` on the netlink thread,
and `get_interface_by_if_index()`, `get_interface_by_vap_index()` and
`mgmt_fd_isset()` against each other. The fix reads `map->itr` once and
atomically; a walk that finds it moved searches by value, as it already
did. On the fixed TSan build no race between two walks remains, and the
iteration passes. The suite still starts OneWifi a second time when a
start crashes (D-15), because the fixed builds are not the only ones
it runs.

## F-5 he_bus value longer than the message

The he_bus server of OneWifi listens on `/tmp/bus_unicast_routed` and
`/tmp/bus_broadcast_routed`, both mode 0666 (he_bus_connection.c), so
any local process can send it a message. The server allocates the
message by the total length in its header. `convert_buffer_to_raw_data()`
copies the length a string or bytes value declares, and the size of a
scalar type, without a check against the bytes left.
`convert_buffer_to_bus_data_object()` also passes on a remaining length
9 bytes too large: it does not count the sub type, the data set flag and
the status it has read. bus/value_len sends one set request as user
nobody (UID 65534) from the mount namespace of the DUT (D-17):

| Case | Value | Upstream plain | Upstream ASan | Fixed |
|---|---|---|---|---|
| valid | string of 4 bytes | parsed whole | no report | parsed whole |
| over1 | string declares 5 bytes | parse ends 1 byte past the message | heap-buffer-overflow in `convert_buffer_to_raw_data` | refused |
| over9 | string declares 13 bytes, within the 9 miscounted bytes | parse ends 9 bytes past | same | refused |
| scalar | uint64 with no value bytes | parse ends 8 bytes past | same | refused |
| far | string declares 64 MiB | SIGSEGV, OneWifi ends with status 139 | same report | refused |
| sub_short | subscription to Device.WiFi.WiFiAPI.result, bytes value declares 8 bytes and carries none | parse ends 8 bytes past | same | refused, not handled |

A local process without privileges stops the Wi-Fi of the gateway with
one message, or reads heap bytes into a value that OneWifi then stores
or forwards. The fix checks each value against the bytes left, counts the
fields of the object, and reads a float by its own size.

The value check alone made one case worse, as a review of the fix pointed
out. The parser refuses the value after the object has its name, its
sub type and the type and length of its value, and upstream
`decode_and_handle_data()` ignores the result of the parse. Case
sub_short therefore reached `process_bus_sub_event()` with a length of 8
and no value, and the build with 1ec96f2 alone ended with status 139
(ASan: SEGV in `process_bus_sub_event`), where upstream only read 8 bytes
past the message. 29316c7 clears a message that does not parse and stops
the dispatch at a parse error.

## F-6 he_bus broadcast client map without a lock

The broadcast server thread of he_bus keeps its clients in a hash map: it
creates the map after it starts, adds a client on connect, writes the
component name from the first message of the client, and removes and
frees a client on close. The unicast server thread walks the same map in
`get_client_broadcast_fd()` for each subscription. The threads share no
lock. A walk can read a map whose fields are not yet written (TSan:
`get_client_broadcast_fd()` against `hash_map_create()`), a name while it
is written, or a client that was just freed. The broadcast socket has
mode 0666, so any local user can add and remove clients.
race/bus_clients connects 40 broadcast clients as user nobody while
OneWifi serves subscriptions. The fix creates the map and a mutex before
the server threads start and takes the mutex for each map operation and
for the write of a name.

## H-1 Current BSS of a STA connect sized by the first connect

The backhaul station of an EasyMesh node (OneWifi in node mode, BPI and
emulator builds of rdk-wifi-hal) connects through `nl80211_connect_sta()`.
It copies the IEs of the chosen BSS from its scan result and allocates
`wpa_s.current_bss` with room for them, but only when `current_bss` is
NULL. Each later connect keeps the old block and clears it with
`memset()` by the length of its own IEs (line 11888 of develop). The
node picks a BSS by SSID alone, before any authentication, so an AP in
radio range that uses the backhaul SSID controls the length: short IEs
for one connect, long ones for the next. The passphrase does not matter,
the connect fails after the write.

sta/backhaul_ies runs hostapd in the station container with the backhaul
SSID and a wrong passphrase (D-19), lets the node connect, then sets
780 bytes of vendor elements and waits for three more connects:

| ies | Upstream plain | Upstream ASan | Fixed |
|---|---|---|---|
| grow (0, then 780 bytes) | no crash in 3 connects: nothing checks the zeros past the block | heap-buffer-overflow, WRITE of 1301 bytes in `nl80211_connect_sta` (memset) right after a block of 521 bytes | no report, OneWifi runs |
| same (780 twice) | no report | no report | no report |
| shrink (780, then 0) | no report | no report | no report |
| grow to 6, 257, 900 bytes (backhaul_ies_size, ASan) | | heap-buffer-overflow in `nl80211_connect_sta` at each size: the least growth overflows | no report |

The write is zeros, of the length of the growth, into the heap of a
root process with every capability. The fix frees the current BSS of an
earlier connect, after it takes it off the BSS list, and allocates it
for the IEs of this connect.

Variant hunt: `current_ssid->ssid` in the same function is allocated
once for the first SSID, and later SSIDs are copied with `strcpy()`
(audit H-2, open-questions Q-9). The MLO path allocates `curr_bss` for
each connect and has no such bug.

## H-8 Default passphrase copied 1 byte past the buffer of the caller

`wifi_hal_get_default_keypassphrase()` takes no buffer size. Every
caller in OneWifi passes 128 bytes. The BPI and Raspberry Pi platforms
read the backhaul passphrase of a mesh STA from
`/nvram/EasymeshCfg.json` with `json_parse_string()` and a length of
`MAX_KEYPASSPHRASE_LEN`, 129. `strncpy()` pads with zeros to that length,
so it writes 129 bytes into the 128 of the caller at every start of a
node, whatever the passphrase. The Intel and Qualcomm platforms use 128.

sta/node_start starts a node and lets it connect to the AP of D-19 with
the SSID it read from the same file:

| | Upstream plain | Upstream ASan | Fixed |
|---|---|---|---|
| start of a node | no crash | stack-buffer-overflow, WRITE of 129 bytes (strncpy) in `json_parse_string` from `json_parse_backhaul_keypassphrase` (`init_vap_config_default`) | no report |

The overflow is one zero byte, written past `password[128]` of
`init_vap_config_default()`, at start. Its effect depends on the stack
layout of the build; the fix sets the length to 128.

## H-3 Scan parser takes a last element that runs past the elements

`parse_ies()` walks the elements of each BSS in a scan result with
`while (ielen >= 2 && ielen >= ie[1])`. An element holds 2 bytes of
header besides its length, so a last element that declares 1 or 2 bytes
more than are left passes the check, and its parser reads up to 2 bytes
past the elements. Any AP in range sets the elements of its Probe
Responses, and nl80211 passes them on unchecked (D-21).

sta/scan_ies ends the Probe Responses of the AP with an SSID element
that holds the 13 bytes of the backhaul SSID and declares 15, behind a
vendor element of 3 to 6 bytes:

| front element | Upstream ASan (scan_ies_upstream) | Fixed |
|---|---|---|
| 5, 6, 7 bytes | SSID `Mesh_Backhaul`: the 2 bytes past the elements are padding of the netlink attribute | SSID `Mesh_Backhaul`: the last element is not parsed |
| 8 bytes (the elements end on a 4-byte boundary) | SSID `Mesh_Backhaul\x0c`: 0x0c is the length of the next netlink attribute, NL80211_BSS_BEACON_TSF | SSID `Mesh_Backhaul` |

ASan reports nothing: the bytes past the elements are inside the netlink
message. The read is small, but it changes what the node knows of the
BSS: the SSID no longer matches the backhaul SSID. The fix counts the
header of an element.

## H-4 EHT Operation parameters read before the length check

`parse_eht_oper()` tests `data[1] & EHT_OPER_INFO_PRESENT` before
`len >= 7`. An EHT Operation element with the extension ID alone makes it
read the byte after the element. sta/scan_ies elems=eht_short sends
`ff 01 6a`: the byte read is the next element or netlink padding, no
field of the trace changes, and ASan sees nothing (D-21). The same
commit checks the length first.

## H-9 EAPOL frames on file descriptor 0

When `wifi_drv_set_operstate()` cannot register the station for its
management frames, it returns before `register_data_frame_socket()`,
and `interface->u.sta.sta_sock_fd` stays 0. `wpa_sm_eapol_send()` then
sends EAPOL frames with `sendto()` on file descriptor 0. In the lab
mac80211 refuses the registration for Beacon frames (D-20), and every
connect of sta/backhaul_connect logs "Socket operation on non-socket".
A daemon whose descriptor 0 is a socket would send the EAPOL frames
there. Not fixed: the registration that fails is specific to the BPI R4
node build, and the fix belongs with the decision of Q-10.
