# Findings intake

Inputs: no issue tracker export and no analyzer report were given. The
findings come from a manual review of OneWifi develop at f456b39 and from
the runs of this suite. Status comes from runs, not from reading.

| ID | Component | CWE | Status | Fix | Tests |
|---|---|---|---|---|---|
| F-1 | source/stats/wifi_monitor.c `ie_parse_rsn()` | CWE-191, CWE-125 | confirmed, fixed on aob/rsn-ie-short | ca0664d (7557598 on aob/all-fixes) | rsn/short_ie, rsn/short_ie_open |
| F-2 | source/core/wifi_ctrl.c `get_gas_init_frame_evt_params()` | CWE-125 | confirmed, fixed on aob/public-action-len | eb999e0 (5a51141 on aob/all-fixes) | action/gas_init |
| F-3 | he_bus `convert_he_bus_raw_data_to_buffer()`, `ipc_unix_send_data_and_wait_for_res()` | CWE-787, CWE-125 | confirmed at every start of an ASan build, local only, not fixed | none | deployment/dut_up san=asan |
| F-4 | source/utils/collection.c `hash_map_get_next()` at start | CWE-362 (suspected) | seen once in 7 starts, not reproduced on demand | none | deployment/dut_up (one start) |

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

At every start the ASan build reports a heap-buffer-overflow WRITE in
`convert_he_bus_raw_data_to_buffer()` and a READ in
`ipc_unix_send_data_and_wait_for_res()`. Both come from OneWifi's own
bus traffic at start, over local Unix sockets. No remote input reaches
them, so the suite records them (TRC expected failure of dut_up asan) and
filters them from the other tests (D-9). Not fixed here: he_bus is the
platform bus of the BPI build only.

## F-4 Crash in hash_map_get_next at start

One plain vuln start of seven ended with SIGSEGV at address 8 in the main
thread, right after the HAL brought the VAP up again for the new
configuration. The faulting instruction is `mov 0x8(%rax),%rdx` in
`hash_map_get_next()` (collection.c:293): it reloads `map->itr` after the
NULL check and reads `itr->next`. A NULL there after the check means
another thread changed the iterator of the same map. The iterator lives
in the map, so two threads that walk one map without a lock break each
other. Six more starts of each plain build did not crash. Not fixed: no
reproduction on demand, and no remote input starts it. The suite starts
OneWifi a second time when this happens (D-15).
