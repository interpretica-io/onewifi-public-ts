# Decisions

## D-1 Standards
ETSI EN 303 645 provisions 5.6 and 5.9 give the availability
requirements. IEEE 802.11-2020 gives the RSN element (9.4.2.24), the
Advertisement Protocol element (9.4.2.92) and the GAS Initial Request
(9.6.7.12). No certification target.

## D-2 How the DUT runs: tsf-container, one fresh container per test
Options: OneWifi as a tapi_job on the IUT host, a VM, a container.
Choice: a Docker container (`tapi_container_run()`) from the lab image,
with no network (`--network none`), privileged, with the build set
mounted read-only at `/owts-bin` and the `/nvram` and `/rdklogs` trees
copied in (`tapi_container_copy_in()`). OneWifi runs inside with
`tapi_container_job_exec()` and its output goes through job filters.
Why: OneWifi keeps state in `/nvram` and in `/tmp` bus sockets, so a
fresh container per test resets it. It runs as root with every
capability on RDK-B, so the container is privileged. Rollback is
`tapi_container_remove()`. Verified by deployment/dut_up.

## D-3 Radios: mac80211_hwsim, created per test with a native RPC
Options: a real radio of the lab host, hwsim radios. Choice: two hwsim
radios per test, `owts-ap` and `owts-sta`, made with
`HWSIM_CMD_NEW_RADIO` over generic netlink (RPC `onewifi_radio_new`) and
moved into the container namespace with `NL80211_CMD_SET_WIPHY_NETNS`
(RPC `onewifi_radio_give`). Why: the lab radio (phy0) carries the host's
default route and must not change. hwsim radios share one medium, so the
station hears the AP as a real one in range. Consequence: both agents run
on one host (topology.md). The RPCs fail with TE_ENOENT when the module
is not loaded, and the prologue turns that into a failed session.

## D-4 The station is wpa_supplicant 2.11, built for the lab
The station must send association requests with extra elements and raw
public action frames. wpa_supplicant does both through its control
interface (`VENDOR_ELEM_ADD 13`, `MGMT_TX`). It is built from the same
hostap 2.11 tree with `harness/wpas.config` (CONFIG_TESTING_OPTIONS) and
kept in the build set.

## D-5 Stale containers are removed with the docker CLI (exception)
Need: remove a container a killed run left, by name, before a test makes
a new one. Checked: tapi_container (removes only containers it started in
this process), tapi_cfg (no Docker objects), a native RPC (a Docker API
client for one call is not worth a module). Command: `docker rm -f
<name>` through `tapi_job_simple_create()` with an argv array, no shell.
Output is not parsed: the exit status is checked, and "no such
container" is the normal case (`remove_stale()` in
lib/onewifi_ts.c).

## D-6 The VAP is configured with ow_vap_security over the bus
Need: put the private 2.4 GHz VAP into WPA3-Personal or open mode the way
the cloud does. OneWifi takes a webconfig document over he_bus. The lab
tool `ow_vap_security` (harness, test equipment) reads the current
document from OneWifi, changes the security mode and the SSID, and sends
it back. It runs in the DUT container with `tapi_container_exec()` and
answers with its exit status only (2 means "OneWifi is not ready", and
the suite tries again for up to 60 s). Nothing it prints is parsed.

## D-7 The station's control socket is shared with the ATT agent
The ATT agent speaks the wpa_supplicant control protocol itself (RPC
`onewifi_wpa_request`, a Unix datagram socket). `/run/onewifi-ts` is
bound into the station container at the same path, so the agent reaches
`/run/onewifi-ts/wlan0`. Replies are parsed in one place: `STATUS` for its `wpa_state=` line,
other commands only for a leading `OK` (`status_state()` and `onewifi_ts_sta_ok()` in lib/onewifi_ts.c). An unexpected reply fails the step.

## D-8 Frames are built on the engine
The RSN elements and GAS bodies are built in lib/onewifi_ts_frames.c
(pure logic). The tests name a case, the library returns its hex, the
station sends it.

## D-9 AddressSanitizer runs in recover mode
`ASAN_OPTIONS=halt_on_error=0:abort_on_error=0:detect_leaks=0:handle_segv=1`.
Why: F-3 reports at every start of the upstream build, and with
halt_on_error=1 that build would not get to the test. Consequence: ASan reports each code address once
per process, and the suite starts OneWifi fresh for every test. A report
is read from the output by `san_parse_line()` (kind and top
frame, the frames of libc and of WPA_GET_* skipped). The reports of F-3
at start are known and filtered by `onewifi_ts_san_at_start()`; the
fixed build has none (deployment/dut_up san=asan).

## D-10 OneWifi logs reach the test through links to its standard output
OneWifi opens its log file for each line: `/tmp/<module>` when
`/nvram/<module>Dbg` exists, else `/rdklogs/logs/<module>.txt` for
INFO and ERROR. The build set holds `/rdklogs/logs/wifiHal.txt`,
`wifiWebConfig.txt` and `bus_core_log.txt` (he_bus, D-17) as links to
`/dev/stdout`, and `/nvram/wifiCtrlDbg`
and `wifiMonDbg`. The links `/tmp/wifiCtrl` and `/tmp/wifiMon` come from
the IUT agent at start (`rpc_symlink()` through `/proc/<pid>/root`):
`/tmp` is sticky and `fs.protected_symlinks=1` lets root follow a link
there only when root owns it. A link copied from the build set belongs to
the build user, and OneWifi lost every controller and monitor line.
Verified by deployment/smoke, which needs the monitor line
`device_associated ... operating standard`.
The lines are read in one place: the job filters of `ow_re[]` in
lib/onewifi_ts.c, one regular expression per line kind, and
`san_parse_line()` for AddressSanitizer and ThreadSanitizer reports
(D-9, D-18). A test that
waits for a line and does not see it fails with
`trace.target-not-reached`, never passes.

## D-11 Build set
`harness/build-lab.sh` builds, in the lab image, OneWifi with
rdk-wifi-hal and rdk-wifi-libhostap for the BPI platform: upstream
develop (`vuln`) and develop with the five fix branches of interpretica-io/OneWifi merged
(`fixed`), each plain, with TSan (D-18) and
with ASan. It adds ow_vap_security, wpa_supplicant, the `/nvram` and
`/rdklogs` trees and the station configuration. The passphrase is random
per build and lands only in files of mode 0600. deployment/install_manifest
checks the result. rdk-wifi-hal is develop in `vuln` (049d6ff) and develop
with the two fix branches of the sta group (aob/sta-bss-size,
aob/keypassphrase-len) in `fixed`.

## D-12 InterfaceMap.json per test
rdk-wifi-hal maps a radio by the `Index` of `/nvram/InterfaceMap.json`,
which must equal the nl80211 wiphy index. hwsim gives every new radio a
new index. The suite writes the file for the radio of the test
(`dut_ifmap()`, `tapi_file_create_ta()` then `tapi_container_copy_in()`).
With a stale index the HAL fails with "Failure to fetch radio map for the
phy" and OneWifi aborts.

## D-13 Public action frames are sent before association
Measured: while the station is associated with SAE and PMF, the public
action frames it sends are acknowledged on the air but do not reach the
HAL. Unassociated, they do. The action group therefore starts the
station and does not connect it. A category-only action frame (25 bytes)
is dropped by the kernel (6.8.0) before userspace, so no test sends it
and REQ-ACT-1 is excluded.

## D-14 Radios get the default link mode when they move
NetworkManager on the lab host starts its wpa_supplicant on every new
hwsim radio before the suite moves it. That supplicant sets the dormant
link mode, and the mode stays after the move. The AP interface then
never gets the operational state up, its bridge port stays disabled, and
the EAPOL frames of the AP do not leave the bridge: SAE stops at the
4-way handshake. `onewifi_radio_give` sets `IFLA_LINKMODE` to the default
in the container namespace. Verified by deployment/smoke vap=sae.

## D-15 A start that crashes is tried once more, except in dut_up
F-4 (a crash in `hash_map_get_next()` at start) shows in about one start
of seven. A test about frames must not fail on it, so
`onewifi_ts_dut_start()` starts OneWifi a second time when it ended
within 5 s of its configuration, and logs a warning with the exit status.
deployment/dut_up sets `start_retries = 0`: the start is its subject, and
TRC lists the crash as an expected alternative.

## D-16 Proc owners through a native RPC
host-baseline/proc_owners reads `/proc/<pid>/status` on the agent with
the RPC `onewifi_proc_owners` (typed UIDs and names), not `ps`.

## D-17 he_bus messages through a native RPC, as user nobody
The he_bus sockets of OneWifi live in /tmp of the DUT container. A test
must reach them as a local process without privileges would. Options:
`tapi_rpc` socket calls (the RPC server runs in the agent namespace and
as root, so it sees neither the socket nor the attacker's view), a
client program in the container (a raw tool run), or a native RPC. The
RPC `onewifi_bus_send` forks, enters the mount namespace of the DUT
(`setns` on /proc/<pid>/ns/mnt), drops to UID and GID 65534, connects to
`/tmp/bus_unicast_routed` and sends the bytes the engine built
(`onewifi_ts_bus_msg()`, the he_bus wire format of x86_64). It returns
an errno, nothing to parse. The result of the parse comes from the one
he_bus summary line "recv buff data len:<parsed>, actual len:<length>"
of bus_core_log.txt, linked to the standard output of OneWifi by the
build set. `onewifi_ts_bus_parse_read()` is its one parser: a line of
another format fails the test with TE_EPROTO.


## D-18 F-4 is shown with ThreadSanitizer builds
The crash of F-4 needs the netlink thread of the HAL to end its walk of
`radio->interface_map` between two loads of `map->itr` in the main
thread, a window of a few instructions. race/vap_cycles sets the VAP 80
times in a row on the plain and ASan builds, and on the lab those
iterations ran with no crash. A data race detector shows the unlocked
accesses to `map->itr` whether or not their timing ends in a crash, so
the build set adds OneWifi.vuln.tsan and OneWifi.fixed.tsan
(`-fsanitize=thread`). Two lab constraints:

- gcc 13 TSan cannot map its shadow memory with the 32 random bits of
  address space layout of the lab kernel. The suite starts OneWifi with
  `setarch x86_64 -R` in the DUT container (privileged, D-2), which turns
  the randomisation off for OneWifi only. The host setting stays as it
  is. `setarch` is a launcher: its output is not read.
- The -Werror gate of the HAL (build/linux/makefile.common) stops the
  TSan build on a return-type warning in `pick_akm_suite()`, a function
  that returns in every branch. The TSan builds keep the warnings of the
  HAL and drop the gate (`RDK_HAL_WERROR='-Wall -Wextra'`).

TSan reports every race of OneWifi. race/vap_cycles fails only on a
data race whose first frame is `hash_map_get_first()` or
`hash_map_get_next()`, the subject of F-4. The reports are read by the
one sanitizer parser of D-10 (`san_parse_line()`), which keeps one
report per kind and first frame, and the artifact gives their count.

## D-19 OneWifi as an EasyMesh node, and an AP of the station
Context: H-1 is in the connect path of the backhaul station of an
EasyMesh node (`nl80211_connect_sta()`, BPI and emulator builds), and
H-8 is in its start. Every other group runs OneWifi with
`/nvram/rdkb_user_easymesh_off`, which makes a gateway with no station.

Options: a new build with another platform; a node from the BPI build
as it is; wpa_supplicant of the station in AP mode; hostapd as the AP
of the attacker.

Choice: the DUT mode `ONEWIFI_TS_VAP_MESH_STA` removes
`/nvram/rdkb_user_easymesh_off` from the container (an RPC `unlink`
through `/proc/<pid>/root`). The BPI build then reads Colocated_mode 0
from `EasymeshCfg.json` of the build set and starts a node, whose
station scans for Backhaul_SSID of the same file. The interface map
puts `mesh_sta_2g` on wlan0 with VAP index 7: OneWifi takes an index
below the number of radios times 8 only, and the BPI map index 14 fails
with "Out of range" on one radio. The HAL INFO and ERROR lines go to
`/rdklogs/logs/wifiHal.txt`, linked to the output of OneWifi (D-10).

The AP of the attacker is hostapd 2.10 of the lab image
(`/usr/sbin/hostapd /owts-sta/ap.conf`), started in the station container
in place of wpa_supplicant, with the backhaul SSID and a passphrase the
node does not have (`harness/ap.conf.in`). This is a program run, the
exception of the hard rule, for these reasons:

- No TAPI or tsf module makes an AP: tapi_wifi and the hwsim RPCs of the
  suite make radios, not BSSs.
- wpa_supplicant of the RDK hostap tree does not link with `CONFIG_AP`:
  the AP code reads `rdk_greylist`, and with that macro set the link
  misses `ap_ctrl_iface_*` and the OCV functions. The RDK patches never
  built that mode.
- A native-RPC module would have to reimplement an AP, which is hostapd.

hostapd runs with an argv array and no shell, with one of two
configurations of the build set: `sta/ap.conf`, the AP of an attacker
(WPA2, a passphrase the node does not have), or `sta/ap-backhaul.conf`,
the backhaul BSS as a controller runs it (WPA3-Personal with management
frame protection, the passphrase of `EasymeshCfg.json`, Multi-AP
backhaul). The suite speaks the control protocol over the socket in
`/run/onewifi-ts/wlan0`, as for wpa_supplicant (D-7). `PING` must return
`PONG`, `STATUS` must hold `state=ENABLED` (`status_value()`, the one
parser of a STATUS reply and of the `flags=` line of `STA-FIRST`: a
reply without the key is an error), `SET vendor_elements <hex>` must
return `OK`, and `UPDATE_BEACON` updates the beacon without a restart of
the AP. hostapd adds the vendor elements to the Probe Responses it
builds, and nl80211 sends those as they are; nl80211 checks the elements
of a beacon and refuses malformed ones, so `onewifi_ts_ap_set_elems()`
reports a refused beacon to sta/scan_ies instead of failing.
`DISABLE` and `ENABLE` restart the BSS. One job filter reads the event
lines of hostapd (`AP-`, `CTRL-EVENT`, a station) for the trace; no
verdict depends on them.

The HAL writes each BSS of a scan, with the SSID it parsed, to its
statistics log when `/nvram/wifiHalStatsDbg` exists. In node mode the
suite creates that file and links `/tmp/wifiHalStats` to the output of
OneWifi, as D-10 does for the other logs, both with RPCs (`open`,
`symlink`) through `/proc/<pid>/root`.

Consequences: the node needs no AP VAP and no ow_vap_security. The
trace of a connect is the HAL line "Enabled multi_ap_backhaul_sta",
which `nl80211_connect_sta()` logs after it clears the current BSS. The
first connect after a change of the elements may still use the scan of
the old ones, so sta/backhaul_ies waits for three connects and needs at
least one of them after a scan that started after the change
("ext_start_scan"). The first run without that wait passed on an
upstream ASan build for this reason.

## D-20 What the lab shows of the backhaul station, and what it does not

Context: sta/backhaul_connect is the positive control of the sta group:
the node with the AP of the backhaul. On the mac80211_hwsim radios of
the lab the node does not reach the connected state. The runs and the
debug log of the HAL (`/nvram/wifiHalDbg`, one run, not part of the
suite) show three causes, in this order:

1. `wifi_drv_set_operstate()` registers the station for Action frames
   and, on a BPI R4 node (`EASY_MESH_NODE`, `_PLATFORM_BANANAPI_R4_`),
   for Beacon frames. mac80211 lets a station register for Action and
   Probe Request frames only, the kernel answers -EINVAL ("Registration
   to specific type not supported"), and the HAL returns before
   `register_data_frame_socket()`. The EAPOL socket of the station keeps
   the value 0, and `wpa_sm_eapol_send()` later calls `sendto()` on file
   descriptor 0 ("Socket operation on non-socket", audit H-9).
2. With the AP of the backhaul (SAE), `wifi_supplicant_drv_authenticate()`
   gets -ENOENT for NL80211_CMD_AUTHENTICATE: the kernel finds no BSS
   for the request. The AP never sees a frame of the node.
3. With the AP of the attacker (WPA2), the node, which OneWifi of a BPI
   R4 sets up for WPA3-Personal, sends no authentication request at all.

Options: patch the HAL of the build set to skip the Beacon registration;
another kernel or driver; accept the limit and report it.

Choice: accept the limit and report where the node stops, each with its
own verdict, from error lines of the HAL that the suite traces
(`ONEWIFI_TS_L_HAL_NO_MGMT`, `ONEWIFI_TS_L_HAL_AUTH_ERR`,
`ONEWIFI_TS_L_HAL_EAPOL_ERR`) and from the station list of the AP. A
patched HAL would no longer be the code under test, and the findings of
the group (H-1, H-3, H-8) come before authentication.

Consequences: REQ-STA-3 is not reachable in the lab; its iteration
expects the verdict of cause 2 (conf/trc.xml), so a change of the
kernel or of the HAL that gets the node further shows as a new result.
REQ-STA-6 is checked by what the node does: it tries the AP (the connect
of the HAL), does not reach the connected state, goes on scanning, and
tries again after the AP restarts its BSS. Open question Q-10.

## D-21 Malformed elements reach the scan parser through Probe Responses

Context: sta/scan_ies needs the HAL to parse elements that are not well
formed. An AP sets them in its frames; the node reads them from the scan
results of nl80211.

Options: vendor elements of hostapd; raw frames from a monitor interface
of the station radio; a native RPC that injects frames into hwsim.

Choice: vendor elements of hostapd (D-19). nl80211 sends Probe Responses
unchecked, and cfg80211 keeps the elements of the last Probe Response
of a BSS as its elements, before those of later beacons, so the scan
result has the elements of the test even though the beacon refused
them. The node scans actively every 7 s.

The trace is the SSID that `scan_info_handler()` parsed, from the
statistics log of the HAL (D-19). An over-read of the elements is a read
inside the netlink message of the kernel, which ASan does not see; the
SSID shows it. The case `trunc_ssid` ends the elements with an SSID
element that holds the 13 bytes of the backhaul SSID and declares 15. A
vendor element of 3 to 6 bytes goes in front, one size per round, so
that one round ends the elements on a 4-byte boundary of the netlink
message, where the 2 bytes past them are the length of the next
attribute and not padding.

Consequences: an over-read of one element into the next (H-4, a short
EHT Operation element) changes no field the trace shows, so those cases
check only that OneWifi runs with no ASan report. On the upstream HAL a
change of the elements also brings the report of H-1, so the scan_ies
iterations run on the fixed build, and one upstream iteration
(scan_ies_upstream) is the known-bad control of H-3: it checks the SSID
before the reports. sta/backhaul_mlo sets its elements right after the
AP is enabled; in one upstream run of rnr_big the node scanned the AP in
that moment, connected with IEs without the elements, and the next
connect brought the report of H-1. sta/backhaul_mlo therefore runs on
the fixed HAL only.
