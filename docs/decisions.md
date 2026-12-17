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
Why: F-3 reports at every start, and with halt_on_error=1 no ASan build
would get to the test. Consequence: ASan reports each code address once
per process, and the suite starts OneWifi fresh for every test. A report
is read from the output by `san_parse_line()` (kind and top
frame, the frames of libc and of WPA_GET_* skipped). The reports of F-3
at start are known and filtered by `onewifi_ts_san_at_start()`.

## D-10 OneWifi logs reach the test through links to its standard output
OneWifi opens its log file for each line: `/tmp/<module>` when
`/nvram/<module>Dbg` exists, else `/rdklogs/logs/<module>.txt` for
INFO and ERROR. The build set holds `/rdklogs/logs/wifiHal.txt` and
`wifiWebConfig.txt` as links to `/dev/stdout`, and `/nvram/wifiCtrlDbg`
and `wifiMonDbg`. The links `/tmp/wifiCtrl` and `/tmp/wifiMon` come from
the IUT agent at start (`rpc_symlink()` through `/proc/<pid>/root`):
`/tmp` is sticky and `fs.protected_symlinks=1` lets root follow a link
there only when root owns it. A link copied from the build set belongs to
the build user, and OneWifi lost every controller and monitor line.
Verified by deployment/smoke, which needs the monitor line
`device_associated ... operating standard`.
The lines are read in one place: the job filters of `ow_re[]` in
lib/onewifi_ts.c, one regular expression per line kind, and
`san_parse_line()` for AddressSanitizer reports (D-9). A test that
waits for a line and does not see it fails with
`trace.target-not-reached`, never passes.

## D-11 Build set
`harness/build-lab.sh` builds, in the lab image, OneWifi with
rdk-wifi-hal and rdk-wifi-libhostap for the BPI platform: upstream
develop (`vuln`) and develop with the two fixes (`fixed`), each plain and
with ASan. It adds ow_vap_security, wpa_supplicant, the `/nvram` and
`/rdklogs` trees and the station configuration. The passphrase is random
per build and lands only in files of mode 0600. deployment/install_manifest
checks the result.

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
