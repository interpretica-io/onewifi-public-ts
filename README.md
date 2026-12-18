# onewifi-ts

A [Test Environment](https://github.com/interpretica-io/test-environment)
suite for the Wi-Fi manager of RDK-B,
[rdkcentral/OneWifi](https://github.com/rdkcentral/OneWifi), built for the
BPI platform with rdk-wifi-hal and rdk-wifi-libhostap.

OneWifi runs in a Docker container that has no network, on a
mac80211_hwsim radio of its own. A station with wpa_supplicant runs in a
second container on a second hwsim radio. The station sends what any
device in radio range can send: association requests with extra
elements and public action frames. A local process without privileges
sends he_bus messages to the bus sockets of OneWifi. For the sta group
OneWifi runs as an EasyMesh node, and the second container runs hostapd
as an AP with the backhaul SSID of the node. The upstream builds are the
known-bad control and the fixed builds run next to them.

| Group | What it checks |
|---|---|
| host-baseline | accounts, file permissions and process owners of the IUT host (tsf-fs) |
| deployment | the build set, the start and configuration of OneWifi, a station that connects with SAE and to an open VAP |
| rsn | F-1: RSN elements shorter than the version field in an association request, on a WPA3 VAP and on an open VAP |
| action | F-2: GAS Initial Requests too short for the fields OneWifi reads, before authentication |
| bus | F-5: he_bus set requests whose value declares more bytes than the message holds, from user nobody |
| race | F-4: the VAP set again 80 times, and with TSan the race of two walks of one hash map; F-6: broadcast clients of he_bus from user nobody, with TSan |
| sta | rdk-wifi-hal on an EasyMesh node. H-1: an AP with the backhaul SSID whose IEs grow between two connects of the node, from 6 to 900 bytes; H-8: the default passphrase of the node read at start; H-3, H-4: malformed elements in the Probe Responses of the AP, as the scan parser of the HAL takes them; an AP that claims to be an AP MLD; the node with the AP of the backhaul, with an AP that does not have the passphrase, and with an AP that restarts its BSS |

Every DUT test runs for `build` in `vuln` (upstream OneWifi develop
f456b39 with rdk-wifi-hal develop 049d6ff) and `fixed` (both with the fix
branches below merged), and for `san`
in `plain` and `asan`. The race group also runs with `tsan` (D-18). A test reads what OneWifi logged
(`ie_parse_rsn`, `get_gas_init_frame_evt_params`, `device_associated`),
fails with `trace.target-not-reached` when the frame did not reach the
code under test, and reports any sanitizer error by kind and top
frame. Expected results are in `conf/trc.xml`.


## Fix branches

Each finding has a fix branch in [interpretica-io/OneWifi](https://github.com/interpretica-io/OneWifi), based
on develop f456b39:

| Branch | Findings | Tests |
|---|---|---|
| [aob/rsn-ie-short](https://github.com/interpretica-io/OneWifi/tree/aob/rsn-ie-short) | F-1 | [rsn](onewifi-ts/rsn) |
| [aob/public-action-len](https://github.com/interpretica-io/OneWifi/tree/aob/public-action-len) | F-2 | [action](onewifi-ts/action) |
| [aob/he-bus-lengths](https://github.com/interpretica-io/OneWifi/tree/aob/he-bus-lengths) | F-3, F-5 | [deployment/dut_up](onewifi-ts/deployment/dut_up.c), [bus](onewifi-ts/bus) |
| [aob/hash-map-itr](https://github.com/interpretica-io/OneWifi/tree/aob/hash-map-itr) | F-4 | [race/vap_cycles](onewifi-ts/race/vap_cycles.c) |
| [aob/he-bus-map](https://github.com/interpretica-io/OneWifi/tree/aob/he-bus-map) | F-6 | [race/bus_clients](onewifi-ts/race/bus_clients.c) |

rdk-wifi-hal has three fix branches, based on develop 049d6ff:

| Branch | Findings | Tests |
|---|---|---|
| [aob/sta-bss-size](https://github.com/interpretica-io/rdk-wifi-hal/tree/aob/sta-bss-size) | H-1 | [sta/backhaul_ies](onewifi-ts/sta/backhaul_ies.c) |
| [aob/keypassphrase-len](https://github.com/interpretica-io/rdk-wifi-hal/tree/aob/keypassphrase-len) | H-8 | [sta/node_start](onewifi-ts/sta/node_start.c) |
| aob/scan-ie-bounds | H-3, H-4 | [sta/scan_ies](onewifi-ts/sta/scan_ies.c) |

The findings, with what each test observed, are in
[docs/findings-intake.md](docs/findings-intake.md).

## How it works

Tests use TE and tsf APIs: `tapi_container` for the two containers and
the processes in them, `tapi_job` filters for their output, `tapi_fs`
for the build set and the host baseline. The agent library
`agent/rpcs_onewifi` adds native RPCs:

- `onewifi_radio_new`, `onewifi_radio_del`, `onewifi_radio_give`: make
  and delete hwsim radios over generic netlink and move them into a
  container namespace (D-3, D-14);
- `onewifi_wpa_request`: speak the control protocol of wpa_supplicant
  and hostapd (D-7, D-19);
- `onewifi_proc_owners`: the UIDs of every process, for the host
  baseline;
- `onewifi_bus_send`: send bytes to a Unix socket in the DUT namespace
  as user nobody (D-17).

The frames and the he_bus messages are built on the engine
(`onewifi-ts/lib/onewifi_ts_frames.c`). Four programs run with an argv
array and no shell, each with a decision entry: `docker rm -f` for a
container a killed run left (D-5), the lab tool `ow_vap_security`, which
sets the VAP security over the webconfig bus (D-6), `setarch -R`, which
starts the TSan builds (D-18), and hostapd of the image, the AP of the
sta group (D-19).

## Build set

`harness/build-lab.sh <up-src> <fixed-src> <out>` builds six OneWifi
binaries (upstream and fixed, each plain, with ASan and with TSan), ow_vap_security
and wpa_supplicant, and stages `/nvram` and `/rdklogs` for the DUT and
the configurations of the station and the AP. The
header of the script lists what the source trees hold. `<out>` is
`ONEWIFI_TS_BUILD` of the run (default `$HOME/aob/onewifi-ts-build`), the
image is `ONEWIFI_TS_IMAGE` (default `aob-uwm-wifi:24.04`).

## Run

TE next to the suite (`../test-environment`), mac80211_hwsim loaded (the
suite adds and removes its own radios), both agents local and root:

    ./scripts/run.sh guess --cfg=localhost

`harness/gen-trc.py` writes `conf/trc.xml` from the package files and the
expected results. `scripts/check-ts-xml.py .` must print OK.

## Documents

`docs/` holds the requirements, the threat model, the findings and the
decisions the suite is built from.
