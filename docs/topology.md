# Topology

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | Agt_A | local (lab host) | root: Docker, hwsim radio, namespaces | every DUT test: radio `owts-ap`, container `onewifi-ts-dut` with OneWifi | the machine under test |
| ATT | Agt_X | local (lab host) | root: hwsim radio, namespaces, control socket | deployment/smoke, rsn, action: radio `owts-sta`, container `onewifi-ts-sta` with wpa_supplicant | the station in radio range of T-1..T-3: its frames go over the hwsim medium, as from another device, not from inside the DUT |

Both agents run on one host because mac80211_hwsim radios share one
kernel medium (D-3). The DUT container has no network (`--network none`):
its only way in is the radio. `conf/rcf.conf` takes `TE_IUT` and `TE_ATT`
hosts for a lab with two hosts and real radios, not used here. Tests take
agents by role (`TE_ONEWIFI_TA_IUT`, `TE_ONEWIFI_TA_ATT`).
