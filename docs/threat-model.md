# Threat model

## Assets

| Asset | Why |
|---|---|
| A1 availability of OneWifi | every VAP of the site depends on one process |
| A2 memory of OneWifi | root process with every capability: a write primitive is code execution on the gateway |
| A3 VAP passphrase | grants access to the private LAN |

## Entry points

| ID | Entry point | Who reaches it | Before authentication | Agent role |
|---|---|---|---|---|
| EP1 | association request elements | any station in range | after Open/SAE authentication, before the 4-way handshake | ATT (station container) |
| EP2 | public action frames (GAS) | any station in range | yes | ATT (station container) |
| EP3 | webconfig over the bus | local RDK-B processes | local trust | IUT (ow_vap_security), not attacked |
| EP4 | he_bus sockets in /tmp (mode 0666) | any local process, any user | no authentication | IUT, RPC `onewifi_bus_send` as user nobody (D-17) |
| EP5 | Beacon and Probe Response elements of an AP with the backhaul SSID | any device in range of an EasyMesh node | yes: the node connects before it authenticates the AP | ATT (hostapd, D-19) |

## Threats

| ID | EP | STRIDE | Asset | CWE | Rating | Tests |
|---|---|---|---|---|---|---|
| T-1 | EP1 | D, (E) | A1, A2 | CWE-191, CWE-125 | high: remote crash on an open VAP, no credentials | rsn/short_ie, rsn/short_ie_open |
| T-2 | EP2 | D, I | A1, A2 | CWE-125 | medium: read past a heap buffer before authentication | action/gas_init |
| T-3 | EP1, EP2 | D | A1 | CWE-400 | medium: a station that repeats a frame keeps OneWifi busy | REQ-AV-1 check after every frame; no flood test (security-ideas.md) |
| T-4 | EP4 | T, D | A1, A2 | CWE-787 | low: OneWifi's own messages (F-3) | deployment/dut_up san=asan |
| T-6 | EP4 | D, I | A1, A2 | CWE-125, CWE-130 | medium: one message from any local user crashes OneWifi or reads its heap (F-5) | bus/value_len |
| T-7 | EP5 | D, (E) | A1, A2 | CWE-787 | high: zeros written past a heap block of the HAL by an AP in range, no credentials (H-1) | sta/backhaul_ies, sta/backhaul_ies_size |
| T-8 | EP5 | D, I | A1 | CWE-125, CWE-130 | low: the scan parser of the HAL reads past the elements of a BSS (H-3) or of one element (H-4); the bytes land in the scan entry of the BSS | sta/scan_ies |
| T-9 | EP5 | D, S | A1 | CWE-20 | medium: an AP that claims to be an AP MLD steers the connect of the node to links and frequencies it names | sta/backhaul_mlo |
| T-10 | EP5 | S | A1, A2 | CWE-287 | high: a node joins an AP that does not have the backhaul passphrase | sta/backhaul_connect rogue, rogue_restart |
| T-5 | install | I | A3 | CWE-276 | medium: a world-readable passphrase file | deployment/install_manifest |

## Controls the product claims

hostapd validates the RSN element of an association request on a
protected VAP. That control does not cover the monitor: the monitor
parses every RSN element of the request, and on an open VAP no element at
all is checked (F-1). The GAS handler has no length control (F-2).
