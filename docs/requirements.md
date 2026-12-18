# Requirements register

Sources: U = the user's request (a local OneWifi fork with fixes and a
production-level suite for them), S = IEEE 802.11-2020, E = ETSI EN 303
645, K = finding (findings-intake.md), D = derived, A = assumption
(open-questions.md).

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-HOST-1 | skill baseline | No password hash in /etc/passwd, no account without a password on the IUT agent | security | medium | verifiable | host-baseline/accounts |
| REQ-HOST-2 | skill baseline | One UID 0 account, every owner of a file under the roots exists | security | medium | verifiable | host-baseline/account_integrity |
| REQ-HOST-3 | skill baseline | No world-writable or unexpected setuid file under /etc, /usr/bin, /usr/sbin | security | medium | verifiable | host-baseline/fs_perm |
| REQ-HOST-4 | skill baseline | Every root process is on the allow-list | security | low | verifiable | host-baseline/proc_owners |
| REQ-DEP-1 | U, D | The build set holds the six OneWifi builds (plain, ASan, TSan), ow_vap_security, wpa_supplicant and the /nvram files, and the files with the passphrase have mode 0600 | installability | medium | verifiable | deployment/install_manifest |
| REQ-DEP-2 | U, D | OneWifi starts in a fresh container on its radio and brings the private 2.4 GHz VAP up within 120 s | functional | high | verifiable | deployment/dut_up |
| REQ-DEP-3 | U, D | OneWifi applies a VAP security change sent over the webconfig bus and brings the VAP up again within 60 s | functional | high | verifiable | deployment/dut_up, every DUT start |
| REQ-DEP-4 | U, S 9.4.2.24 | A station connects twice with SAE and twice to the open VAP, and the monitor parses its RSN element (GCMP-256, SAE-EXT-KEY, capabilities 0xcc) | functional (control) | high | verifiable | deployment/smoke |
| REQ-DEP-5 | K F-3, D | OneWifi built with AddressSanitizer starts with no memory error | robustness | medium | verifiable | deployment/dut_up san=asan |
| REQ-DEP-6 | K F-4, D | OneWifi does not crash while it starts | reliability | medium | verifiable, intermittent | deployment/dut_up (one start, no retry) |
| REQ-RSN-1 | U, K F-1, S 9.4.2.24 | The monitor rejects an RSN element shorter than its version field (0 or 1 byte) and reads nothing past it | security | high | verifiable, atomic | rsn/short_ie cases len1, len0_near, len0_edge, len0_far; controls valid, len2 |
| REQ-RSN-2 | K F-1, D | On a WPA3 VAP a short RSN element followed by a valid one does not take the monitor past the element, and the station still associates | security | high | verifiable | rsn/short_ie (vap sae) |
| REQ-RSN-3 | K F-1, D | On an open VAP a short RSN element does not take the monitor past the element, and the station still associates | security | high | verifiable | rsn/short_ie_open |
| REQ-GAS-1 | U, K F-2, S 9.6.7.12 | OneWifi drops a GAS Initial Request shorter than its dialog token and advertisement protocol element header, and reads nothing past the frame | security | high | verifiable | action/gas_init cases gas_empty, gas_token |
| REQ-GAS-2 | K F-2, S 9.4.2.92 | OneWifi drops a GAS Initial Request whose advertisement protocol element is too short for the fields it reads (ANQP length 0, vendor tuple length below 8) | security | high | verifiable | action/gas_init cases gas_adv0, gas_dpp6 |
| REQ-GAS-3 | D | OneWifi accepts a valid ANQP and a valid DPP GAS Initial Request on both builds, and a valid ANQP request after every hostile one | functional (control) | high | verifiable | action/gas_init cases gas_anqp, gas_dpp, and the check after each case |
| REQ-AV-1 | E 5.9, D | OneWifi keeps running after every frame of the rsn and action groups, every message of the bus group and every connect of the sta group | reliability | high | verifiable | rsn, action, bus, sta, deployment/smoke |
| REQ-AV-2 | D | A memory error that AddressSanitizer reports during a test fails the test, with the error kind and the top frame in the verdict | observability | medium | verifiable | rsn, action, bus, race (san=asan) |
| REQ-BUS-1 | K F-5, D | The he_bus server refuses a value that declares more bytes than the message holds (string, bytes or scalar), reads nothing past the message, and keeps running | security | high | verifiable, atomic | bus/value_len cases over1, over9, scalar, far |
| REQ-BUS-2 | K F-5, D | The he_bus server parses a valid set request whole, also after a hostile one | functional (control) | high | verifiable | bus/value_len case valid, and the check after each case |
| REQ-RACE-1 | K F-4, D | OneWifi keeps running while the VAP is set again 80 times in a row, and no two walks of one hash map race on its iterator (TSan) | reliability | medium | verifiable (TSan), intermittent (plain, ASan) | race/vap_cycles |
| REQ-RACE-2 | K F-6, D | No access to the broadcast client map of he_bus races with another thread (TSan), while local clients connect and leave | reliability, security | medium | verifiable (TSan) | race/bus_clients |
| REQ-STA-1 | K H-1, D | The backhaul station of an EasyMesh node connects to an AP whose IEs grew since an earlier connect with no write past the current BSS, and keeps running | security | high | verifiable, atomic | sta/backhaul_ies ies grow; controls same, shrink; sta/backhaul_ies_size bytes 6, 257, 900 |
| REQ-STA-2 | K H-8, D | A node reads its default backhaul passphrase with no write past the buffer of its caller | robustness | medium | verifiable | sta/node_start |
| REQ-STA-3 | EasymeshCfg.json, D | A node authenticates with SAE to the AP of the backhaul with the SSID and passphrase of EasymeshCfg.json, associates and reaches the connected state | functional | high | verifiable; not reachable on the mac80211 radios of the lab (D-20) | sta/backhaul_connect join |
| REQ-STA-4 | audit H-3, H-4, D | `scan_info_handler()` takes the elements of a BSS within the elements the kernel gives: a last element that declares more bytes than are left is not parsed, and no parser reads past the length of its element | robustness | medium | verifiable through the SSID the HAL parses (D-20) | sta/scan_ies |
| REQ-STA-5 | D | A node keeps running with no memory error and goes on connecting when the backhaul AP claims to be an AP MLD, with a short Multi-Link element or a Reduced Neighbor Report that names itself, a channel no AP uses, or more TBTT data than it holds | robustness | medium | verifiable | sta/backhaul_mlo |
| REQ-STA-6 | D | A node does not reach the connected state with an AP that does not have the backhaul passphrase, goes on scanning, and tries the AP again after the AP restarts its BSS | security | high | verifiable | sta/backhaul_connect rogue, rogue_restart |
| REQ-ACT-1 | K F-2, D | OneWifi drops a public action frame of the category byte only | robustness | low | excluded: the kernel (6.8) drops a 25-byte action frame before userspace (D-13), so no station reaches the parser with it | none |
