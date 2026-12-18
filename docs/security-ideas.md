# Security test ideas

| Idea | Source | Test or decision |
|---|---|---|
| RSN element of 0 and 1 byte before a valid one on a WPA3 VAP | F-1, T-1 | rsn/short_ie len1, len0_near |
| Count that puts the read on the first byte past the frame buffer | F-1 | rsn/short_ie len0_edge (count 480, measured for this station) |
| Count that reaches unmapped stack | F-1 | rsn/short_ie len0_far (count 43000) |
| The same on an open VAP, where hostapd checks no element | F-1, T-1 | rsn/short_ie_open |
| Boundary: RSN element of exactly the version | F-1 | rsn/short_ie len2 (control) |
| GAS request of 0 and 1 byte after the action field | F-2, T-2 | action/gas_init gas_empty, gas_token |
| Advertisement element of length 0 (ANQP) and 6 (vendor) | F-2 | action/gas_init gas_adv0, gas_dpp6 |
| Valid ANQP and DPP requests | REQ-GAS-3 | action/gas_init gas_anqp, gas_dpp (controls) |
| Category-only public action frame | F-2 | rejected: the kernel drops it (D-13) |
| GAS request while associated with PMF | F-2 | rejected: the frames do not reach the HAL (D-13) |
| Flood of association requests with a short RSN element | T-3 | rejected for now: the hwsim medium has no airtime limit, so a rate result would not carry over to a radio |
| he_bus set request whose value is longer than the message, from a local unprivileged process | F-5, T-6 | bus/value_len over1, over9, scalar, far |
| Valid he_bus set request | REQ-BUS-2 | bus/value_len valid (control) |
| Passphrase file modes | T-5 | deployment/install_manifest |
| Race on the hash map iterator: the VAP set again many times, plain, ASan and TSan | F-4 | race/vap_cycles |
| Local broadcast clients come and go while OneWifi serves subscriptions | F-6, T-6 | race/bus_clients |
| An AP with the backhaul SSID whose IEs grow between two connects of a node | H-1, T-7 | sta/backhaul_ies grow |
| The same IEs twice, and IEs that shrink | H-1 | sta/backhaul_ies same, shrink (controls) |
| SSID of the backhaul longer than the first one (current_ssid buffer) | audit H-2 | rejected for now: the SSID comes from EasymeshCfg.json or the controller, not from the air (open-questions.md) |
| 2-byte read past the last element in `parse_ies()` | audit H-3 | rejected for now: inside the scan buffer of the kernel, ASan cannot see it |
