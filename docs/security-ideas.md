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
| he_bus messages from a local client | F-3, T-4 | rejected: local trust boundary, outside the radio threat model |
| Passphrase file modes | T-5 | deployment/install_manifest |
| Race on the hash map iterator | F-4 | rejected until Q-2 has a reproduction |
