# Traceability

## Requirement to tests

| Requirement | Tests |
|---|---|
| REQ-HOST-1 | host-baseline/accounts |
| REQ-HOST-2 | host-baseline/account_integrity |
| REQ-HOST-3 | host-baseline/fs_perm |
| REQ-HOST-4 | host-baseline/proc_owners |
| REQ-DEP-1 | deployment/install_manifest |
| REQ-DEP-2 | deployment/dut_up |
| REQ-DEP-3 | deployment/dut_up |
| REQ-DEP-4 | deployment/smoke |
| REQ-DEP-5 | deployment/dut_up san=asan |
| REQ-DEP-6 | deployment/dut_up |
| REQ-RSN-1 | rsn/short_ie, rsn/short_ie_open |
| REQ-RSN-2 | rsn/short_ie |
| REQ-RSN-3 | rsn/short_ie_open |
| REQ-GAS-1 | action/gas_init |
| REQ-GAS-2 | action/gas_init |
| REQ-GAS-3 | action/gas_init |
| REQ-AV-1 | deployment/smoke, rsn/short_ie, rsn/short_ie_open, action/gas_init, bus/value_len, race/vap_cycles, sta/backhaul_ies, sta/node_start |
| REQ-AV-2 | rsn/short_ie, action/gas_init, bus/value_len, race/vap_cycles (san=asan) |
| REQ-BUS-1 | bus/value_len |
| REQ-BUS-2 | bus/value_len |
| REQ-RACE-1 | race/vap_cycles |
| REQ-RACE-2 | race/bus_clients |
| REQ-STA-1 | sta/backhaul_ies |
| REQ-STA-2 | sta/node_start |
| REQ-STA-3 | sta/backhaul_connect |
| REQ-STA-4 | sta/scan_ies, sta/scan_ies_upstream |
| REQ-STA-5 | sta/backhaul_mlo |
| REQ-STA-6 | sta/backhaul_connect |
| REQ-ACT-1 | excluded (D-13) |

## Test to requirements

| Test | Requirements | Findings |
|---|---|---|
| host-baseline/accounts | REQ-HOST-1 | |
| host-baseline/account_integrity | REQ-HOST-2 | |
| host-baseline/fs_perm | REQ-HOST-3 | |
| host-baseline/proc_owners | REQ-HOST-4 | |
| deployment/install_manifest | REQ-DEP-1 | T-5 |
| deployment/dut_up | REQ-DEP-2, REQ-DEP-3, REQ-DEP-5, REQ-DEP-6 | F-3, F-4 |
| deployment/smoke | REQ-DEP-4, REQ-AV-1 | |
| rsn/short_ie | REQ-RSN-1, REQ-RSN-2, REQ-AV-1, REQ-AV-2 | F-1 |
| rsn/short_ie_open | REQ-RSN-1, REQ-RSN-3, REQ-AV-1, REQ-AV-2 | F-1 |
| action/gas_init | REQ-GAS-1, REQ-GAS-2, REQ-GAS-3, REQ-AV-1, REQ-AV-2 | F-2 |
| bus/value_len | REQ-BUS-1, REQ-BUS-2, REQ-AV-1, REQ-AV-2 | F-5 |
| race/vap_cycles | REQ-RACE-1, REQ-AV-1, REQ-AV-2 | F-4 |
| race/bus_clients | REQ-RACE-2, REQ-AV-1 | F-6 |
| sta/backhaul_ies | REQ-STA-1, REQ-AV-1, REQ-AV-2 | H-1 |
| sta/backhaul_connect | REQ-STA-3, REQ-STA-6, REQ-AV-1 | |
| sta/scan_ies | REQ-STA-4, REQ-AV-1 | H-3, H-4 |
| sta/scan_ies_upstream | REQ-STA-4, REQ-AV-1 | H-3 (known-bad control) |
| sta/backhaul_mlo | REQ-STA-5, REQ-AV-1 | |
| sta/node_start | REQ-STA-2, REQ-AV-1, REQ-AV-2 | H-8 |
