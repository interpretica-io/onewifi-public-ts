# Open questions

| ID | Question | Affects | What the suite does |
|---|---|---|---|
| Q-1 | Does a vendor HAL keep the action frame in a buffer of its exact size (as the lab build does, where ASan reports a heap overflow), or in a larger netlink buffer? | REQ-GAS-1 | treats any read past the frame as a failure |
| Q-2 | Answered: F-4 is the race of the main thread and the netlink thread of the HAL on `map->itr` of `radio->interface_map` (TSan, D-18). Does a target kernel without hwsim show the crash more often? | REQ-DEP-6, REQ-RACE-1 | race/vap_cycles san=tsan; starts once in dut_up, retries once elsewhere (D-15) |
| Q-3 | Do production kernels of RDK-B gateways also drop a 25-byte action frame? | REQ-ACT-1 | excluded (D-13) |
| Q-4 | Is the remote configuration (two hosts, real radios) needed? | topology | localhost only (A: hwsim is a faithful medium for management frames) |
| Q-5 | No analyzer report and no issue export were given. | all | findings come from review and runs (findings-intake.md) |
| Q-6 | Does the he_bus broadcast map (F-6) need a lock or a barrier at creation? A walk before the creation completes reads uninitialised fields. | none yet | logged as an artifact of race/vap_cycles san=tsan, does not fail it |
| Q-7 | In the full run race/vap_cycles saw the "bss enabled" line of the VAP 2 times in 80 configurations on the plain builds and 80 times on the TSan build. Does the plain build skip the line when the VAP security changes, or do the lines arrive after the wait? | REQ-RACE-1 | the test needs at least one line (`trace.target-not-reached` otherwise) and checks the exit of ow_vap_security for each configuration |
