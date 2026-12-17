# Open questions

| ID | Question | Affects | What the suite does |
|---|---|---|---|
| Q-1 | Does a vendor HAL keep the action frame in a buffer of its exact size (as the lab build does, where ASan reports a heap overflow), or in a larger netlink buffer? | REQ-GAS-1 | treats any read past the frame as a failure |
| Q-2 | Is F-4 a race between the controller and another thread on one hash map? Which map? | REQ-DEP-6 | starts once in dut_up, retries once elsewhere (D-15) |
| Q-3 | Do production kernels of RDK-B gateways also drop a 25-byte action frame? | REQ-ACT-1 | excluded (D-13) |
| Q-4 | Is the remote configuration (two hosts, real radios) needed? | topology | localhost only (A: hwsim is a faithful medium for management frames) |
| Q-5 | No analyzer report and no issue export were given. | all | findings come from review and runs (findings-intake.md) |
