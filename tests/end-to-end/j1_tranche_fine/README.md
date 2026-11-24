# J1 fine-grained device scenarios

The scenarios exercise NETCONF reads, configuration edits, validation, commit, drift detection and history against SR OS and Netopeer2.

`00_preparation.yaml` prepares the project server. `01`–`08` cover the SR OS flow; `10_netopeer2_tranche.yaml` covers the equivalent protocol path through Netopeer2. Requests and expected project behavior are authored in this repository.
