//! NSO non-applicability justifications for the J7 scope of `nos-devices`.

// Contract WP702 §10 limits ADMINSTATE-09 to listening for notifications when the configuration is locked;
// control of transaction writes, reads and RPCs is not a behaviour delivered by this contract.
// exigence-na: NSO-DEVICE-ADMINSTATE-09 WP702 §10 only specifies listening for notifications in the config-locked state.

// Contract WP702 §2.6 reuses the encrypted credentials already present in the inventory;
// it neither specifies nor changes the storage of remote names or authentication methods.
// exigence-na: NSO-DEVICE-AUTHGROUP-06 WP702 §2.6 reuses the J1 credentials without specifying their storage.

// Contract WP702 §10 limits DATASTORE-04 to detection on running and states that candidate
// is handled by the orchestrator; copying running to candidate before an attempt is not specified here.
// exigence-na: NSO-DEVICE-DATASTORE-04 WP702 §10 only specifies running detection, candidate being the orchestrator's concern.
