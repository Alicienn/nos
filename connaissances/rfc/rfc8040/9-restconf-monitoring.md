---
rfc: 8040
section: "9. RESTCONF Monitoring"
titre: "RESTCONF Monitoring"
nso_version: "6.7"
---


# 9. RESTCONF Monitoring

The "ietf-restconf-monitoring" module provides information about the
RESTCONF protocol capabilities and event streams available from the
server.  A RESTCONF server MUST implement the
"ietf-restconf-monitoring" module.

YANG tree diagram for the "ietf-restconf-monitoring" module:

   +--ro restconf-state
      +--ro capabilities
      |  +--ro capability*   inet:uri
      +--ro streams
         +--ro stream* [name]
            +--ro name                        string
            +--ro description?                string
            +--ro replay-support?             boolean
            +--ro replay-log-creation-time?   yang:date-and-time
            +--ro access* [encoding]
               +--ro encoding  string
               +--ro location  inet:uri
