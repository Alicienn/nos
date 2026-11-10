---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "B"
titre: "Example of an Ephemeral Dynamic Configuration Datastore"
pages: [32, 33]

---

<!-- page: 32 -->

# Appendix B. Example of an Ephemeral Dynamic Configuration Datastore

This section defines documentation for an example dynamic
configuration datastore using the guidelines provided in Appendix A.
For brevity, only a terse example is provided; it is expected that a
standalone RFC would be written when this type of scenario is fully
considered.

This example defines a dynamic configuration datastore called
"ephemeral", which is loosely modeled after the work done in the I2RS
Working Group.

+--------------------+----------------------------------------------+
| Name               | Value                                        |
+--------------------+----------------------------------------------+
| Name               | ephemeral                                    |
|                    |                                              |
| YANG modules       | all (default)                                |
|                    |                                              |
| YANG nodes         | all "config true" data nodes                 |
|                    |                                              |
| How applied        | changes automatically propagated to          |
|                    | <operational>                                |
|                    |                                              |
| Protocols          | NETCONF/RESTCONF (default)                   |
|                    |                                              |
| Defining YANG      | "example-ds-ephemeral"                       |
| module             |                                              |
+--------------------+----------------------------------------------+

           Properties of the Example "ephemeral" Datastore

<!-- page: 33 -->
module example-ds-ephemeral {
  yang-version 1.1;
  namespace "urn:example:ds-ephemeral";
  prefix eph;

  import ietf-datastores {
    prefix ds;
  }
  import ietf-origin {
    prefix or;
  }

  // datastore identity
  identity ds-ephemeral {
    base ds:dynamic;
    description
      "The ephemeral dynamic configuration datastore.";
  }

  // origin identity
  identity or-ephemeral {
    base or:dynamic;
    description
      "Denotes data from the ephemeral dynamic configuration
       datastore.";
  }
}
