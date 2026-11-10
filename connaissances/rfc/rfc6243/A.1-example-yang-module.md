---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "A.1"
titre: "Example YANG Module"
pages: [20, 21]

---

<!-- page: 20 -->

# A.1. Example YANG Module

The following YANG module defines an example interfaces table to
demonstrate how the <with-defaults> parameter behaves for a specific
data model.

Note that this is not a real module, and implementation of this
module is not required for conformance to the :with-defaults
capability, defined in Section 4.  This module is not to be
registered with IANA, and is not considered to be a code component.
It is intentionally very terse, and includes few descriptive
statements.

  module example {

  namespace "http://example.com/ns/interfaces";

  prefix exam;

  typedef status-type {
     description "Interface status";
     type enumeration {
       enum ok;
       enum 'waking up';
       enum 'not feeling so good';
       enum 'better check it out';
       enum 'better call for help';
     }
     default ok;
  }

  container interfaces {
      description "Example interfaces group";

      list interface {
        description "Example interface entry";
        key name;

        leaf name {
          description
            "The administrative name of the interface.
             This is an identifier that is only unique
             within the scope of this list, and only
             within a specific server.";
          type string {

<!-- page: 21 -->
            length "1 .. max";
          }
        }

        leaf mtu {
          description
            "The maximum transmission unit (MTU) value assigned to
             this interface.";
          type uint32;
          default 1500;
        }

        leaf status {
          description
            "The current status of this interface.";
          type status-type;
          config false;
        }
      }
    }
  }
