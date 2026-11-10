---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.2"
titre: "BGP Example"
pages: [37, 38]

---

<!-- page: 37 -->

# C.2. BGP Example

Consider the following fragment of a fictional BGP module:

    container bgp {
      leaf local-as {
        type uint32;
      }
      leaf peer-as {
        type uint32;
      }
      list peer {
        key name;
        leaf name {
          type inet:ip-address;
        }
        leaf local-as {
          type uint32;
          description
            "... Defaults to ../local-as.";
        }
        leaf peer-as {
          type uint32;
          description
            "... Defaults to ../peer-as.";
        }
        leaf local-port {
          type inet:port;
        }
        leaf remote-port {
          type inet:port;
          default 179;
        }
        leaf state {
          config false;
          type enumeration {
            enum init;
            enum established;
            enum closing;
          }
        }
      }
    }

In this example model, both bgp/peer/local-as and bgp/peer/peer-as
have complex hierarchical values, allowing the user to specify
default values for all peers in a single location.

<!-- page: 38 -->
The model also follows the pattern of fully integrating state
("config false") nodes with configuration ("config true") nodes.
There is no separate "bgp-state" hierarchy, with the accompanying
repetition of containment and naming nodes.  This makes the model
simpler and more readable.
