---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.3"
titre: "Interface Example"
pages: [40, 40]

---

<!-- page: 40 -->

# C.3. Interface Example

In this section, we will use this simple interface data model:

  container interfaces {
    list interface {
      key name;
      leaf name {
        type string;
      }
      leaf description {
        type string;
      }
      leaf mtu {
        type uint16;
      }
      leaf-list ip-address {
        type inet:ip-address;
      }
    }
  }
