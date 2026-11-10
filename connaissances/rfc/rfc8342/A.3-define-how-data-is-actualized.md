---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "A.3"
titre: "Define How Data Is Actualized"
pages: [31, 31]

---

<!-- page: 31 -->

# A.3. Define How Data Is Actualized

The new datastore must specify how it interacts with other
datastores.

For example, the diagram in Section 5 depicts dynamic configuration
datastores feeding into <operational>.  How this interaction occurs
has to be defined by the particular dynamic configuration datastores.
In some cases, it may occur implicitly, as soon as the data is put
into the dynamic configuration datastore, while in other cases an
explicit action (e.g., an RPC) may be required to trigger the
application of the datastore's data.
