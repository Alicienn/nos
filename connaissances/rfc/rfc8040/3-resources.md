---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "3"
titre: "Resources"
pages: [17, 17]

---

<!-- page: 17 -->

# 3. Resources

The RESTCONF protocol operates on a hierarchy of resources, starting
with the top-level API resource itself (Section 3.1).  Each resource
represents a manageable component within the device.

A resource can be considered as a collection of data and the set of
allowed methods on that data.  It can contain nested child resources.
The child resource types and the methods allowed on them are specific
to the data model.

A resource has a representation associated with a media type
identifier, as represented by the "Content-Type" header field in the
HTTP response message.  A resource has one or more representations,
each associated with a different media type.  When a representation
of a resource is sent in an HTTP message, the associated media type
is given in the "Content-Type" header.  A resource can contain zero
or more nested resources.  A resource can be created and deleted
independently of its parent resource, as long as the parent resource
exists.

The RESTCONF resources are accessed via a set of URIs defined in this
document.  The set of YANG modules supported by the server will
determine the data-model-specific RPC operations, top-level data
nodes, and event notification messages supported by the server.

The RESTCONF protocol does not include a data resource discovery
mechanism.  Instead, the definitions within the YANG modules
advertised by the server are used to construct an RPC operation or
data resource identifier.
