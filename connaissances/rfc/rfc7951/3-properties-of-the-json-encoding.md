---
rfc: 7951
section: "3. Properties of the JSON Encoding"
titre: "Properties of the JSON Encoding"
nso_version: "6.7"
---


# 3. Properties of the JSON Encoding

This document defines JSON encoding for YANG data trees and their
subtrees.  It is always assumed that the top-level structure in JSON-
encoded data is an object.

Instances of YANG data nodes (leafs, containers, leaf-lists, lists,
anydata nodes, and anyxml nodes) are encoded as members of a JSON
object, i.e., name/value pairs.  Section 4 defines how the name part
is formed, and the following sections deal with the value part.  The
encoding rules are identical for all types of data trees, i.e.,
configuration data, state data, parameters of RPC operations,
actions, and notifications.

With the exception of "anydata" encoding (Section 5.5), all rules in
this document are also applicable to YANG 1.0 [RFC6020].

Unlike XML element content, JSON values carry partial type
information (number, string, boolean).  The JSON encoding is defined
so that this information is never in conflict with the data type of
the corresponding YANG leaf or leaf-list.

With the exception of anyxml and schema-less anydata nodes, it is
possible to map a JSON-encoded data tree to XML encoding as defined
in [RFC7950], and vice versa.  However, such conversions require the
YANG data model to be available.

In order to achieve maximum interoperability while allowing
implementations to use a variety of existing JSON parsers, the JSON
encoding rules follow, as much as possible, the constraints of the
I-JSON (Internet JSON) restricted profile [RFC7493].  Section 7
discusses I-JSON conformance in more detail.
