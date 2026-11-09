---
rfc: 8040
section: "5. Messages"
titre: "Messages"
nso_version: "6.7"
---


# 5. Messages

The RESTCONF protocol uses HTTP messages.  A single HTTP message
corresponds to a single protocol method.  Most messages can perform a
single task on a single resource, such as retrieving a resource or
editing a resource.  The exception is the PATCH method, which allows
multiple datastore edits within a single message.
