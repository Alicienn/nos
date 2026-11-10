---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "7"
titre: "Error Reporting"
pages: [73, 74]

---

<!-- page: 73 -->

# 7. Error Reporting

HTTP status codes are used to report success or failure for RESTCONF
operations.  The error information that NETCONF error responses
contain in the <rpc-error> element is adapted for use in RESTCONF,
and <errors> data tree information is returned for the "4xx" and
"5xx" classes of status codes.

Since an operation resource is defined with a YANG "rpc" statement
and an action is defined with a YANG "action" statement, a mapping
from the NETCONF <error-tag> value to the HTTP status code is needed.
The specific error-tag and response code to use are specific to the
data model and might be contained in the YANG "description" statement
for the "action" or "rpc" statement.

<!-- page: 74 -->
           +-------------------------+------------------+
           | error-tag               | status code      |
           +-------------------------+------------------+
           | in-use                  | 409              |
           |                         |                  |
           | invalid-value           | 400, 404, or 406 |
           |                         |                  |
           | (request) too-big       | 413              |
           |                         |                  |
           | (response) too-big      | 400              |
           |                         |                  |
           | missing-attribute       | 400              |
           |                         |                  |
           | bad-attribute           | 400              |
           |                         |                  |
           | unknown-attribute       | 400              |
           |                         |                  |
           | bad-element             | 400              |
           |                         |                  |
           | unknown-element         | 400              |
           |                         |                  |
           | unknown-namespace       | 400              |
           |                         |                  |
           | access-denied           | 401 or 403       |
           |                         |                  |
           | lock-denied             | 409              |
           |                         |                  |
           | resource-denied         | 409              |
           |                         |                  |
           | rollback-failed         | 500              |
           |                         |                  |
           | data-exists             | 409              |
           |                         |                  |
           | data-missing            | 409              |
           |                         |                  |
           | operation-not-supported | 405 or 501       |
           |                         |                  |
           | operation-failed        | 412 or 500       |
           |                         |                  |
           | partial-operation       | 500              |
           |                         |                  |
           | malformed-message       | 400              |
           +-------------------------+------------------+

               Mapping from <error-tag> to Status Code
