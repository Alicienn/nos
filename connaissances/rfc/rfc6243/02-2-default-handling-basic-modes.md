---
rfc: 6243
section: "2"
titre: "2. Default-Handling Basic Modes"
nso_version: "6.7"
---

# 2. Default-Handling Basic Modes

   Not all server implementations treat default data in the same way.
   Instead of forcing a single implementation strategy, this document
   allows a server to advertise a particular style of default-handling,
   and the client can adjust accordingly.  Client implementations are
   expected to be powerful enough to support all three of the server
   basic default-handling modes.

   NETCONF servers report default data in different ways.  This document
   specifies three standard default-handling basic modes that a server
   implementer may choose from:

   o  report-all

   o  trim

   o  explicit

   A server MUST select one of the three basic modes defined in this
   section for handling default data.

## 2.1. 'report-all' Basic Mode

   A server that uses the 'report-all' basic mode does not consider any
   data node to be default data, even schema default data.

### 2.1.1. 'report-all' Basic Mode Retrieval

   When data is retrieved from a server using the 'report-all' basic
   mode, and the <with-defaults> parameter is not present, all data
   nodes MUST be reported.

### 2.1.2. 'report-all' <with-defaults> Retrieval

   If the 'report-all' basic mode is used by the server, then the server
   MUST support the <with-defaults> parameter with a value equal to
   'report-all', as specified in Section 3.1.

### 2.1.3. 'report-all' <edit-config> and <copy-config> Behavior

   The server MUST consider every data node to exist, even those
   containing a schema default value.  A valid 'create' operation
   attribute for a data node that contains its schema default value MUST



Bierman & Lengyel            Standards Track                    [Page 6]


RFC 6243                      with-defaults                    June 2011


   fail with a 'data-exists' error-tag.  A valid 'delete' operation
   attribute for a data node that contains its schema default value MUST
   succeed, even though the data node is immediately replaced by the
   server with the default value.

   A server that uses the 'report-all' basic mode has no concept of a
   default node, so the 'report-all-tagged' <with-defaults> retrieval
   mode is not relevant.  There will never be any tagged nodes, since
   there are no nodes that are omitted in a basic-mode retrieval
   operation.  If the 'default' attribute is present in any
   configuration data, the server MUST return an <rpc-error> response
   with an 'unknown-attribute' error-tag.

## 2.2. 'trim' Basic Mode

   A server that uses the 'trim' basic mode MUST consider any data node
   set to its schema default value to be default data.

### 2.2.1. 'trim' Basic Mode Retrieval

   When data is retrieved from a server using the 'trim' basic mode, and
   the <with-defaults> parameter is not present, data nodes MUST NOT be
   reported if they contain the schema default value.  Non-configuration
   data nodes containing the schema default value MUST NOT be reported.

### 2.2.2. 'trim' <with-defaults> Retrieval

   If the 'trim' basic mode is used by the server, then the server MUST
   support the <with-defaults> parameter with a value equal to 'trim',
   as specified in Section 3.2.

### 2.2.3. 'trim' <edit-config> and <copy-config> Behavior

   The server MUST consider any data node that does not contain its
   schema default value to exist.  A valid 'create' operation attribute
   for a data node that has a schema default value defined MUST succeed.
   A valid 'delete' operation attribute for a missing data node that has
   a schema default value MUST fail.  The server MUST return an
   <rpc-error> response with a 'data-missing' error-tag.

   If a client sets a data node to its schema default value, using any
   valid operation, it MUST succeed, although the data node MUST NOT be
   saved in the NETCONF configuration datastore.  This has the same
   effect as removing the data node and treating it as default data.

   If the server supports the 'report-all-tagged' value for the
   <with-defaults> parameter, then the 'default' attribute MUST be




Bierman & Lengyel            Standards Track                    [Page 7]


RFC 6243                      with-defaults                    June 2011


   accepted in configuration input, as described in Section 4.5.1 and
   Section 4.5.2.

## 2.3. 'explicit' Basic Mode

   A server that uses the 'explicit' basic mode MUST consider any data
   node that is not explicitly set data to be default data.

### 2.3.1. 'explicit' Basic Mode Retrieval

   When data is retrieved from a server using the 'explicit' basic mode,
   and the <with-defaults> parameter is not present, data nodes MUST be
   reported if explicitly set by the client, even if they contain the
   schema default value.  Non-configuration data nodes containing the
   schema default value MUST be reported.

### 2.3.2. 'explicit' <with-defaults> Retrieval

   If the 'explicit' basic mode is used by the server, the server MUST
   support the <with-defaults> parameter with a value equal to
   'explicit', as specified in Section 3.3.

### 2.3.3. 'explicit' <edit-config> and <copy-config> Behavior

   The server considers any data node that is explicitly set data to
   exist.  A valid 'create' operation attribute for a data node that has
   been set by a client to its schema default value MUST fail with a
   'data-exists' error-tag.  A valid 'create' operation attribute for a
   data node that has been set by the server to its schema default value
   MUST succeed.  A valid 'delete' operation attribute for a data node
   that has been set by a client to its schema default value MUST
   succeed.  A valid 'delete' operation attribute for a data node that
   has been set by the server to its schema default value MUST fail with
   a 'data-missing' error-tag.

   If the server supports the 'report-all-tagged' retrieval mode in its
   :with-defaults capability, then the 'default' attribute MUST be
   accepted in configuration input.  If all NETCONF <edit-config> or
   <copy-config> parameters are valid, then the server will treat a
   tagged data node (i.e., the 'default' attribute set to 'true' or '1')
   as a request to return that node to default data.  If this request is
   valid within the context of the requested NETCONF operation, then the
   data node is removed and returned to its default value.  The data
   node within the NETCONF message MUST contain a value in this case,
   which MUST be equal to the schema default value.  If not, the server
   MUST return an <rpc-error> response with an 'invalid-value' error-
   tag.




Bierman & Lengyel            Standards Track                    [Page 8]


RFC 6243                      with-defaults                    June 2011
