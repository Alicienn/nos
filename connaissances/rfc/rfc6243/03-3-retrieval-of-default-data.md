---
rfc: 6243
section: "3"
titre: "3. Retrieval of Default Data"
nso_version: "6.7"
---

# 3. Retrieval of Default Data

   This document defines a new parameter, called <with-defaults>, which
   can be added to specific NETCONF operation request messages to
   control how retrieval of default data is treated by the server.

   A server that implements this specification MUST accept the
   <with-defaults> parameter containing the enumeration for any of the
   default-handling modes it supports.  The <with-defaults> parameter
   contains one of the four enumerations defined in this section.

## 3.1. 'report-all' Retrieval Mode

   When data is retrieved with a <with-defaults> parameter equal to
   'report-all', all data nodes MUST be reported, including any data
   nodes considered to be default data by the server.

## 3.2. 'trim' Retrieval Mode

   When data is retrieved with a <with-defaults> parameter equal to
   'trim', data nodes MUST NOT be reported if they contain the schema
   default value.  Non-configuration data nodes containing the schema
   default value MUST NOT be reported.

## 3.3. 'explicit' Retrieval Mode

   When data is retrieved with a <with-defaults> parameter equal to
   'explicit', a data node that was set by a client to its schema
   default value MUST be reported.  A conceptual data node that would be
   set by the server to the schema default value MUST NOT be reported.
   Non-configuration data nodes containing the schema default value MUST
   be reported.

## 3.4. 'report-all-tagged' Retrieval Mode

   In addition to the basic modes, a special variant of the 'report-all'
   basic mode is available called 'report-all-tagged'.  This mode MUST
   be supported on a server if the 'also-supported' parameter in the
   :with-defaults capability contains the 'report-all-tagged' option.
   Refer to Section 4 for encoding details for this capability.

   In this mode the server returns all data nodes, just like the
   'report-all' mode, except a data node that is considered by the
   server to contain default data will include an XML attribute to
   indicate this condition.  This is useful for an application to
   determine which nodes are considered to contain default data by the
   server, within a single retrieval operation.




Bierman & Lengyel            Standards Track                    [Page 9]


RFC 6243                      with-defaults                    June 2011


   A server that supports 'report-all-tagged' MUST also accept the
   'default' XML attribute within configuration input to the
   <edit-config> or <copy-config> operations.  Refer to Section 6 for
   XML encoding details of the 'default' XML attribute.
