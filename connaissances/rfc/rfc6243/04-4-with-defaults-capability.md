---
rfc: 6243
section: "4"
titre: "4. With-defaults Capability"
nso_version: "6.7"
---

# 4. With-defaults Capability

## 4.1. Overview

   The :with-defaults capability indicates which default-handling basic
   mode is supported by the server.  It may also indicate support for
   additional defaults retrieval modes.  These retrieval modes allow a
   NETCONF client to control whether default data is returned by the
   server.  The capability affects both configuration and state data
   (while acknowledging that the usage of default values for state data
   is less prevalent).  Sending of default data is controlled for each
   individual operation separately.

   A NETCONF server implementing the :with-defaults capability:

   o  MUST indicate its basic mode behavior by including the 'basic-
      mode' parameter in the capability URI, as defined in Section 4.3.

   o  MUST support the YANG module defined in Section 5 for the default-
      handling mode indicated by the 'basic-mode' parameter.

   o  SHOULD support the YANG module in Section 5 for the default-
      handling mode identified by the 'report-all' or 'report-all-
      tagged' enumeration value.

   o  If the 'report-all-tagged' default-handling mode is supported,
      then the 'default' attribute MUST be supported.

   o  MAY support the YANG module in Section 5 for additional default-
      handling modes.

## 4.2. Dependencies

   None.

## 4.3. Capability Identifier

   urn:ietf:params:netconf:capability:with-defaults:1.0

   The identifier MUST have a parameter: "basic-mode".  This indicates
   how the server will treat default data, as defined in Section 2.  The
   allowed values of this parameter are 'report-all', 'trim', and
   'explicit', as defined in Section 2.



Bierman & Lengyel            Standards Track                   [Page 10]


RFC 6243                      with-defaults                    June 2011


   The identifier MAY have another parameter: "also-supported".  This
   parameter indicates which additional enumeration values (besides the
   basic-mode enumeration) the server will accept for the
   <with-defaults> parameter in Section 5.  The value of the parameter
   is a comma-separated list of one or more modes that are supported
   besides the mode indicated in the 'basic-mode' parameter.  Possible
   modes are 'report-all', 'report-all-tagged', 'trim', and 'explicit',
   as defined in Section 3.

   Note that this protocol capability URI is separate from the YANG
   module capability URI for the YANG module in Section 5.  A server
   that implements this module MUST also advertise a YANG module
   capability URI according to the rules specified in [RFC6020].

   Examples:

   urn:ietf:params:netconf:capability:with-defaults:1.0?basic-
   mode=explicit

   urn:ietf:params:netconf:capability:with-defaults:1.0?basic-
   mode=explicit&also-supported=report-all,report-all-tagged

## 4.4. New Operations

   None.

## 4.5. Modifications to Existing Operations

### 4.5.1. <get>, <get-config>, and <copy-config> Operations

   A new <with-defaults> XML element is added to the input for the
   <get>, <get-config>, and <copy-config> operations.  If the
   <with-defaults> element is present, it controls the reporting of
   default data.  The server MUST return default data in the NETCONF
   <rpc-reply> messages according to the value of this element, if the
   server supports the specified retrieval mode.

   This parameter only controls these specified retrieval operations,
   and does not impact any other operations or the non-volatile storage
   of configuration data.

   The <with-defaults> element is defined in the XML namespace for the
   ietf-netconf-with-defaults.yang module in Section 5, not the XML
   namespace for the <get>, <get-config>, and <copy-config> operations.

   Allowed values of the with-defaults element are taken from the 'with-
   defaults-type' typedef in Section 5.  The allowed values for a
   particular server are restricted to the values that the server



Bierman & Lengyel            Standards Track                   [Page 11]


RFC 6243                      with-defaults                    June 2011


   indicates it supports within the :with-defaults capability, in the
   'basic-mode' and 'also-supported' parameters.

   If an unsupported value is used, the NETCONF server MUST return an
   <rpc-error> response with an 'invalid-value' error-tag.

   If the <with-defaults> element is not present, the server MUST follow
   its basic mode behavior as indicated by the :with-defaults capability
   identifier's 'basic-mode' parameter, defined in Section 4.3.

   The <get> and <get-config> operations support a separate filtering
   mechanism, using the <filter> parameter.  The defaults filtering is
   conceptually done before the <filter> parameter is processed.  For
   example, if the <with-defaults> parameter is equal to 'report-all',
   then the <filter> parameter is conceptually applied to all data nodes
   and all default data.

   The <copy-config> operation is only affected by the <with-defaults>
   parameter if the target of the operation is specified with the <url>
   parameter.  If the target is a NETCONF configuration datastore (i.e.,
   running, candidate, or startup), the <with-defaults> parameter has no
   effect.  The server MUST use its basic mode when copying data to a
   NETCONF configuration datastore.  If the <with-defaults> parameter is
   present in this case, it MUST be silently ignored by the server.

   If the server supports the 'report-all-tagged' mode, then the
   'default' attribute defined in Section 6 also impacts the
   <copy-config> operation.  If the 'default' attribute is present and
   set to 'true' or '1', then the server MUST treat the new data node as
   a request to return that node to its default value (i.e., remove it
   from the configuration datastore).  The data node within the NETCONF
   message MUST contain a value in this case, which MUST be equal to the
   schema default value.  If not, the server MUST return an <rpc-error>
   response with an 'invalid-value' error-tag.

### 4.5.2. <edit-config> Operation

   The <edit-config> operation has several editing modes.  The 'create'
   and 'delete' editing operations are affected by the default-handling
   basic mode.  The other enumeration values for the NETCONF operation
   attribute are not affected.

   If the operation attribute contains the value 'create', and the data
   node already exists in the target configuration datastore, then the
   server MUST return an <rpc-error> response with an 'invalid-value'
   error-tag.





Bierman & Lengyel            Standards Track                   [Page 12]


RFC 6243                      with-defaults                    June 2011


   If the client sets a data node to its schema default value, the
   server MUST accept the request if it is valid.  The server MUST keep
   or discard the new value based on its default-handling basic mode.
   For the 'trim' basic mode, all schema default values are discarded;
   otherwise, a client-provided schema default value is saved in a
   NETCONF configuration datastore.

   If the server supports the 'report-all-tagged' mode, then the
   'default' attribute defined in Section 6 also impacts the
   <edit-config> operation.  If the 'default' attribute is present and
   set to 'true' or '1', then the server MUST treat the new data node as
   a request to return that node to its default value (i.e., remove it
   from the configuration datastore).  The data node within the NETCONF
   message MUST contain a value in this case, which MUST be equal to the
   schema default value.  If not, the server MUST return an <rpc-error>
   response with an 'invalid-value' error-tag.

   If the 'default' attribute is present, then the effective operation
   for the target data node MUST be 'create', 'merge', or 'replace'.  If
   not, then the server MUST return an <rpc-error> response with an
   'invalid-value' error-tag.  For example, if 'create' is the effective
   operation, then the create request must be valid on its own (e.g.,
   current data node MUST NOT exist).  The procedure for determining the
   effective operation is defined in [RFC6241].  It is derived from the
   'default-operation' parameter and/or any operation attributes that
   are present in the data node or any of its ancestor nodes, within the
   <edit-config> request.

### 4.5.3. Other Operations

   Other operations that return configuration data SHOULD also handle
   default data according to the rules set in this document, and
   explicitly state this in their documentation.  If this is not
   specified in the document defining the respective operation, the
   default-handling rules described herein do not affect these
   operations.

## 4.6. Interactions with Other Capabilities

   None.
