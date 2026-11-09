---
rfc: 6241
section: "8.8.3"
titre: "Capability Identifier"
nso_version: "6.7"
---
8.8.3.  Capability Identifier


   The :url capability is identified by the following capability string:

      urn:ietf:params:netconf:capability:url:1.0?scheme={name,...}

   The :url capability URI MUST contain a "scheme" argument assigned a
   comma-separated list of scheme names indicating which schemes the
   NETCONF peer supports.  For example:

      urn:ietf:params:netconf:capability:url:1.0?scheme=http,ftp,file


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.8.4)
