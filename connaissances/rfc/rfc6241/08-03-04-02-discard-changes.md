---
rfc: 6241
section: "8.3.4.2"
titre: "<discard-changes>"
nso_version: "6.7"
---
8.3.4.2.  <discard-changes>


   If the client decides that the candidate configuration is not to be
   committed, the <discard-changes> operation can be used to revert the
   candidate configuration to the current running configuration.











[](https://www.rfc-editor.org/rfc/rfc6241)



     <rpc message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <discard-changes/>
     </rpc>

   This operation discards any uncommitted changes by resetting the
   candidate configuration with the content of the running
   configuration.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.5)
