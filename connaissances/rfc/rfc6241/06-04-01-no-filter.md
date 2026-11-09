---
rfc: 6241
section: "6.4.1"
titre: "No Filter"
nso_version: "6.7"
---
6.4.1.  No Filter


   Leaving out the filter on the <get> operation returns the entire data
   model.

     <rpc message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <get/>
     </rpc>

     <rpc-reply message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <data>
         <!-- ... entire set of data returned ... -->
       </data>
     </rpc-reply>


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.2)
