---
rfc: 6241
section: "6.4.2"
titre: "Empty Filter"
nso_version: "6.7"
---
6.4.2.  Empty Filter


   An empty filter will select nothing because no content match or
   selection nodes are present.  This is not an error.  The <filter>
   element's "type" attribute used in these examples is discussed
   further in 
[Section 7.1](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.1)
.

     <rpc message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <get>
         <filter type="subtree">
         </filter>
       </get>
     </rpc>









[](https://www.rfc-editor.org/rfc/rfc6241)



     <rpc-reply message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <data>
       </data>
     </rpc-reply>


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-6.4.3)
