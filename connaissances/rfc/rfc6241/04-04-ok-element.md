---
rfc: 6241
section: "4.4"
titre: "<ok> Element"
nso_version: "6.7"
---
4.4.  <ok> Element


   The <ok> element is sent in <rpc-reply> messages if no errors or
   warnings occurred during the processing of an <rpc> request, and no
   data was returned from the operation.  For example:

     <rpc-reply message-id="101"
                xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <ok/>
     </rpc-reply>


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-4.5)
