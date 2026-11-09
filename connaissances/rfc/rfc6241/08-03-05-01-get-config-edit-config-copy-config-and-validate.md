---
rfc: 6241
section: "8.3.5.1"
titre: "<get-config>, <edit-config>, <copy-config>, and <validate>"
nso_version: "6.7"
---
8.3.5.1.  <get-config>, <edit-config>, <copy-config>, and <validate>


   The candidate configuration can be used as a source or target of any
   <get-config>, <edit-config>, <copy-config>, or <validate> operation
   as a <source> or <target> parameter.  The <candidate> element is used
   to indicate the candidate configuration:

     <rpc message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
       <get-config>
         <source>
           <candidate/>
         </source>
       </get-config>
     </rpc>


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3.5.2)
