---
rfc: 6020
section: "7.6.8"
titre: "Usage Example"
nso_version: "6.7"
---
7.6.8.  Usage Example


   Given the following "leaf" statement, placed in the previously
   defined "ssh" container (see 
Section 7.5.9
):

     leaf port {
         type inet:port-number;
         default 22;
         description "The port to which the SSH server listens"
     }

   A corresponding XML instance example:

     <port>2022</port>

   To set the value of a leaf with an <edit-config>:

     <rpc message-id="101"
          xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
          xmlns:nc="urn:ietf:params:xml:ns:netconf:base:1.0">
       <edit-config>
         <target>
           <running/>
         </target>
         <config>
           <system xmlns="http://example.com/schema/config">
             <services>
               <ssh>
                 <port>2022</port>
               </ssh>
             </services>
           </system>
         </config>
       </edit-config>
     </rpc>










[](https://www.rfc-editor.org/rfc/rfc6020)




