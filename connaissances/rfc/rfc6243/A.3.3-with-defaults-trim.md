---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "A.3.3"
titre: "<with-defaults> = 'trim'"
pages: [24, 25]

---

<!-- page: 24 -->

# A.3.3. <with-defaults> = 'trim'

The behavior of the <with-defaults> parameter handling for the value
'trim' is demonstrated in this example.

 <rpc message-id="103"
      xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   <get>
     <filter type="subtree">
       <interfaces xmlns="http://example.com/ns/interfaces"/>
     </filter>
     <with-defaults

<!-- page: 25 -->
      xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">
       trim
     </with-defaults>
   </get>
 </rpc>

 <rpc-reply message-id="103"
            xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   <data>
     <interfaces xmlns="http://example.com/ns/interfaces">
       <interface>
         <name>eth0</name>
         <mtu>8192</mtu>
       </interface>
       <interface>
         <name>eth1</name>
       </interface>
       <interface>
         <name>eth2</name>
         <mtu>9000</mtu>
         <status>not feeling so good</status>
       </interface>
       <interface>
         <name>eth3</name>
         <status>waking up</status>
       </interface>
     </interfaces>
   </data>
 </rpc-reply>
