---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "A.3.1"
titre: "<with-defaults> = 'report-all'"
pages: [22, 23]

---

<!-- page: 22 -->

# A.3.1. <with-defaults> = 'report-all'

The behavior of the <with-defaults> parameter handling for the value
'report-all' is demonstrated in this example.

 <rpc message-id="101"
      xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   <get>
     <filter type="subtree">
       <interfaces xmlns="http://example.com/ns/interfaces"/>
     </filter>
     <with-defaults
      xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">
       report-all
     </with-defaults>
   </get>
 </rpc>

 <rpc-reply message-id="101"
            xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   <data>

<!-- page: 23 -->
     <interfaces xmlns="http://example.com/ns/interfaces">
       <interface>
         <name>eth0</name>
         <mtu>8192</mtu>
         <status>up</status>
       </interface>
       <interface>
         <name>eth1</name>
         <mtu>1500</mtu>
         <status>up</status>
       </interface>
       <interface>
         <name>eth2</name>
         <mtu>9000</mtu>
         <status>not feeling so good</status>
       </interface>
       <interface>
         <name>eth3</name>
         <mtu>1500</mtu>
         <status>waking up</status>
       </interface>
     </interfaces>
   </data>
 </rpc-reply>
