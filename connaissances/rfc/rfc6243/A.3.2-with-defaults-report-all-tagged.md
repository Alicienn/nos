---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "A.3.2"
titre: "<with-defaults> = 'report-all-tagged'"
pages: [23, 24]

---

<!-- page: 23 -->

# A.3.2. <with-defaults> = 'report-all-tagged'

The behavior of the <with-defaults> parameter handling for the value
'report-all-tagged' is demonstrated in this example.  A 'tagged' data
node is an element that contains the 'default' XML attribute, set to
'true' or '1'.

The actual data nodes tagged by the server depend on the default-
handling basic mode used by the server.  Only the data nodes that are
considered to be default data will be tagged.

In this example, the server's basic mode is equal to 'trim', so all
data nodes that would contain the schema default value are tagged.
If the server's basic mode is 'explicit', then only data nodes that
are not explicitly set data are tagged.  If the server's basic mode
is 'report-all', then no data nodes are tagged.

 <rpc message-id="102"
      xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   <get>
     <filter type="subtree">
       <interfaces xmlns="http://example.com/ns/interfaces"/>
     </filter>

<!-- page: 24 -->
     <with-defaults
      xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults">
       report-all-tagged
     </with-defaults>
   </get>
 </rpc>

 <rpc-reply message-id="102"
            xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"
            xmlns:wd="urn:ietf:params:xml:ns:netconf:default:1.0">
   <data>
     <interfaces xmlns="http://example.com/ns/interfaces">
       <interface>
         <name>eth0</name>
         <mtu>8192</mtu>
         <status wd:default="true">up</status>
       </interface>
       <interface>
         <name>eth1</name>
         <mtu wd:default="true">1500</mtu>
         <status wd:default="true">up</status>
       </interface>
       <interface>
         <name>eth2</name>
         <mtu>9000</mtu>
         <status>not feeling so good</status>
       </interface>
       <interface>
         <name>eth3</name>
         <mtu wd:default="true">1500</mtu>
         <status>waking up</status>
       </interface>
     </interfaces>
   </data>
 </rpc-reply>
