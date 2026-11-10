---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.2.4"
titre: "Replace a Datastore Resource"
pages: [122, 122]

---

<!-- page: 122 -->

# B.2.4. Replace a Datastore Resource

In this example, the entire configuration datastore contents are
being replaced.  Any child nodes not present in the <data> element
but present in the server will be deleted.

   PUT /restconf/data HTTP/1.1
   Host: example.com
   Content-Type: application/yang-data+xml

   <data xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf">
     <jukebox xmlns="http://example.com/ns/example-jukebox">
       <library>
         <artist>
           <name>Foo Fighters</name>
           <album>
             <name>One by One</name>
             <year>2012</year>
           </album>
         </artist>
         <artist>
           <name>Nick Cave and the Bad Seeds</name>
           <album>
             <name>Tender Prey</name>
             <year>1988</year>
           </album>
         </artist>
       </library>
     </jukebox>
   </data>
