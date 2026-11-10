---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.2.5"
titre: "Edit a Data Resource"
pages: [122, 122]

---

<!-- page: 122 -->

# B.2.5. Edit a Data Resource

In this example, the client modifies one data node by adding an
"album" sub-resource by sending a PATCH for the data resource:

   PATCH /restconf/data/example-jukebox:jukebox/library/\
      artist=Nick%20Cave%20and%20the%20Bad%20Seeds HTTP/1.1
   Host: example.com
   Content-Type: application/yang-data+xml

   <artist xmlns="http://example.com/ns/example-jukebox">
     <name>Nick Cave and the Bad Seeds</name>
     <album>
       <name>The Good Son</name>
       <year>1990</year>
     </album>
   </artist>
