---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.2.1"
titre: "Create New Data Resources"
pages: [118, 119]

---

<!-- page: 118 -->

# B.2.1. Create New Data Resources

To create a new "artist" resource within the "library" resource, the
client might send the following request:

   POST /restconf/data/example-jukebox:jukebox/library HTTP/1.1
   Host: example.com
   Content-Type: application/yang-data+json

   {
     "example-jukebox:artist" : [
       {
         "name" : "Foo Fighters"
       }
     ]
   }

If the resource is created, the server might respond as follows:

   HTTP/1.1 201 Created
   Date: Thu, 26 Jan 2017 20:56:30 GMT
   Server: example-server
   Location: https://example.com/restconf/data/\
       example-jukebox:jukebox/library/artist=Foo%20Fighters
   Last-Modified: Thu, 26 Jan 2017 20:56:30 GMT
   ETag: "b3830f23a4c"

<!-- page: 119 -->
To create a new "album" resource for this artist within the "jukebox"
resource, the client might send the following request:

   POST /restconf/data/example-jukebox:jukebox/\
       library/artist=Foo%20Fighters HTTP/1.1
   Host: example.com
   Content-Type: application/yang-data+xml

   <album xmlns="http://example.com/ns/example-jukebox">
     <name>Wasting Light</name>
     <year>2011</year>
   </album>

If the resource is created, the server might respond as follows:

   HTTP/1.1 201 Created
   Date: Thu, 26 Jan 2017 20:56:30 GMT
   Server: example-server
   Location: https://example.com/restconf/data/\
       example-jukebox:jukebox/library/artist=Foo%20Fighters/\
       album=Wasting%20Light
   Last-Modified: Thu, 26 Jan 2017 20:56:30 GMT
   ETag: "b8389233a4c"
