---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.3.5"
titre: "\"point\" Parameter"
pages: [133, 133]

---

<!-- page: 133 -->

# B.3.5. "point" Parameter

In this example, the client is inserting a new song entry in the
"Foo-One" playlist after the first song.

Request from client:

   POST /restconf/data/example-jukebox:jukebox/\
       playlist=Foo-One?insert=after&point=\
       %2Fexample-jukebox%3Ajukebox\
       %2Fplaylist%3DFoo-One%2Fsong%3D1 HTTP/1.1
   Host: example.com
   Content-Type: application/yang-data+json

   {
     "example-jukebox:song" : [
        {
          "index" : 2,
          "id" : "/example-jukebox:jukebox/library\
             /artist[name='Foo Fighters']\
             /album[name='Wasting Light']\
             /song[name='Bridge Burning']"
        }
      ]
   }

Response from server:

   HTTP/1.1 201 Created
   Date: Thu, 26 Jan 2017 20:56:30 GMT
   Server: example-server
   Last-Modified: Thu, 26 Jan 2017 20:56:30 GMT
   Location: https://example.com/restconf/data/\
       example-jukebox:jukebox/playlist=Foo-One/song=2
   ETag: "abcada438af"
