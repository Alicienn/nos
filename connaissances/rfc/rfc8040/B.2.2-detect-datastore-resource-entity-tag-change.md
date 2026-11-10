---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.2.2"
titre: "Detect Datastore Resource Entity-Tag Change"
pages: [119, 120]

---

<!-- page: 119 -->

# B.2.2. Detect Datastore Resource Entity-Tag Change

In this example, the server just supports the datastore last-changed
timestamp.  Assume that the client has cached the "Last-Modified"
header from the response to the previous request.  This value is used
as in the "If-Unmodified-Since" header in the following request to
patch an "album" list entry with a key value of "Wasting Light".
Only the "genre" field is being updated.

   PATCH /restconf/data/example-jukebox:jukebox/\
       library/artist=Foo%20Fighters/album=Wasting%20Light/\
       genre HTTP/1.1
   Host: example.com
   If-Unmodified-Since: Thu, 26 Jan 2017 20:56:30 GMT
   Content-Type: application/yang-data+json

   { "example-jukebox:genre" : "example-jukebox:alternative" }

<!-- page: 120 -->
In this example, the datastore resource has changed since the time
specified in the "If-Unmodified-Since" header.  The server might
respond as follows:

   HTTP/1.1 412 Precondition Failed
   Date: Thu, 26 Jan 2017 20:56:30 GMT
   Server: example-server
   Last-Modified: Thu, 26 Jan 2017 19:41:00 GMT
   ETag: "b34aed893a4c"
