---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.1.1"
titre: "Retrieve the Top-Level API Resource"
pages: [112, 114]

---

<!-- page: 112 -->

# B.1.1. Retrieve the Top-Level API Resource

The client starts by retrieving the RESTCONF root resource:

   GET /.well-known/host-meta HTTP/1.1
   Host: example.com
   Accept: application/xrd+xml

<!-- page: 113 -->
The server might respond as follows:

   HTTP/1.1 200 OK
   Content-Type: application/xrd+xml
   Content-Length: nnn

   <XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'>
       <Link rel='restconf' href='/restconf'/>
   </XRD>

The client may then retrieve the top-level API resource, using the
root resource "/restconf".

   GET /restconf HTTP/1.1
   Host: example.com
   Accept: application/yang-data+json

The server might respond as follows:

   HTTP/1.1 200 OK
   Date: Thu, 26 Jan 2017 20:56:30 GMT
   Server: example-server
   Content-Type: application/yang-data+json

   {
     "ietf-restconf:restconf" : {
       "data" : {},
       "operations" : {},
       "yang-library-version" : "2016-06-21"
     }
   }

To request that the response content be encoded in XML, the "Accept"
header can be used, as in this example request:

   GET /restconf HTTP/1.1
   Host: example.com
   Accept: application/yang-data+xml

<!-- page: 114 -->
The server will return the same conceptual data either way, which
might be as follows:

   HTTP/1.1 200 OK
   Date: Thu, 26 Jan 2017 20:56:30 GMT
   Server: example-server
   Cache-Control: no-cache
   Content-Type: application/yang-data+xml

   <restconf xmlns="urn:ietf:params:xml:ns:yang:ietf-restconf">
     <data/>
     <operations/>
     <yang-library-version>2016-06-21</yang-library-version>
   </restconf>
