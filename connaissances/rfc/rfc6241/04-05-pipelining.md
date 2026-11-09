---
rfc: 6241
section: "4.5"
titre: "Pipelining"
nso_version: "6.7"
---
4.5.  Pipelining


   NETCONF <rpc> requests MUST be processed serially by the managed
   device.  Additional <rpc> requests MAY be sent before previous ones
   have been completed.  The managed device MUST send responses only in
   the order the requests were received.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-5)
