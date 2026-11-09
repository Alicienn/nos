---
rfc: 6241
section: "8.6.1"
titre: "Description"
nso_version: "6.7"
---
8.6.1.  Description


   Validation consists of checking a complete configuration for
   syntactical and semantic errors before applying the configuration to
   the device.

   If this capability is advertised, the device supports the <validate>
   protocol operation and checks at least for syntax errors.  In
   addition, this capability supports the <test-option> parameter to the
   <edit-config> operation and, when it is provided, checks at least for
   syntax errors.

   Version 1.0 of this capability was defined in [
[RFC4741](https://www.rfc-editor.org/rfc/rfc4741)
].  Version 1.1
   is defined in this document, and extends version 1.0 by adding a new
   value, "test-only", to the <test-option> parameter of the
   <edit-config> operation.  For backwards compatibility with old
   clients, servers conforming to this specification MAY advertise
   version 1.0 in addition to version 1.1.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.6.2)
