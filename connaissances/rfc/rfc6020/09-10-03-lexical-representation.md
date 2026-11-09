---
rfc: 6020
section: "9.10.3"
titre: "Lexical Representation"
nso_version: "6.7"
---
9.10.3.  Lexical Representation


   An identityref is encoded as the referred identity's qualified name
   as defined in [
XML-NAMES
].  If the prefix is not present, the
   namespace of the identityref is the default namespace in effect on
   the element that contains the identityref value.

   When an identityref is given a default value using the "default"
   statement, the identity name in the default value MAY have a prefix.
   If a prefix is present on the identity name, it refers to an identity
   defined in the module that was imported with that prefix.  Otherwise,
   an identity with the matching name MUST be defined in the current
   module or an included submodule.


