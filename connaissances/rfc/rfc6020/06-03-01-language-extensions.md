---
rfc: 6020
section: "6.3.1"
titre: "Language Extensions"
nso_version: "6.7"
---
6.3.1.  Language Extensions


   A module can introduce YANG extensions by using the "extension"
   keyword (see 
Section 7.17
).  The extensions can be imported by other
   modules with the "import" statement (see 
Section 7.1.5
).  When an
   imported extension is used, the extension's keyword MUST be qualified
   using the prefix with which the extension's module was imported.  If
   an extension is used in the module where it is defined, the
   extension's keyword MUST be qualified with the module's prefix.









[](https://www.rfc-editor.org/rfc/rfc6020)



   Since submodules cannot include the parent module, any extensions in
   the module that need to be exposed to submodules MUST be defined in a
   submodule.  Submodules can then include this submodule to find the
   definition of the extension.

   If a YANG compiler does not support a particular extension, which
   appears in a YANG module as an unknown-statement (see 
Section 12
),
   the entire unknown-statement MAY be ignored by the compiler.


