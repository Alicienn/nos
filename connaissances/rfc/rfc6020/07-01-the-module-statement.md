---
rfc: 6020
section: "7.1"
titre: "The module Statement"
nso_version: "6.7"
---
7.1.  The module Statement


   The "module" statement defines the module's name, and groups all
   statements that belong to the module together.  The "module"
   statement's argument is the name of the module, followed by a block
   of substatements that hold detailed module information.  The module
   name follows the rules for identifiers in 
Section 6.2
.









[](https://www.rfc-editor.org/rfc/rfc6020)



   Names of modules published in RFC streams [
[RFC4844](https://www.rfc-editor.org/rfc/rfc4844)
] MUST be assigned
   by IANA, see 
Section 14
.

   Private module names are assigned by the organization owning the
   module without a central registry.  It is RECOMMENDED to choose
   module names that will have a low probability of colliding with
   standard or other enterprise modules and submodules, e.g., by using
   the enterprise or organization name as a prefix for the module name.

   A module typically has the following layout:

     module <module-name> {

         // header information
         <yang-version statement>
         <namespace statement>
         <prefix statement>

         // linkage statements
         <import statements>
         <include statements>

         // meta information
         <organization statement>
         <contact statement>
         <description statement>
         <reference statement>

         // revision history
         <revision statements>

         // module definitions
         <other statements>
     }






















[](https://www.rfc-editor.org/rfc/rfc6020)




