---
rfc: 6020
section: "7.2"
titre: "The submodule Statement"
nso_version: "6.7"
---
7.2.  The submodule Statement


   While the primary unit in YANG is a module, a YANG module can itself
   be constructed out of several submodules.  Submodules allow a module
   designer to split a complex model into several pieces where all the
   submodules contribute to a single namespace, which is defined by the
   module that includes the submodules.

   The "submodule" statement defines the submodule's name, and groups
   all statements that belong to the submodule together.  The
   "submodule" statement's argument is the name of the submodule,
   followed by a block of substatements that hold detailed submodule
   information.  The submodule name follows the rules for identifiers in
   
Section 6.2
.

   Names of submodules published in RFC streams [
[RFC4844](https://www.rfc-editor.org/rfc/rfc4844)
] MUST be
   assigned by IANA, see 
Section 14
.

   Private submodule names are assigned by the organization owning the
   submodule without a central registry.  It is RECOMMENDED to choose
   submodule names that will have a low probability of colliding with
   standard or other enterprise modules and submodules, e.g., by using
   the enterprise or organization name as a prefix for the submodule
   name.
































[](https://www.rfc-editor.org/rfc/rfc6020)



   A submodule typically has the following layout:

     submodule <module-name> {

         <yang-version statement>

         // module identification
         <belongs-to statement>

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




