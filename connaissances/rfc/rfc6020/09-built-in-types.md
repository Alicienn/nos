---
rfc: 6020
section: "9"
titre: "Built-In Types"
nso_version: "6.7"
---
9.  Built-In Types


   YANG has a set of built-in types, similar to those of many
   programming languages, but with some differences due to special
   requirements from the management information model.

   Additional types may be defined, derived from those built-in types or
   from other derived types.  Derived types may use subtyping to
   formally restrict the set of possible values.

   The different built-in types and their derived types allow different
   kinds of subtyping, namely length and regular expression restrictions
   of strings (Sections 
9.4.4
 and 
9.4.6
) and range restrictions of
   numeric types (
Section 9.2.4
).

   The lexical representation of a value of a certain type is used in
   the NETCONF messages and when specifying default values and numerical
   ranges in YANG modules.








[](https://www.rfc-editor.org/rfc/rfc6020)




