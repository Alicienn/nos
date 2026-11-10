---
source: "rfc7950_yang_1.1.html"
version_doc: "rfc"
rfc: 7950
section: "9"
titre: "Built-In Types"
pages: [141, 141]

---

<!-- page: 141 -->

# 9. Built-In Types

YANG has a set of built-in types, similar to those of many
programming languages, but with some differences due to special
requirements from the management information model.

Additional types may be defined that are derived from those built-in
types or from other derived types.  Derived types may use subtyping
to formally restrict the set of possible values.

The different built-in types and their derived types allow different
kinds of subtyping, namely length and regular expression restrictions
of strings (Sections 9.4.4 and 9.4.5) and range restrictions of
numeric types (Section 9.2.4).

The lexical representation of a value of a certain type is used in
the XML encoding and when specifying default values and numerical
ranges in YANG modules.
