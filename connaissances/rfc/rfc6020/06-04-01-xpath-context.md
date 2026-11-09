---
rfc: 6020
section: "6.4.1"
titre: "XPath Context"
nso_version: "6.7"
---
6.4.1.  XPath Context


   All YANG XPath expressions share the following XPath context
   definition:

   o  The set of namespace declarations is the set of all "import"
      statements' prefix and namespace pairs in the module where the
      XPath expression is specified, and the "prefix" statement's prefix
      for the "namespace" statement's URI.

   o  Names without a namespace prefix belong to the same namespace as
      the identifier of the current node.  Inside a grouping, that
      namespace is affected by where the grouping is used (see
      
Section 7.12
).

   o  The function library is the core function library defined in
      [
XPATH
], and a function "current()" that returns a node set with
      the initial context node.

   o  The set of variable bindings is empty.









[](https://www.rfc-editor.org/rfc/rfc6020)



   The mechanism for handling unprefixed names is adopted from XPath 2.0
   [
XPATH2.0
], and helps simplify XPath expressions in YANG.  No
   ambiguity may ever arise because YANG node identifiers are always
   qualified names with a non-null namespace URI.

   The context node varies with the YANG XPath expression, and is
   specified where the YANG statement with the XPath expression is
   defined.


