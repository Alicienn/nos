---
rfc: 6241
section: "8.9.1"
titre: "Description"
nso_version: "6.7"
---
8.9.1.  Description


   The XPath capability indicates that the NETCONF peer supports the use
   of XPath expressions in the <filter> element.  XPath is described in
   [
[W3C.REC-xpath-19991116](https://www.rfc-editor.org/rfc/rfc6241.html#ref-W3C.REC-xpath-19991116)
].

   The data model used in the XPath expression is the same as that used
   in XPath 1.0 [
[W3C.REC-xpath-19991116](https://www.rfc-editor.org/rfc/rfc6241.html#ref-W3C.REC-xpath-19991116)
], with the same extension for
   root node children as used by XSLT 1.0 ([
[W3C.REC-xslt-19991116](https://www.rfc-editor.org/rfc/rfc6241.html#ref-W3C.REC-xslt-19991116)
],
   Section 3.1).  Specifically, it means that the root node MAY have any
   number of element nodes as its children.

   The XPath expression is evaluated in the following context:

   o  The set of namespace declarations are those in scope on the
      <filter> element.

   o  The set of variable bindings is defined by the data model.  If no
      such variable bindings are defined, the set is empty.

   o  The function library is the core function library, plus any
      functions defined by the data model.








[](https://www.rfc-editor.org/rfc/rfc6241)



   o  The context node is the root node.

   The XPath expression MUST return a node set.  If it does not return a
   node set, the operation fails with an "invalid-value" error.

   The response message contains the subtrees selected by the filter
   expression.  For each such subtree, the path from the data model root
   node down to the subtree, including any elements or attributes
   necessary to uniquely identify the subtree, are included in the
   response message.  Specific data instances are not duplicated in the
   response.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.9.2)
