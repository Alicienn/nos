---
source: "rfc7950_yang_1.1.html"
version_doc: "rfc"
rfc: 7950
section: "13"
titre: "YIN"
pages: [179, 179]

---

<!-- page: 179 -->

# 13. YIN

A YANG module can be translated into an alternative XML-based syntax
called YIN.  The translated module is called a YIN module.  This
section describes bidirectional mapping rules between the two
formats.

The YANG and YIN formats contain equivalent information using
different notations.  The YIN notation enables developers to
represent YANG data models in XML and therefore use the rich set of
XML-based tools for data filtering and validation, automated
generation of code and documentation, and other tasks.  Tools like
XSLT or XML validators can be utilized.

The mapping between YANG and YIN does not modify the information
content of the model.  Comments and whitespace are not preserved.
