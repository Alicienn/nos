---
source: "rfc7950_yang_1.1.html"
version_doc: "rfc"
rfc: 7950
section: "6"
titre: "YANG Syntax"
pages: [44, 44]

---

<!-- page: 44 -->

# 6. YANG Syntax

The YANG syntax is similar to that of SMIng [RFC3780] and programming
languages like C and C++.  This C-like syntax was chosen specifically
for its readability, since YANG values the time and effort of the
readers of models above those of modules writers and YANG tool-chain
developers.  This section introduces the YANG syntax.

Legal characters in YANG modules are the Unicode and ISO/IEC 10646
[ISO.10646] characters, including tab, carriage return, and line feed
but excluding the other C0 control characters, the surrogate blocks,
and the noncharacters.  The character syntax is formally defined by
the rule "yang-char" in Section 14.

YANG modules and submodules are stored in files using the UTF-8
[RFC3629] character encoding.

Lines in a YANG module end with a carriage return-line feed
combination or with a line feed alone.  A carriage return that is not
followed by a line feed may only appear inside a quoted string
(Section 6.1.3).  Note that carriage returns and line feeds that
appear inside quoted strings become part of the value of the string
without modification; the value of a multi-line quoted string
contains the same form of line ends as those lines of the YANG
module.
