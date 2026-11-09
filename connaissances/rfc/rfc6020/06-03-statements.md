---
rfc: 6020
section: "6.3"
titre: "Statements"
nso_version: "6.7"
---
6.3.  Statements


   A YANG module contains a sequence of statements.  Each statement
   starts with a keyword, followed by zero or one argument, followed
   either by a semicolon (";") or a block of substatements enclosed
   within braces ("{ }"):

     statement = keyword [argument] (";" / "{" *statement "}")

   The argument is a string, as defined in 
Section 6.1.2
.


