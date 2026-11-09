---
rfc: 6020
section: "9.3"
titre: "The decimal64 Built-In Type"
nso_version: "6.7"
---
9.3.  The decimal64 Built-In Type


   The decimal64 type represents a subset of the real numbers, which can
   be represented by decimal numerals.  The value space of decimal64 is
   the set of numbers that can be obtained by multiplying a 64-bit
   signed integer by a negative power of ten, i.e., expressible as
   "i x 10^-n" where i is an integer64 and n is an integer between 1 and
   18, inclusively.


