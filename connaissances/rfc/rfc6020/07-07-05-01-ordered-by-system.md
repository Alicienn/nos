---
rfc: 6020
section: "7.7.5.1"
titre: "ordered-by system"
nso_version: "6.7"
---
7.7.5.1.  ordered-by system


   The entries in the list are sorted according to an unspecified order.
   Thus, an implementation is free to sort the entries in the most
   appropriate order.  An implementation SHOULD use the same order for
   the same data, regardless of how the data were created.  Using a
   deterministic order will make comparisons possible using simple tools
   like "diff".

   This is the default order.


