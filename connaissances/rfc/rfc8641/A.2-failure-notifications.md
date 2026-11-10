---
source: "rfc8641.html"
version_doc: "rfc"
rfc: 8641
section: "A.2"
titre: "Failure Notifications"
pages: [57, 58]

---

<!-- page: 57 -->

# A.2. Failure Notifications

   A subscription may be unexpectedly terminated or suspended
   independently of any RPC or configuration operation.  In such cases,
   indications of such a failure MUST be provided.  To accomplish this,
   a number of errors can be returned as part of the corresponding
   subscription state change notification.  For this purpose, the
   following error identities are introduced in this document, in
   addition to those that were already defined in [RFC8639]:

   subscription-terminated        subscription-suspended
   ---------------------------    ----------------------
    datastore-not-subscribable     period-unsupported
    unchanging-selection           update-too-big
                                   synchronization-size

<!-- page: 58 -->
Acknowledgments

   For their valuable comments, discussions, and feedback, we wish to
   acknowledge Tim Jenkins, Martin Bjorklund, Kent Watsen, Susan Hares,
   Yang Geng, Peipei Guo, Michael Scharf, Guangying Zheng, Tom Petch,
   Henk Birkholz, Reshad Rahman, Qin Wu, Rohit Ranade, and Rob Wilton.

Contributors

   The following individuals made substantial contributions to this
   document and should be considered coauthors.  Their contributions
   include information contained in the YANG module provided in
   Section 5 of this document.

   Alberto Gonzalez Prieto
   Microsoft
   Email: alberto.gonzalez@microsoft.com

   Ambika Prasad Tripathy
   Cisco Systems
   Email: ambtripa@cisco.com

   Einar Nilsen-Nygaard
   Cisco Systems
   Email: einarnn@cisco.com

   Andy Bierman
   YumaWorks
   Email: andy@yumaworks.com

   Balazs Lengyel
   Ericsson
   Email: balazs.lengyel@ericsson.com

Authors' Addresses

   Alexander Clemm
   Futurewei

   Email: ludwig@clemm.org

   Eric Voit
   Cisco Systems

   Email: evoit@cisco.com
