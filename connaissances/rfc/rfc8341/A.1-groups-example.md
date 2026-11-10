---
source: "rfc8341.html"
version_doc: "rfc"
rfc: 8341
section: "A.1"
titre: "<groups> Example"
pages: [50, 50]

---

<!-- page: 50 -->

# A.1. <groups> Example

There needs to be at least one <group> entry in order for any of the
access control rules to be useful.

The following XML shows arbitrary groups and is not intended to
represent any particular use case.

<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <groups>
    <group>
      <name>admin</name>
      <user-name>admin</user-name>
      <user-name>andy</user-name>
    </group>

    <group>
      <name>limited</name>
      <user-name>wilma</user-name>
      <user-name>bam-bam</user-name>
    </group>

    <group>
      <name>guest</name>
      <user-name>guest</user-name>
      <user-name>guest@example.com</user-name>
    </group>
  </groups>
</nacm>

This example shows three groups:

admin:  The "admin" group contains two users named "admin" and
   "andy".

limited:  The "limited" group contains two users named "wilma" and
   "bam-bam".

guest:  The "guest" group contains two users named "guest" and
   "guest@example.com".
