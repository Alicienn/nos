---
source: "rfc8341.html"
version_doc: "rfc"
rfc: 8341
section: "A.2"
titre: "Module Rule Example"
pages: [51, 52]

---

<!-- page: 51 -->

# A.2. Module Rule Example

Module rules are used to control access to all the content defined in
a specific module.  A module rule has the "module-name" leaf set but
no nodes from the "rule-type" choice set.

<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>guest-acl</name>
    <group>guest</group>

    <rule>
      <name>deny-ncm</name>
      <module-name>ietf-netconf-monitoring</module-name>
      <access-operations>*</access-operations>
      <action>deny</action>
      <comment>
          Do not allow guests any access to the NETCONF
          monitoring information.
      </comment>
    </rule>
  </rule-list>

  <rule-list>
    <name>limited-acl</name>
    <group>limited</group>

    <rule>
      <name>permit-ncm</name>
      <module-name>ietf-netconf-monitoring</module-name>
      <access-operations>read</access-operations>
      <action>permit</action>
      <comment>
          Allow read access to the NETCONF
          monitoring information.
      </comment>
    </rule>
    <rule>
      <name>permit-exec</name>
      <module-name>*</module-name>
      <access-operations>exec</access-operations>
      <action>permit</action>
      <comment>
          Allow invocation of the
          supported server operations.
      </comment>
    </rule>
  </rule-list>

<!-- page: 52 -->
  <rule-list>
    <name>admin-acl</name>
    <group>admin</group>

    <rule>
      <name>permit-all</name>
      <module-name>*</module-name>
      <access-operations>*</access-operations>
      <action>permit</action>
      <comment>
          Allow the 'admin' group complete access to all
          operations and data.
      </comment>
    </rule>
  </rule-list>
</nacm>

This example shows four module rules:

deny-ncm:  This rule prevents the "guest" group from reading any
   monitoring information in the "ietf-netconf-monitoring" YANG
   module.

permit-ncm:  This rule allows the "limited" group to read the
   "ietf-netconf-monitoring" YANG module.

permit-exec:  This rule allows the "limited" group to invoke any
   protocol operation supported by the server.

permit-all:  This rule allows the "admin" group complete access to
   all content in the server.  No subsequent rule will match for the
   "admin" group because of this module rule.
