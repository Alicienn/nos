---
source: "rfc8341.html"
version_doc: "rfc"
rfc: 8341
section: "A.3"
titre: "Protocol Operation Rule Example"
pages: [53, 54]

---

<!-- page: 53 -->

# A.3. Protocol Operation Rule Example

Protocol operation rules are used to control access to a specific
protocol operation.

<nacm xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-acm">
  <rule-list>
    <name>guest-limited-acl</name>
    <group>limited</group>
    <group>guest</group>

    <rule>
      <name>deny-kill-session</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>kill-session</rpc-name>
      <access-operations>exec</access-operations>
      <action>deny</action>
      <comment>
        Do not allow the 'limited' group or the 'guest' group
        to kill another session.
      </comment>
    </rule>
    <rule>
      <name>deny-delete-config</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>delete-config</rpc-name>
      <access-operations>exec</access-operations>
      <action>deny</action>
      <comment>
        Do not allow the 'limited' group or the 'guest' group
        to delete any configurations.
      </comment>
    </rule>
  </rule-list>

<!-- page: 54 -->
  <rule-list>
    <name>limited-acl</name>
    <group>limited</group>

    <rule>
      <name>permit-edit-config</name>
      <module-name>ietf-netconf</module-name>
      <rpc-name>edit-config</rpc-name>
      <access-operations>exec</access-operations>
      <action>permit</action>
      <comment>
        Allow the 'limited' group to edit the configuration.
      </comment>
    </rule>
  </rule-list>
</nacm>

This example shows three protocol operation rules:

deny-kill-session:  This rule prevents the "limited" group or the
   "guest" group from invoking the NETCONF <kill-session> protocol
   operation.

deny-delete-config:  This rule prevents the "limited" group or the
   "guest" group from invoking the NETCONF <delete-config> protocol
   operation.

permit-edit-config:  This rule allows the "limited" group to invoke
   the NETCONF <edit-config> protocol operation.  This rule will have
   no real effect unless the "exec-default" leaf is set to "deny".
