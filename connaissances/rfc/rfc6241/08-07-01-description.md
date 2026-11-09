---
rfc: 6241
section: "8.7.1"
titre: "Description"
nso_version: "6.7"
---
8.7.1.  Description


   The device supports separate running and startup configuration
   datastores.  The startup configuration is loaded by the device when
   it boots.  Operations that affect the running configuration will not
   be automatically copied to the startup configuration.  An explicit
   <copy-config> operation from the <running> to the <startup> is used
   to update the startup configuration to the current contents of the








[](https://www.rfc-editor.org/rfc/rfc6241)



   running configuration.  NETCONF protocol operations refer to the
   startup datastore using the <startup> element.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7.2)
