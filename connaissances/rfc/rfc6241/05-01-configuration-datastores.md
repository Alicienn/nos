---
rfc: 6241
section: "5.1"
titre: "Configuration Datastores"
nso_version: "6.7"
---
5.1.  Configuration Datastores


   NETCONF defines the existence of one or more configuration datastores
   and allows configuration operations on them.  A configuration
   datastore is defined as the complete set of configuration data that
   is required to get a device from its initial default state into a
   desired operational state.  The configuration datastore does not
   include state data or executive commands.












[](https://www.rfc-editor.org/rfc/rfc6241)



   The running configuration datastore holds the complete configuration
   currently active on the network device.  Only one configuration
   datastore of this type exists on the device, and it is always
   present.  NETCONF protocol operations refer to this datastore using
   the <running> element.

   Only the <running> configuration datastore is present in the base
   model.  Additional configuration datastores MAY be defined by
   capabilities.  Such configuration datastores are available only on
   devices that advertise the capabilities.

   The capabilities in Sections 
[8.3](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.3)
 and 
[8.7](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.7)
 define the <candidate> and
   <startup> configuration datastores, respectively.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-5.2)
