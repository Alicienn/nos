//! Connection to devices: NETCONF over SSH, gNMI, OpenConfig, profiles, notifications.

pub mod errors;
pub mod generic_cli;
pub mod generic_cli_plugin;
pub mod gnmi;
pub mod local_schemas;
pub mod netconf_client;
pub mod netconf_transport;
pub mod notifications;
pub mod openconfig;
pub mod plugin_cli;
pub mod profil_genere;
pub mod profile;
pub mod restconf_client;
pub mod schemas;
pub mod subscriptions;
pub mod telnet_transport;
