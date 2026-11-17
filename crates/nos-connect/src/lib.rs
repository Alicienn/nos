//! Connexion aux équipements : NETCONF sur SSH, gNMI, OpenConfig, profils, notifications.

pub mod abonnements;
pub mod erreurs;
pub mod generic_cli;
pub mod generic_cli_plugin;
pub mod gnmi;
pub mod netconf_client;
pub mod netconf_transport;
pub mod notifications;
pub mod openconfig;
pub mod plugin_cli;
pub mod profil;
pub mod restconf_client;
pub mod schemas;
pub mod telnet_transport;
