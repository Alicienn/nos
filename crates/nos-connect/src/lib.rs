//! Connexion aux équipements : NETCONF sur SSH, gNMI, OpenConfig, profils, notifications.

pub mod subscriptions;
pub mod errors;
pub mod gnmi;
pub mod netconf_client;
pub mod netconf_transport;
pub mod notifications;
pub mod openconfig;
pub mod plugin_cli;
pub mod profile;
pub mod profil_genere;
pub mod schemas;
