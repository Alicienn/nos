//! NOS server: assembly of modules, configuration, observability, cluster, update, AAA wiring.

pub mod aaa_wiring;
pub mod assembly;
pub mod cluster;
pub mod config;
pub mod kickers;
mod lsa_durable;
pub mod lsa_wiring;
pub mod nacm_equipements;
pub mod observability;
pub mod operations_j7;
pub mod server_schema;
pub mod update;
