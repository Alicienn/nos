//! NOS server: assembly of modules, configuration, observability, cluster, update, AAA wiring.

pub mod aaa_wiring;
pub mod assembly;
pub mod cluster;
pub mod cluster_admin;
pub mod config;
pub mod kickers;
mod lsa_durable;
pub mod lsa_wiring;
pub mod mcp_wiring;
pub mod nacm_equipements;
pub mod observability;
pub mod operations_j7;
pub mod proposals_wiring;
pub mod server_schema;
pub mod update;
pub mod users_sync;
pub mod waves_wiring;
