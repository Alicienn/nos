//! Southbound multi-protocol adapters (`nos.adapter.v1`), supervision, built-in backends, and
//! transaction integration.

pub mod backend;
pub mod builtin;
pub mod client;
pub mod credentials;
pub mod errors;
pub mod events;
pub mod mock;
pub mod package;
pub mod participant;
pub mod protocol;
pub mod registry;
pub mod supervisor;
pub mod sync;
