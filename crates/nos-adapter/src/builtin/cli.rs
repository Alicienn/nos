//! Built-in declarative CLI adapter (`runtime.type: builtin`, `kind: cli`).

use std::sync::Arc;

use crate::backend::AdapterBackend;
use crate::errors::AdapterError;

/// Built-in [`AdapterBackend`] driving generic CLI devices over SSH or Telnet via
/// `nos_connect::generic_cli_plugin::GenericCliPlugin` and `SessionCliSupervisee`.
pub struct CliBackend;

impl CliBackend {
    /// Creates a new built-in CLI backend instance.
    pub fn new() -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1126: CliBackend::new".to_owned(),
        })
    }
}

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Cli`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1126: builtin::cli::create".to_owned(),
    })
}
