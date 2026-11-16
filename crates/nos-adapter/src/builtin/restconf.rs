//! Built-in RESTCONF adapter (`runtime.type: builtin`, `kind: restconf`).

use std::sync::Arc;

use crate::backend::AdapterBackend;
use crate::errors::AdapterError;

/// Built-in [`AdapterBackend`] wrapping `nos_connect::restconf_client::RestconfClient`.
pub struct RestconfBackend;

impl RestconfBackend {
    /// Creates a new built-in RESTCONF backend instance.
    pub fn new() -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1121: RestconfBackend::new".to_owned(),
        })
    }
}

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Restconf`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1121: builtin::restconf::create".to_owned(),
    })
}
