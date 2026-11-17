//! Built-in declarative TL1 adapter (`runtime.type: builtin`, `kind: tl1`).

use std::sync::Arc;

use crate::backend::AdapterBackend;
use crate::errors::AdapterError;

/// Built-in [`AdapterBackend`] speaking TL1 over TCP or SSH (`russh`) with declarative
/// YANG-to-TL1 mappings and inverse commands rollback.
pub struct Tl1Backend;

impl Tl1Backend {
    /// Creates a new built-in TL1 backend instance.
    pub fn new() -> Result<Self, AdapterError> {
        Err(AdapterError::NotSupported {
            operation: "WP1128: Tl1Backend::new".to_owned(),
        })
    }
}

/// Factory called by [`crate::builtin::create`] for `BuiltinKind::Tl1`.
pub fn create() -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    Err(AdapterError::NotSupported {
        operation: "WP1128: builtin::tl1::create".to_owned(),
    })
}
