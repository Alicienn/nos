//! Trusted in-process built-in adapters (`runtime.type: builtin`: `cli`, `tl1`, `restconf`).
//!
//! Built-in adapters run in the same OS process as NOS with **no process isolation**.

pub mod cli;
pub mod restconf;
pub mod tl1;
pub mod tl1_codec;

use std::sync::Arc;

use crate::backend::AdapterBackend;
use crate::errors::AdapterError;
use crate::package::BuiltinKind;

/// Instantiates a built-in [`AdapterBackend`] for the requested [`BuiltinKind`].
///
/// ```no_run
/// use nos_adapter::builtin::create;
/// use nos_adapter::package::BuiltinKind;
///
/// let _ = create(BuiltinKind::Cli);
/// ```
pub fn create(kind: BuiltinKind) -> Result<Arc<dyn AdapterBackend>, AdapterError> {
    match kind {
        BuiltinKind::Cli => cli::create(),
        BuiltinKind::Restconf => restconf::create(),
        BuiltinKind::Tl1 => Err(AdapterError::NotSupported {
            operation: "WP1126: builtin::create".to_owned(),
        }),
    }
}
