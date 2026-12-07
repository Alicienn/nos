//! XPath 1.0 extension functions exposing the transactional resource manager to pure XML templates.
//!
//! Functions registered by [`crate::template::evaluation::TemplateContext::with_resource_overlay`]:
//! - `rm-id(pool, key[, requested_id])` -> allocated integer formatted as string
//! - `rm-ip(pool, key, prefix_len[, requested_prefix])` -> allocated CIDR prefix string
//! - `rm-read-id(pool, key)` -> existing integer string, or `""` when unallocated
//! - `rm-read-ip(pool, key)` -> existing CIDR string, or `""` when unallocated
//! - `rm-ip-host(cidr, offset)` -> `offset`-th host IP address inside `cidr` (e.g. `'10.100.0.1'`).

use std::fmt;
use std::sync::{Arc, Mutex};

use nos_data::errors::XPathError;
use nos_data::xpath::{XPathContext, XPathFunction, XPathValue};

use crate::memory::IdInstance;

use super::ResourceManagerError;
use super::ip_pool::CidrPrefix;
use super::overlay::AllocationOverlay;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RmFunctionKind {
    AllocateId,
    AllocateIp,
    ReadId,
    ReadIp,
}

struct BoundRmFunction {
    kind: RmFunctionKind,
    overlay: Arc<Mutex<AllocationOverlay>>,
    fallback_owner: Option<IdInstance>,
}

impl fmt::Debug for BoundRmFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundRmFunction")
            .field("kind", &self.kind)
            .field("fallback_owner", &self.fallback_owner)
            .finish()
    }
}

impl BoundRmFunction {
    fn record_and_convert(&self, err: ResourceManagerError) -> XPathError {
        let reason = err.to_string();
        if let Ok(mut guard) = self.overlay.lock() {
            guard.set_last_xpath_error(err);
        }
        XPathError::Type { reason }
    }
}

impl XPathFunction for BoundRmFunction {
    fn call(
        &self,
        context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError> {
        match self.kind {
            RmFunctionKind::AllocateId => {
                if arguments.len() != 2 && arguments.len() != 3 {
                    return Err(XPathError::Type {
                        reason: "rm-id expects 2 or 3 arguments: (pool, key[, requested_id])"
                            .to_owned(),
                    });
                }
                let pool = arguments[0].as_chain(context)?;
                let key = arguments[1].as_chain(context)?;
                let requested = if arguments.len() == 3 {
                    let raw = arguments[2].as_chain(context)?;
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        let parsed = trimmed.parse::<u64>().map_err(|_| XPathError::Type {
                            reason: format!("rm-id requested_id '{trimmed}' is not a valid u64"),
                        })?;
                        Some(parsed)
                    }
                } else {
                    None
                };
                let mut guard = self.overlay.lock().map_err(|_| XPathError::Type {
                    reason: "resource overlay lock poisoned".to_owned(),
                })?;
                match guard.allocate_id(self.fallback_owner.as_ref(), &pool, &key, requested) {
                    Ok(value) => Ok(XPathValue::Chain(value.to_string())),
                    Err(err) => {
                        let reason = err.to_string();
                        guard.set_last_xpath_error(err);
                        Err(XPathError::Type { reason })
                    }
                }
            }
            RmFunctionKind::AllocateIp => {
                if arguments.len() != 3 && arguments.len() != 4 {
                    return Err(XPathError::Type {
                        reason: "rm-ip expects 3 or 4 arguments: (pool, key, prefix_len[, requested_prefix])"
                            .to_owned(),
                    });
                }
                let pool = arguments[0].as_chain(context)?;
                let key = arguments[1].as_chain(context)?;
                let len_raw = arguments[2].as_chain(context)?;
                let prefix_len = len_raw.trim().parse::<u8>().map_err(|_| XPathError::Type {
                    reason: format!("rm-ip prefix_len '{len_raw}' is not a valid u8"),
                })?;
                let requested = if arguments.len() == 4 {
                    let raw = arguments[3].as_chain(context)?;
                    let trimmed = raw.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                } else {
                    None
                };
                let mut guard = self.overlay.lock().map_err(|_| XPathError::Type {
                    reason: "resource overlay lock poisoned".to_owned(),
                })?;
                match guard.allocate_ip(
                    self.fallback_owner.as_ref(),
                    &pool,
                    &key,
                    prefix_len,
                    requested.as_deref(),
                ) {
                    Ok(cidr) => Ok(XPathValue::Chain(cidr.to_string())),
                    Err(err) => {
                        let reason = err.to_string();
                        guard.set_last_xpath_error(err);
                        Err(XPathError::Type { reason })
                    }
                }
            }
            RmFunctionKind::ReadId => {
                if arguments.len() != 2 {
                    return Err(XPathError::Type {
                        reason: "rm-read-id expects 2 arguments: (pool, key)".to_owned(),
                    });
                }
                let pool = arguments[0].as_chain(context)?;
                let key = arguments[1].as_chain(context)?;
                let res = {
                    let mut guard = self.overlay.lock().map_err(|_| XPathError::Type {
                        reason: "resource overlay lock poisoned".to_owned(),
                    })?;
                    guard.read_id(&pool, &key)
                };
                match res {
                    Ok(Some(v)) => Ok(XPathValue::Chain(v.to_string())),
                    Ok(None) => Ok(XPathValue::Chain(String::new())),
                    Err(err) => Err(self.record_and_convert(err)),
                }
            }
            RmFunctionKind::ReadIp => {
                if arguments.len() != 2 {
                    return Err(XPathError::Type {
                        reason: "rm-read-ip expects 2 arguments: (pool, key)".to_owned(),
                    });
                }
                let pool = arguments[0].as_chain(context)?;
                let key = arguments[1].as_chain(context)?;
                let res = {
                    let mut guard = self.overlay.lock().map_err(|_| XPathError::Type {
                        reason: "resource overlay lock poisoned".to_owned(),
                    })?;
                    guard.read_ip(&pool, &key)
                };
                match res {
                    Ok(Some(cidr)) => Ok(XPathValue::Chain(cidr.to_string())),
                    Ok(None) => Ok(XPathValue::Chain(String::new())),
                    Err(err) => Err(self.record_and_convert(err)),
                }
            }
        }
    }
}

/// Pure XPath function `rm-ip-host(cidr, offset)` computing the `offset`-th IP address inside `cidr`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RmIpHostFunction;

impl XPathFunction for RmIpHostFunction {
    fn call(
        &self,
        context: &XPathContext<'_>,
        arguments: &[XPathValue],
    ) -> Result<XPathValue, XPathError> {
        if arguments.len() != 2 {
            return Err(XPathError::Type {
                reason: "rm-ip-host expects 2 arguments: (cidr, offset)".to_owned(),
            });
        }
        let cidr_raw = arguments[0].as_chain(context)?;
        let offset_raw = arguments[1].as_chain(context)?;
        let cidr = CidrPrefix::parse(cidr_raw.trim()).map_err(|reason| XPathError::Type {
            reason: format!("rm-ip-host invalid CIDR '{cidr_raw}': {reason}"),
        })?;
        let offset = offset_raw
            .trim()
            .parse::<u128>()
            .map_err(|_| XPathError::Type {
                reason: format!("rm-ip-host offset '{offset_raw}' must be a non-negative integer"),
            })?;
        let host = cidr.host_address(offset).map_err(|err| XPathError::Type {
            reason: err.to_string(),
        })?;
        Ok(XPathValue::Chain(host))
    }
}

/// Builds the 5 resource-manager XPath functions (`rm-id`, `rm-ip`, `rm-read-id`, `rm-read-ip`,
/// `rm-ip-host`) bound to `overlay` and optional `fallback_owner`.
pub fn resource_xpath_functions(
    overlay: &Arc<Mutex<AllocationOverlay>>,
    fallback_owner: Option<IdInstance>,
) -> Vec<(&'static str, Arc<dyn XPathFunction>)> {
    let mk = |kind: RmFunctionKind| -> Arc<dyn XPathFunction> {
        Arc::new(BoundRmFunction {
            kind,
            overlay: Arc::clone(overlay),
            fallback_owner: fallback_owner.clone(),
        })
    };
    vec![
        ("rm-id", mk(RmFunctionKind::AllocateId)),
        ("rm-ip", mk(RmFunctionKind::AllocateIp)),
        ("rm-read-id", mk(RmFunctionKind::ReadId)),
        ("rm-read-ip", mk(RmFunctionKind::ReadIp)),
        ("rm-ip-host", Arc::new(RmIpHostFunction)),
    ]
}
