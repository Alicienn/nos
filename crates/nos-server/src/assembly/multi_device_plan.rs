//! Direct edit of several devices in one transaction.
//!
//! A gate operation that touches more than one device (a RESTCONF root `PATCH`, a NETCONF
//! `edit-config` on the server tree, a JSON-RPC change set) reaches `prepare_plan` with several
//! modifications. Each one is planned against its device, and the plan handed back stands for all
//! of them: `apply_plan` runs one transaction over every device, as the candidate path does.

use std::collections::BTreeSet;
use std::sync::PoisonError;

use nos_north::errors::NorthError;
use nos_north::tls::{NorthPlan, NorthboundModification};
use nos_txn::plan::{ModificationTarget, Plan};

use nos_north::commands::Engine as _;

use super::ServerCore;

impl ServerCore {
    /// Plans a direct edit of several devices (at least two modifications, one per device).
    ///
    /// Errors: a modification of the server tree (no device) or two modifications of the same
    /// device cannot be combined into one transaction; the plan of any device that does not
    /// compute fails the whole call and nothing is registered.
    pub(super) async fn plan_multi_device(
        &self,
        modifications: Vec<NorthboundModification>,
    ) -> Result<NorthPlan, NorthError> {
        let mut seen = BTreeSet::new();
        let mut requested = Vec::with_capacity(modifications.len());
        for modification in modifications {
            let Some(id) = modification.device else {
                return Err(NorthError::Usage {
                    message:
                        "an edit of the server tree cannot be combined with device edits in one plan"
                            .to_owned(),
                });
            };
            if !seen.insert(id.as_str().to_owned()) {
                return Err(NorthError::Usage {
                    message: format!(
                        "device {id} is edited twice in one plan; combine the edits first"
                    ),
                });
            }
            requested.push((id, modification.target));
        }
        requested.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let mut plans = Vec::with_capacity(requested.len());
        for (id, target) in requested {
            plans.push(self.server.compute_plan(&id, target).await?);
        }
        let first = plans.first().cloned().ok_or_else(|| NorthError::Usage {
            message: "missing modification".to_owned(),
        })?;
        let empty = plans.iter().all(Plan::is_empty);
        let text = plans
            .iter()
            .map(nos_north::sensitive::display_plan)
            .collect::<Vec<_>>()
            .join("\n");
        let targets: Vec<_> = plans
            .iter()
            .map(|plan| {
                (
                    plan.device.clone(),
                    ModificationTarget::Wanted(plan.desired.clone()),
                )
            })
            .collect();
        let devices = plans.iter().map(|plan| plan.device.clone()).collect();
        self.multi_plans
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(first.id, targets);
        self.candidate_plan_texts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(first.id, text);
        Ok(NorthPlan {
            fingerprint: first.fingerprint,
            plan: first,
            devices,
            empty,
        })
    }
}
