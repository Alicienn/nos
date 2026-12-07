//! Masking of sensitive values in the previews of services (`dry-run`, `get-modifications`).

use std::collections::BTreeSet;

use nos_north::sensitive::{difference_secrets, is_sensitive, mask_values, plan_secrets};
use nos_services::cycle::PlanService;
use nos_services::memory::ModificationInstance;
use nos_services::template::evaluation::SchemasProvider;
use nos_txn::transaction::PlanTransaction;

/// Leaf names under `/tailf-ncs:devices/authgroups` that carry southbound credentials and must
/// never appear in dry-run previews or modification summaries.
pub(super) const SENSITIVE_ONBOARDING_LEAVES: &[&str] = &[
    "remote-password",
    "remote-secondary-password",
    "private-key",
    "ssh-private-key",
    "ssh-passphrase",
    "passphrase",
];

/// Returns `true` when `leaf_name` is an onboarding credential leaf.
pub(super) fn is_sensitive_onboarding_leaf(leaf_name: &str) -> bool {
    SENSITIVE_ONBOARDING_LEAVES.contains(&leaf_name)
}

/// Replaces the sensitive values of the device changes of a service plan by the mask.
pub(super) fn mask_service_text(
    text: String,
    plan: &PlanService,
    transaction: Option<&PlanTransaction>,
    schemas: &dyn SchemasProvider,
) -> String {
    let mut secrets = BTreeSet::new();
    if let Some(transaction) = transaction {
        for device in &transaction.devices {
            plan_secrets(&device.plan, &mut secrets);
        }
    }
    for (device, difference) in plan.differences() {
        if let Some(schema) = schemas.schema(device) {
            difference_secrets(difference, &schema, &mut secrets);
        }
    }
    mask_values(text, secrets)
}

/// Replaces the sensitive values written by the modifications of an instance by the mask.
pub(super) fn mask_modifications_text(
    text: String,
    modifications: &[ModificationInstance],
    schemas: &dyn SchemasProvider,
) -> String {
    let mut secrets = BTreeSet::new();
    for modification in modifications {
        let Some(schema) = schemas.schema(&modification.device) else {
            continue;
        };
        let sensitive = modification
            .path
            .last_step()
            .is_some_and(|step| is_sensitive_onboarding_leaf(&step.name))
            || modification
                .path
                .resolve(&schema)
                .is_ok_and(|(_, node)| is_sensitive(&node));
        if sensitive {
            for value in [&modification.value, &modification.value_origin]
                .into_iter()
                .flatten()
            {
                secrets.insert(value.canonical_form());
            }
        }
    }
    mask_values(text, secrets)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use std::sync::Arc;

    struct One(Arc<YangContext>);
    impl SchemasProvider for One {
        fn schema(&self, _device: &str) -> Option<Arc<YangContext>> {
            Some(Arc::clone(&self.0))
        }
        fn profile(&self, _device: &str) -> Option<String> {
            None
        }
        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    #[test]
    fn a_secret_written_by_an_instance_is_masked_in_its_preview() {
        let acm = "module ietf-netconf-acm { yang-version 1.1; namespace \"urn:acm\"; prefix nacm; extension default-deny-all; }";
        let model = "module m { yang-version 1.1; namespace \"urn:m\"; prefix m; import ietf-netconf-acm { prefix nacm; }
            container u { leaf name { type string; } leaf pw { type string; nacm:default-deny-all; } } }";
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(acm, FormatSource::Yang)
                .and_then(|b| b.add_module_text(model, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("schema"),
        );
        let secret = |path: &str, value: &str| {
            let path = nos_data::path::DataPath::parse(path).expect("path");
            let node = path.resolve(&schema).expect("resolved").1;
            ModificationInstance {
                device: "r1".to_owned(),
                path,
                operation: nos_services::template::OperationTemplate::Merge,
                value: nos_data::value::DataValue::from_lexical(node, value).ok(),
                value_origin: None,
                position: None,
            }
        };
        let mods = [secret("/m:u/pw", "hunter2"), secret("/m:u/name", "bob")];
        let text = mask_modifications_text(
            "set pw hunter2\nset name bob\n".to_owned(),
            &mods,
            &One(Arc::clone(&schema)),
        );
        assert_eq!(text, "set pw ********\nset name bob\n");
    }
}
