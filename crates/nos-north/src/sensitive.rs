//! Masking of sensitive leaves in what the northbound interfaces show.
//!
//! A leaf is **sensitive** when its type is a `crypt-hash` (RFC 7317) or one of the NSO encrypted
//! string types, or when the model marks it with `tailf:suppress-echo` or `nacm:default-deny-all`.
//! Reads omit such leaves (the contract of [`crate::tls::Core`]: secrets never leave in clear), and
//! the textual previews of a plan (`dry-run`, `commit dry-run`) replace their values by [`MASK`].

use std::collections::BTreeSet;

use nos_data::diff::ChangeKind;
use nos_data::path::DataPath;
use nos_data::tree::{DataTree, NodeView};
use nos_txn::plan::Plan;
use nos_yang::schema::{NodeKind, NodeSchema};

/// Text that replaces a secret value in a preview.
pub const MASK: &str = "********";

/// `true` for a leaf or leaf-list the model marks as sensitive.
///
/// ```
/// // The predicate works on a schema node; see `mask_tree` for a complete example.
/// assert_eq!(nos_north::sensitive::MASK, "********");
/// ```
fn has_extension_in_ancestors(node: &NodeSchema<'_>, pairs: &[(&str, &str)]) -> bool {
    let mut current = Some(*node);
    while let Some(item) = current {
        if pairs
            .iter()
            .any(|(module, name)| item.extension(module, name).is_some())
        {
            return true;
        }
        current = item.parent();
    }
    false
}

/// `true` for a leaf or leaf-list the model marks as sensitive (directly or inherited from an
/// ancestor container or list).
pub fn is_sensitive(node: &NodeSchema<'_>) -> bool {
    if !matches!(node.kind(), NodeKind::Leaf | NodeKind::LeavesList) {
        return false;
    }
    let typed = node
        .leaf_type()
        .and_then(|leaf_type| leaf_type.typedef_name())
        .is_some_and(|name| {
            name.ends_with("crypt-hash")
                || name.contains("encrypted-string")
                || name.contains("digest-string")
        });
    typed
        || has_extension_in_ancestors(
            node,
            &[
                ("nacm", "default-deny-all"),
                ("ietf-netconf-acm", "default-deny-all"),
                ("tailf", "suppress-echo"),
                ("tailf-common", "suppress-echo"),
            ],
        )
}

/// Removes every sensitive leaf from a tree read for a client.
pub fn mask_tree(mut tree: DataTree) -> DataTree {
    let hidden: Vec<DataPath> = tree
        .browse()
        .filter(|(_, view)| view.value().is_some() && is_sensitive(&view.schema()))
        .map(|(path, _)| path)
        .collect();
    for path in hidden {
        // A key leaf cannot be removed alone; the error is ignored on purpose.
        let _ = tree.delete(&path);
    }
    tree
}

fn collect(view: &NodeView<'_>, secrets: &mut BTreeSet<String>) {
    if let Some(value) = view.value()
        && is_sensitive(&view.schema())
    {
        secrets.insert(value.canonical_form());
    }
    for child in view.children() {
        collect(&child, secrets);
    }
}

/// Adds to `secrets` the sensitive values a difference carries (modified, created or deleted).
pub fn difference_secrets(
    difference: &nos_data::diff::Difference,
    schema: &nos_yang::context::YangContext,
    secrets: &mut BTreeSet<String>,
) {
    for change in difference.changes() {
        match &change.kind {
            ChangeKind::ModifiedValue { prior, after } => {
                if change
                    .path
                    .resolve(schema)
                    .is_ok_and(|(_, node)| is_sensitive(&node))
                {
                    secrets.insert(prior.canonical_form());
                    secrets.insert(after.canonical_form());
                }
            }
            ChangeKind::Created { content, .. } => collect(&content.view(), secrets),
            ChangeKind::Deleted { old, .. } => collect(&old.view(), secrets),
            _ => {}
        }
    }
}

/// Adds to `secrets` every sensitive value of a plan: the wanted tree and the changes.
pub fn plan_secrets(plan: &Plan, secrets: &mut BTreeSet<String>) {
    for (_, view) in plan.desired.browse() {
        if let Some(value) = view.value()
            && is_sensitive(&view.schema())
        {
            secrets.insert(value.canonical_form());
        }
    }
    difference_secrets(&plan.difference, plan.desired.schema(), secrets);
}

/// Text of a plan (`Plan::display`) where the value of every sensitive leaf is replaced by
/// [`MASK`]: the wanted tree, the changes and the native payload are all covered.
pub fn display_plan(plan: &Plan) -> String {
    let mut secrets = BTreeSet::new();
    plan_secrets(plan, &mut secrets);
    mask_values(plan.display(), secrets)
}

/// Same as [`display_plan`] for the plans of a transaction (`PlanTransaction::display`).
pub fn display_transaction(transaction: &nos_txn::transaction::PlanTransaction) -> String {
    let mut secrets = BTreeSet::new();
    for device in &transaction.devices {
        plan_secrets(&device.plan, &mut secrets);
    }
    mask_values(transaction.display(), secrets)
}

/// The native payload of a plan as text, with secret values replaced by [`MASK`].
pub fn native_text(plan: &Plan) -> String {
    let mut secrets = BTreeSet::new();
    plan_secrets(plan, &mut secrets);
    mask_values(String::from_utf8_lossy(plan.native()).into_owned(), secrets)
}

/// Replaces each secret (longest first) by [`MASK`] in `text`.
pub fn mask_values(mut text: String, secrets: BTreeSet<String>) -> String {
    let mut ordered: Vec<String> = secrets.into_iter().filter(|s| !s.is_empty()).collect();
    ordered.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    for secret in ordered {
        text = text.replace(&secret, MASK);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_replaced_longest_first() {
        let secrets: BTreeSet<String> = ["abc", "abcdef"].iter().map(|s| (*s).to_owned()).collect();
        let text = mask_values("pw=abcdef other=abc".to_owned(), secrets);
        assert_eq!(text, "pw=******** other=********");
    }

    fn schema() -> std::sync::Arc<nos_yang::context::YangContext> {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let acm = "module ietf-netconf-acm { yang-version 1.1; namespace \"urn:ietf:params:xml:ns:yang:ietf-netconf-acm\"; prefix nacm; extension default-deny-all; }";
        let tailf = "module tailf-common { yang-version 1.1; namespace \"http://tail-f.com/yang/common\"; prefix tailf; extension suppress-echo { argument value; } }";
        let model = "module m { yang-version 1.1; namespace \"urn:m\"; prefix m; import ietf-netconf-acm { prefix nacm; } import tailf-common { prefix tailf; }
            container user { leaf name { type string; } leaf shown { type string; }
              leaf secret { type string; nacm:default-deny-all; }
              leaf typed { type string; tailf:suppress-echo \"true\"; } } }";
        std::sync::Arc::new(
            ContextBuilder::new()
                .add_module_text(acm, FormatSource::Yang)
                .and_then(|b| b.add_module_text(tailf, FormatSource::Yang))
                .and_then(|b| b.add_module_text(model, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("test schema"),
        )
    }

    #[test]
    fn sensitive_leaves_are_removed_from_a_read_tree() {
        let mut tree = DataTree::new(schema());
        for (leaf, value) in [
            ("name", "bob"),
            ("shown", "visible"),
            ("secret", "hunter2"),
            ("typed", "topsecret"),
        ] {
            let path = DataPath::parse(&format!("/m:user/{leaf}")).expect("valid path");
            tree.define_text(&path, value).expect("leaf defined");
        }
        let masked = mask_tree(tree);
        let present = |leaf: &str| {
            masked
                .obtain(&DataPath::parse(&format!("/m:user/{leaf}")).expect("valid path"))
                .is_some()
        };
        assert!(present("name") && present("shown"));
        assert!(!present("secret"), "default-deny-all leaf must be hidden");
        assert!(!present("typed"), "suppress-echo leaf must be hidden");
    }

    #[test]
    fn empty_secret_is_ignored() {
        let secrets: BTreeSet<String> = [String::new()].into_iter().collect();
        assert_eq!(mask_values("keep".to_owned(), secrets), "keep");
    }

    #[test]
    fn inherited_container_extensions_mark_descendant_leaves_sensitive() {
        use nos_yang::context::{ContextBuilder, FormatSource};
        let acm = "module ietf-netconf-acm { yang-version 1.1; namespace \"urn:ietf:params:xml:ns:yang:ietf-netconf-acm\"; prefix nacm; extension default-deny-all; }";
        let tailf = "module tailf-common { yang-version 1.1; namespace \"http://tail-f.com/yang/common\"; prefix tailf; extension suppress-echo { argument value; } }";
        let model = "module m { yang-version 1.1; namespace \"urn:m\"; prefix m; import ietf-netconf-acm { prefix nacm; } import tailf-common { prefix tailf; }
            container authgroups {
              nacm:default-deny-all;
              list group {
                key name;
                leaf name { type string; }
                leaf remote-password { type string; }
              }
            }
            container quiet {
              tailf:suppress-echo \"true\";
              leaf token { type string; }
            }
            container open {
              leaf public { type string; }
            } }";
        let compiled = match ContextBuilder::new()
            .add_module_text(acm, FormatSource::Yang)
            .and_then(|b| b.add_module_text(tailf, FormatSource::Yang))
            .and_then(|b| b.add_module_text(model, FormatSource::Yang))
            .and_then(ContextBuilder::compile)
        {
            Ok(c) => std::sync::Arc::new(c),
            Err(e) => panic!("schema compile failed: {e}"),
        };
        let mut tree = DataTree::new(compiled);
        for (p, v) in [
            ("/m:authgroups/group[name='g1']/remote-password", "s3cr3t"),
            ("/m:quiet/token", "tok123"),
            ("/m:open/public", "hello"),
        ] {
            let Ok(path) = DataPath::parse(p) else {
                panic!("invalid path {p}");
            };
            assert!(tree.define_text(&path, v).is_ok());
        }
        let masked = mask_tree(tree);
        let Ok(pw_path) = DataPath::parse("/m:authgroups/group[name='g1']/remote-password") else {
            panic!("invalid pw_path");
        };
        let Ok(tok_path) = DataPath::parse("/m:quiet/token") else {
            panic!("invalid tok_path");
        };
        let Ok(pub_path) = DataPath::parse("/m:open/public") else {
            panic!("invalid pub_path");
        };
        assert!(masked.obtain(&pw_path).is_none());
        assert!(masked.obtain(&tok_path).is_none());
        assert!(masked.obtain(&pub_path).is_some());
    }
}
