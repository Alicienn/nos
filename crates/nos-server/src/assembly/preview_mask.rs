//! Masking of sensitive values in the previews of services (`dry-run`, `get-modifications`).

use std::collections::BTreeSet;

use nos_data::tree::{DataTree, NodeView};
use nos_data::value::DataValue;
use nos_north::sensitive::{MASK, difference_secrets, is_sensitive, mask_values, plan_secrets};
use nos_services::cycle::PlanService;
use nos_services::memory::ModificationInstance;
use nos_services::template::evaluation::SchemasProvider;
use nos_store::engine::DeviceId;
use nos_txn::transaction::PlanTransaction;
use nos_yang::schema::NodeKind;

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

fn quote_cli_word(word: &str) -> String {
    if word.is_empty()
        || word
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '{' | '}' | ';' | '!'))
    {
        format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        word.to_owned()
    }
}

/// Renders a configuration tree into indented C-style CLI lines while replacing every sensitive
/// leaf value directly with [`MASK`] and collecting raw secret values into `secrets`.
pub(super) fn render_cli_tree_masked(
    tree: &DataTree,
    device: Option<&DeviceId>,
    secrets: &mut BTreeSet<String>,
) -> Vec<(usize, String)> {
    fn visit(
        view: NodeView<'_>,
        depth: usize,
        out: &mut Vec<(usize, String)>,
        secrets: &mut BTreeSet<String>,
    ) {
        let mut head = view.name().to_owned();
        if view.schema().kind() == NodeKind::List
            && let nos_data::path::Predicate::Keys(keys) = view.step().predicate
        {
            for (_, val) in keys {
                head.push(' ');
                head.push_str(&quote_cli_word(&val));
            }
        }
        let indent = " ".repeat(depth.saturating_mul(2));
        let mut line = format!("{indent}{head}");
        if view.schema().kind() != NodeKind::List
            && let Some(val) = view.value()
            && *val != DataValue::Empty
        {
            line.push(' ');
            if is_sensitive(&view.schema()) {
                secrets.insert(val.canonical_form());
                line.push_str(MASK);
            } else {
                line.push_str(&quote_cli_word(&val.canonical_form()));
            }
        }
        out.push((depth, line));
        let key_names: Vec<&str> = if view.schema().kind() == NodeKind::List {
            view.schema().keys().iter().map(|k| k.name()).collect()
        } else {
            Vec::new()
        };
        for child in view.children() {
            if key_names.contains(&child.name()) {
                continue;
            }
            visit(child, depth.saturating_add(1), out, secrets);
        }
    }

    let mut out = Vec::new();
    let base_depth = if let Some(id) = device {
        out.push((0, format!("devices device {id} config")));
        1
    } else {
        0
    };
    for root in tree.roots() {
        visit(root, base_depth, &mut out, secrets);
    }
    out
}

/// Renders a masked `+/-` CLI diff between `before` and `after`, keeping enclosing ancestor
/// headers for context and scrubbing any value present in `extra_secrets`.
pub(super) fn render_masked_cli_diff(
    before: &DataTree,
    after: &DataTree,
    device: Option<&DeviceId>,
    mut secrets: BTreeSet<String>,
) -> String {
    let before_lines = render_cli_tree_masked(before, device, &mut secrets);
    let after_lines = render_cli_tree_masked(after, device, &mut secrets);
    if before_lines == after_lines {
        return String::new();
    }

    // Standard dynamic-programming LCS table over line texts.
    let m = before_lines.len();
    let n = after_lines.len();
    let mut dp = vec![vec![0usize; n.saturating_add(1)]; m.saturating_add(1)];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if before_lines[i] == after_lines[j] {
                dp[i + 1][j + 1].saturating_add(1)
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Keep,
        Delete,
        Insert,
    }

    let mut ops: Vec<(Op, usize, String)> = Vec::with_capacity(m.saturating_add(n));
    let mut pairs = (0..m.saturating_add(n)).scan((0usize, 0usize), |(i, j), _| {
        if *i < m && *j < n && before_lines[*i] == after_lines[*j] {
            let item = (Op::Keep, before_lines[*i].0, before_lines[*i].1.clone());
            *i += 1;
            *j += 1;
            Some(item)
        } else if *i < m && (*j == n || dp[*i + 1][*j] >= dp[*i][*j + 1]) {
            let item = (Op::Delete, before_lines[*i].0, before_lines[*i].1.clone());
            *i += 1;
            Some(item)
        } else if *j < n {
            let item = (Op::Insert, after_lines[*j].0, after_lines[*j].1.clone());
            *j += 1;
            Some(item)
        } else {
            None
        }
    });
    ops.extend(&mut pairs);

    // Emit changed lines together with any unemitted ancestor Keep headers.
    let mut emitted_ancestors: Vec<(usize, String, bool)> = Vec::new();
    let mut out = Vec::new();
    for (op, depth, text) in ops {
        match op {
            Op::Keep => {
                emitted_ancestors.retain(|(d, _, _)| *d < depth);
                emitted_ancestors.push((depth, text, false));
            }
            Op::Delete | Op::Insert => {
                for (_, anc_text, already) in &mut emitted_ancestors {
                    if !*already {
                        out.push(format!("  {anc_text}"));
                        *already = true;
                    }
                }
                let sign = if op == Op::Delete { '-' } else { '+' };
                out.push(format!("{sign} {text}"));
            }
        }
    }
    mask_values(out.join("\n"), secrets)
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

    #[test]
    fn cli_diff_masks_sensitive_leaves_and_keeps_ancestor_context() {
        let acm = "module ietf-netconf-acm { yang-version 1.1; namespace \"urn:acm\"; prefix nacm; extension default-deny-all; }";
        let model = "module m { yang-version 1.1; namespace \"urn:m\"; prefix m; import ietf-netconf-acm { prefix nacm; }
            container system {
                leaf hostname { type string; }
                leaf secret { type string; nacm:default-deny-all; }
                leaf untouched { type string; }
            } }";
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(acm, FormatSource::Yang)
                .and_then(|b| b.add_module_text(model, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("schema"),
        );
        let mut before = DataTree::new(Arc::clone(&schema));
        for (p, v) in [
            ("/m:system/hostname", "pe1"),
            ("/m:system/secret", "old-hunter2"),
            ("/m:system/untouched", "keep"),
        ] {
            before
                .define_text(&nos_data::path::DataPath::parse(p).expect("path"), v)
                .expect("define");
        }
        let mut after = before.clone();
        for (p, v) in [
            ("/m:system/hostname", "pe1-core"),
            ("/m:system/secret", "new-hunter2"),
        ] {
            after
                .define_text(&nos_data::path::DataPath::parse(p).expect("path"), v)
                .expect("define");
        }
        let dev = DeviceId::new("r1").expect("device id");
        let diff = render_masked_cli_diff(&before, &after, Some(&dev), BTreeSet::new());
        assert!(diff.contains("  devices device r1 config"), "{diff}");
        assert!(diff.contains("    system"), "{diff}");
        assert!(diff.contains("-     hostname pe1"), "{diff}");
        assert!(diff.contains("+     hostname pe1-core"), "{diff}");
        assert!(!diff.contains("old-hunter2"), "secret leaked: {diff}");
        assert!(!diff.contains("new-hunter2"), "secret leaked: {diff}");
        assert!(!diff.contains("untouched"), "unchanged leaf shown: {diff}");

        // Adding a new secret leaf emits `+ ... ********`.
        let mut before_no_secret = DataTree::new(Arc::clone(&schema));
        before_no_secret
            .define_text(
                &nos_data::path::DataPath::parse("/m:system/hostname").expect("path"),
                "pe1",
            )
            .expect("define");
        let diff_added = render_masked_cli_diff(&before_no_secret, &after, None, BTreeSet::new());
        assert!(diff_added.contains("+   secret ********"), "{diff_added}");
        assert!(!diff_added.contains("new-hunter2"), "{diff_added}");
        assert_eq!(
            render_masked_cli_diff(&after, &after, None, BTreeSet::new()),
            ""
        );
    }
}
