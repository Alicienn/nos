//! Acceptance tests of the declarative generic CLI plugin: pure part (WP1124T, contract WP1101 section 9).
//!
//! Everything is invented: the YANG model `example-cli-system`, the commands (`show interfaces`,
//! `ip route`, `enable secret`...) and the device texts. No vendor syntax. No network.
//!
//! Choices made by these tests where the specification leaves room (see the report):
//! - the fsm template is given inline (`template: |` block) and `Value` names map to leaves by
//!   lowercase and `_` -> `-`; table `columns` maps a header title to a leaf name;
//! - error locations look like `show[1].parser.pattern`, `errors[0]`, `prompts.user`;
//! - a device error pattern found in the text given to `parse_show` gives `CliCommandRefused`;
//! - config order: creations, then modifications, then deletions; `depends_on` orders inside a phase;
//! - `GenericCliPlugin::capabilities()` carries the declared modes; `validate` then `commit`
//!   lines make `CliPluginCapabilities::validate`.

use std::collections::hash_map::RandomState;
use std::fmt::Debug;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_connect::errors::ConnectionError;
use nos_connect::generic_cli::CliDeclaration;
use nos_connect::generic_cli_plugin::GenericCliPlugin;
use nos_connect::plugin_cli::{PluginCli, RollbackCapabilities};
use nos_data::diff::{Difference, diff};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

// ---------------------------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------------------------

const MODEL: &str = r#"
module example-cli-system {
  yang-version 1.1; namespace "urn:example:cli-system"; prefix ecs;
  container system {
    leaf hostname { type string; }
    leaf enable-secret { type string; }
  }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
      leaf oper-status { type string; }
    }
  }
  container routes {
    list route {
      key prefix;
      leaf prefix { type string; }
      leaf via { type string; }
    }
  }
}
"#;

const IFACES: &str = "/example-cli-system:interfaces/interface";
const HOSTNAME: &str = "/example-cli-system:system/hostname";
const SECRET: &str = "/example-cli-system:system/enable-secret";

/// Extraction that fails the test with a clear message.
trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: Debug> Expected<T> for Result<T, E> {
    fn expected(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("expected a success, got the error {e:?}"),
        }
    }
}

/// Error text, or a panic when the result is a success.
fn error_text<T: Debug>(r: Result<T, ConnectionError>) -> String {
    match r {
        Ok(v) => panic!("expected an error, got {v:?}"),
        Err(e) => e.to_string(),
    }
}

/// Random identifier (hexadecimal), different at each call.
fn rnd() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{:08x}", RandomState::new().hash_one(n) as u32)
}

fn schema() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(MODEL, FormatSource::Yang)
                .expected()
                .compile()
                .expected(),
        )
    })
    .clone()
}

fn path(text: &str) -> DataPath {
    DataPath::parse(text).expected()
}

fn new_tree() -> DataTree {
    DataTree::new(schema())
}

fn set(t: &mut DataTree, p: &str, value: &str) {
    t.define_text(&path(p), value).expected();
}

fn add_iface(t: &mut DataTree, name: &str, description: &str, mtu: u16) {
    let base = format!("{IFACES}[name='{name}']");
    t.create(&path(&base)).expected();
    set(t, &format!("{base}/description"), description);
    set(t, &format!("{base}/mtu"), &mtu.to_string());
}

fn add_route(t: &mut DataTree, prefix: &str, via: &str) {
    let base = format!("/example-cli-system:routes/route[prefix='{prefix}']");
    t.create(&path(&base)).expected();
    set(t, &format!("{base}/via"), via);
}

fn difference(prior: &DataTree, after: &DataTree) -> Difference {
    diff(prior, after).expected()
}

fn same(a: &DataTree, b: &DataTree) -> bool {
    diff(a, b).expected().is_empty()
}

const HEAD: &str = r#"
name: example-cli
prompts: { user: '^\S+>\s?$', privileged: '^\S+#\s?$', config: '^\S+\(config[^)]*\)#\s?$' }
paging: { prompt: '--More--', send: ' ' }
modes: @@MODES@@
errors: ['^% Invalid', '^ERROR:']
ignore: ['^! Last configuration change.*$', '^Uptime: \d+ days$']
show:
"#;

const SHOW_REGEX: &str = r#"
  - path: /example-cli-system:system/hostname
    command: "show running-config | include hostname"
    parser: { type: regex_lines, pattern: '^hostname (?P<hostname>\S+)$', leaf: hostname }
  - path: /example-cli-system:interfaces/interface
    command: "show interfaces"
    parser: { type: regex_lines, pattern: '^interface (?P<name>\S+) mtu (?P<mtu>\d+) description (?P<description>\S+)$' }
"#;

const SHOW_TABLE: &str = r#"
  - path: /example-cli-system:system/hostname
    command: "show running-config | include hostname"
    parser: { type: regex_lines, pattern: '^hostname (?P<hostname>\S+)$', leaf: hostname }
  - path: /example-cli-system:interfaces/interface
    command: "show interfaces"
    parser: { type: table, columns: { Interface: name, Status: oper-status, Mtu: mtu } }
"#;

const SHOW_FSM: &str = r#"
  - path: /example-cli-system:system/hostname
    command: "show running-config | include hostname"
    parser: { type: regex_lines, pattern: '^hostname (?P<hostname>\S+)$', leaf: hostname }
  - path: /example-cli-system:interfaces/interface
    command: "show interfaces"
    parser:
      type: fsm
      template: |
        Value Required NAME (\S+)
        Value OPER_STATUS (\S+)
        Value MTU (\d+)

        Start
          ^Interface ${NAME} is -> Continue
          ^Interface \S+ is ${OPER_STATUS} -> Details

        Details
          ^  MTU ${MTU}
          ^  End of interface -> Record Start
          ^  Discarded -> Clearall Start
"#;

const CONFIG: &str = r#"
config:
  - path: /example-cli-system:routes/route
    key: prefix
    create: ["ip route {prefix} {via}"]
    delete: ["no ip route {prefix}"]
    depends_on: ["/example-cli-system:interfaces/interface"]
  - path: /example-cli-system:interfaces/interface
    key: name
    create: ["interface {name}", " description {description}", " mtu {mtu}"]
    modify:
      description: ["interface {name}", " description {value}"]
      mtu: ["interface {name}", " mtu {value}"]
    delete: ["no interface {name}"]
    inverse:
      create: ["no interface {name}"]
      delete: ["interface {name}", " description {description}", " mtu {mtu}"]
    depends_on: []
  - path: /example-cli-system:system/hostname
    create: ["hostname {value}"]
    delete: []
  - path: /example-cli-system:system/enable-secret
    create: ["enable secret {value}"]
    delete: ["no enable secret"]
leaves: { /example-cli-system:system/enable-secret: { sensitive: true } }
"#;

const MODES_PLAIN: &str = r#"{ enter_config: ["configure terminal"], exit_config: ["end"], validate: [], commit: [], abort: [] }"#;
const MODES_NATIVE: &str = r#"{ enter_config: ["configure terminal"], exit_config: ["end"], validate: ["validate"], commit: ["commit"], abort: ["abort"] }"#;

fn yaml_with(show: &str, modes: &str) -> String {
    format!("{}{show}{CONFIG}", HEAD.replace("@@MODES@@", modes))
}

fn base_yaml() -> String {
    yaml_with(SHOW_REGEX, MODES_PLAIN)
}

fn load(yaml: &str) -> CliDeclaration {
    CliDeclaration::from_yaml(yaml).expected()
}

fn base() -> CliDeclaration {
    load(&base_yaml())
}

fn lines(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------------
// Loading and limits
// ---------------------------------------------------------------------------------------------

#[test]
fn gcl_loads_a_declaration_and_refuses_unknown_keys() {
    // exigence: NSO-DEVICE-ARBRE-11
    let plugin = GenericCliPlugin::from_declaration(base(), vec![]);
    assert_eq!(plugin.name(), "example-cli");

    let unknown = format!("{}colour_scheme_zz: dark\n", base_yaml());
    let message = error_text(CliDeclaration::from_yaml(&unknown));
    assert!(message.contains("colour_scheme_zz"), "{message}");

    let nested = base_yaml().replace(
        "type: regex_lines, pattern: '^hostname",
        "type: regex_lines, flavour: x, pattern: '^hostname",
    );
    let message = error_text(CliDeclaration::from_yaml(&nested));
    assert!(message.contains("flavour"), "{message}");

    assert!(CliDeclaration::from_yaml("name: only-a-name\n").is_err());
}

#[test]
fn gcl_invalid_regex_is_reported_with_its_location() {
    // exigence: BRIEF-SEC-1
    let broken_show = base_yaml().replace(
        "'^interface (?P<name>\\S+) mtu",
        "'^interface (?P<name>\\S+ mtu",
    );
    let message = error_text(CliDeclaration::from_yaml(&broken_show));
    assert!(message.contains("show[1].parser.pattern"), "{message}");

    let broken_error = base_yaml().replace("'^ERROR:'", "'^ERROR:(['");
    let message = error_text(CliDeclaration::from_yaml(&broken_error));
    assert!(message.contains("errors[1]"), "{message}");

    let broken_prompt = base_yaml().replace("user: '^\\S+>\\s?$'", "user: '(unclosed'");
    let message = error_text(CliDeclaration::from_yaml(&broken_prompt));
    assert!(message.contains("prompts.user"), "{message}");
}

#[test]
fn gcl_declaration_size_and_complexity_limits() {
    // exigence: BRIEF-SEC-1
    // File size: a modest comment is fine, a 2 MiB one is refused.
    let small = format!("{}\n# {}\n", base_yaml(), "x".repeat(50 * 1024));
    assert!(CliDeclaration::from_yaml(&small).is_ok());
    let huge = format!("{}\n# {}\n", base_yaml(), "x".repeat(2 * 1024 * 1024));
    assert!(CliDeclaration::from_yaml(&huge).is_err());

    // Number of rules: 20 distinct show rules are fine, 300 are refused.
    let many = |count: usize| {
        let mut show = String::from(SHOW_REGEX);
        for i in 0..count {
            show.push_str(&format!(
                "  - path: /example-cli-system:system/leaf-{i}\n    command: \"show item {i}\"\n    parser: {{ type: regex_lines, pattern: '^v (?P<leaf{i}>\\S+)$', leaf: leaf{i} }}\n"
            ));
        }
        yaml_with(&show, MODES_PLAIN)
    };
    assert!(CliDeclaration::from_yaml(&many(20)).is_ok());
    assert!(CliDeclaration::from_yaml(&many(300)).is_err());

    // Expression length: 100 characters are fine, 5,000 are refused.
    let long = |len: usize| base_yaml().replace("'^% Invalid'", &format!("'^{}'", "a".repeat(len)));
    assert!(CliDeclaration::from_yaml(&long(100)).is_ok());
    assert!(CliDeclaration::from_yaml(&long(5_000)).is_err());

    // Catastrophic backtracking pattern: the engine must return (no time threshold here).
    let evil_yaml = base_yaml().replace(
        "'^hostname (?P<hostname>\\S+)$'",
        "'^(a+)+(?P<hostname>b)$'",
    );
    let evil = load(&evil_yaml);
    let text = format!("{}c", "a".repeat(64));
    assert!(evil.parse_show(HOSTNAME, &text, &schema()).is_err());
}

// ---------------------------------------------------------------------------------------------
// Parsers
// ---------------------------------------------------------------------------------------------

#[test]
fn gcl_regex_lines_parser_extracts_named_groups_into_list_entries() {
    // exigence: NSO-DEVICE-ARBRE-09
    let (a, b) = (format!("eth{}", rnd()), format!("eth{}", rnd()));
    let (dev_a, db) = (format!("d{}", rnd()), format!("d{}", rnd()));
    let text = format!(
        "interface {a} mtu 1500 description {dev_a}\ninterface {b} mtu 9000 description {db}\n"
    );
    let got = base().parse_show(IFACES, &text, &schema()).expected();
    let mut expected = new_tree();
    add_iface(&mut expected, &a, &dev_a, 1500);
    add_iface(&mut expected, &b, &db, 9000);
    assert!(same(&got, &expected));

    let host = format!("host{}", rnd());
    let got = base()
        .parse_show(HOSTNAME, &format!("hostname {host}\n"), &schema())
        .expected();
    let mut expected = new_tree();
    set(&mut expected, HOSTNAME, &host);
    assert!(same(&got, &expected));
}

#[test]
fn gcl_table_parser_splits_columns_by_the_header() {
    // exigence: NSO-DEVICE-ARBRE-09
    let decl = load(&yaml_with(SHOW_TABLE, MODES_PLAIN));
    let (a, b) = (format!("eth{}", rnd()), format!("eth{}", rnd()));
    // Column starts: Interface at 0, Status at 22, Mtu at 34. A status may contain a space.
    let row = |name: &str, status: &str, mtu: &str| format!("{name:<22}{status:<12}{mtu}\n");
    let text = format!(
        "{:<22}{:<12}{}\n{}{}",
        "Interface",
        "Status",
        "Mtu",
        row(&a, "admin down", "1500"),
        row(&b, "up", "9000")
    );
    let got = decl.parse_show(IFACES, &text, &schema()).expected();
    let mut expected = new_tree();
    for (name, status, mtu) in [(&a, "admin down", "1500"), (&b, "up", "9000")] {
        let base = format!("{IFACES}[name='{name}']");
        expected.create(&path(&base)).expected();
        set(&mut expected, &format!("{base}/oper-status"), status);
        set(&mut expected, &format!("{base}/mtu"), mtu);
    }
    assert!(same(&got, &expected));
}

#[test]
fn gcl_fsm_parser_follows_states_and_records_rows() {
    // exigence: NSO-DEVICE-ARBRE-09
    let decl = load(&yaml_with(SHOW_FSM, MODES_PLAIN));
    let (a, b, dropped) = (
        format!("eth{}", rnd()),
        format!("eth{}", rnd()),
        format!("eth{}", rnd()),
    );
    let text = format!(
        "Interface {a} is up\n  MTU 1500\n  End of interface\n\
         Interface {dropped} is up\n  MTU 1\n  Discarded\n\
         Interface {b} is down\n  MTU 9000\n  End of interface\n"
    );
    let got = decl.parse_show(IFACES, &text, &schema()).expected();
    let mut expected = new_tree();
    for (name, status, mtu) in [(&a, "up", "1500"), (&b, "down", "9000")] {
        let base = format!("{IFACES}[name='{name}']");
        expected.create(&path(&base)).expected();
        set(&mut expected, &format!("{base}/oper-status"), status);
        set(&mut expected, &format!("{base}/mtu"), mtu);
    }
    // Continue gave NAME and OPER_STATUS from one line, Record emitted the rows,
    // Clearall dropped the unfinished third entry.
    assert!(same(&got, &expected));
}

#[test]
fn gcl_parser_output_becomes_a_validated_data_tree() {
    // exigence: NSO-DEVICE-ARBRE-09
    let name = format!("eth{}", rnd());
    let ok = format!("interface {name} mtu 1500 description x{}\n", rnd());
    assert!(base().parse_show(IFACES, &ok, &schema()).is_ok());

    // Value outside the type of the leaf (uint16).
    let too_big = format!("interface {name} mtu 99999 description x\n");
    assert!(base().parse_show(IFACES, &too_big, &schema()).is_err());

    // Leaf that is not in the schema.
    let off_schema = base_yaml().replace(
        "path: /example-cli-system:system/hostname\n    command: \"show running-config | include hostname\"\n    parser: { type: regex_lines, pattern: '^hostname (?P<hostname>\\S+)$', leaf: hostname }",
        "path: /example-cli-system:system/unknown-leaf\n    command: \"show running-config | include hostname\"\n    parser: { type: regex_lines, pattern: '^hostname (?P<unknown_leaf>\\S+)$', leaf: unknown-leaf }",
    );
    let decl = load(&off_schema);
    assert!(
        decl.parse_show(
            "/example-cli-system:system/unknown-leaf",
            "hostname r1\n",
            &schema()
        )
        .is_err()
    );

    // A path with no show rule is refused.
    assert!(
        base()
            .parse_show("/example-cli-system:routes/route", "x\n", &schema())
            .is_err()
    );
}

#[test]
fn gcl_unparsed_output_is_an_error_naming_the_first_unmatched_line() {
    // exigence: BRIEF-SEC-1
    let first_junk = format!("junk-first-{}", rnd());
    let second_junk = format!("junk-second-{}", rnd());
    let text = format!(
        "interface eth{} mtu 1500 description d\n{first_junk}\n{second_junk}\n",
        rnd()
    );
    let message = error_text(base().parse_show(IFACES, &text, &schema()));
    assert!(message.contains(&first_junk), "{message}");
    assert!(!message.contains(&second_junk), "{message}");

    // Text that matches nothing is never an empty configuration.
    let only_junk = format!("nothing-here-{}", rnd());
    let message = error_text(base().parse_show(IFACES, &format!("{only_junk}\n"), &schema()));
    assert!(message.contains(&only_junk), "{message}");
}

#[test]
fn gcl_device_error_patterns_in_output_are_detected() {
    // exigence: NSO-TXN-ATOMIQUE-02
    let reply = format!("% Invalid input detected near {}", rnd());
    match base().parse_show(IFACES, &reply, &schema()) {
        Err(ConnectionError::CliCommandRefused {
            plugin,
            line,
            response,
            ..
        }) => {
            assert_eq!(plugin, "example-cli");
            assert_eq!(line, "show interfaces");
            assert!(response.contains(&reply), "{response}");
        }
        other => panic!("expected CliCommandRefused, got {other:?}"),
    }
    // The second pattern too, found after valid lines.
    let text = format!(
        "interface eth{} mtu 1500 description d\nERROR: {}\n",
        rnd(),
        rnd()
    );
    assert!(matches!(
        base().parse_show(IFACES, &text, &schema()),
        Err(ConnectionError::CliCommandRefused { .. })
    ));
}

// ---------------------------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------------------------

#[test]
fn gcl_config_templates_render_create_modify_delete_commands_in_order() {
    // exigence: NSO-DEVICE-ARBRE-11
    let (kept, new, old) = (
        format!("eth{}", rnd()),
        format!("eth{}", rnd()),
        format!("eth{}", rnd()),
    );
    let (d1, d2, dn) = (
        format!("a{}", rnd()),
        format!("b{}", rnd()),
        format!("c{}", rnd()),
    );
    let mut prior = new_tree();
    add_iface(&mut prior, &kept, &d1, 1500);
    add_iface(&mut prior, &old, "old", 1400);
    let mut after = new_tree();
    add_iface(&mut after, &kept, &d2, 1500);
    add_iface(&mut after, &new, &dn, 9000);
    let rendered = base()
        .render_commands(&difference(&prior, &after))
        .expected();
    let expected = vec![
        format!("interface {new}"),
        format!(" description {dn}"),
        " mtu 9000".to_owned(),
        format!("interface {kept}"),
        format!(" description {d2}"),
        format!("no interface {old}"),
    ];
    assert_eq!(rendered, expected);

    // Nothing to change, nothing to send.
    assert!(
        base()
            .render_commands(&difference(&prior, &prior))
            .expected()
            .is_empty()
    );
}

#[test]
fn gcl_template_values_refuse_control_characters_and_separators() {
    // exigence: BRIEF-SEC-1
    let secret_word = format!("topsecret{}", rnd());
    for bad in ["x\nreload", "x\rreload", "x\treload", "x\u{2028}reload"] {
        let mut after = new_tree();
        add_iface(&mut after, &format!("eth{}", rnd()), bad, 1500);
        let message = error_text(base().render_commands(&difference(&new_tree(), &after)));
        assert!(
            !message.contains("reload"),
            "the value must not be echoed: {message}"
        );

        // The same for a sensitive leaf, whose value must not appear in the error.
        let mut secret_tree = new_tree();
        set(&mut secret_tree, SECRET, &format!("{secret_word}{bad}"));
        let message = error_text(base().render_commands(&difference(&new_tree(), &secret_tree)));
        assert!(!message.contains(&secret_word), "{message}");
    }
}

#[test]
fn gcl_inverse_templates_generate_reverse_commands_for_the_lines_sent() {
    // exigence: NSO-TXN-ROLLBACK-01
    let (new, old) = (format!("eth{}", rnd()), format!("eth{}", rnd()));
    let (dn, d_old) = (format!("n{}", rnd()), format!("o{}", rnd()));
    let mut prior = new_tree();
    add_iface(&mut prior, &old, &d_old, 1400);
    let mut after = new_tree();
    add_iface(&mut after, &new, &dn, 9000);
    let d = difference(&prior, &after);
    let all = base().render_commands(&d).expected();
    assert_eq!(all.len(), 4, "{all:?}");

    // Only the creation lines went out: only the creation is undone.
    let sent: Vec<String> = all[..3].to_vec();
    let inverse = base().render_inverse(&d, &sent).expected();
    assert_eq!(inverse, vec![format!("no interface {new}")]);

    // Everything went out: reverse order, the deletion is re-created from the old values.
    let inverse = base().render_inverse(&d, &all).expected();
    assert_eq!(
        inverse,
        vec![
            format!("interface {old}"),
            format!(" description {d_old}"),
            " mtu 1400".to_owned(),
            format!("no interface {new}"),
        ]
    );

    // Nothing went out: nothing to undo.
    assert!(base().render_inverse(&d, &[]).expected().is_empty());
}

#[test]
fn gcl_ordering_dependencies_are_respected() {
    // exigence: NSO-DEVICE-ARBRE-11
    let name = format!("eth{}", rnd());
    let prefix = "192.0.2.0/24";
    // The route rule is declared first but depends on the interface rule.
    let mut full = new_tree();
    add_iface(&mut full, &name, "d", 1500);
    add_route(&mut full, prefix, &name);
    let create = base()
        .render_commands(&difference(&new_tree(), &full))
        .expected();
    assert_eq!(
        create,
        vec![
            format!("interface {name}"),
            " description d".to_owned(),
            " mtu 1500".to_owned(),
            format!("ip route {prefix} {name}"),
        ]
    );
    // Deletion goes the other way round.
    let delete = base()
        .render_commands(&difference(&full, &new_tree()))
        .expected();
    assert_eq!(
        delete,
        vec![
            format!("no ip route {prefix}"),
            format!("no interface {name}")
        ]
    );

    // A dependency on a path with no rule is a declaration error.
    let dangling = base_yaml().replace(
        "depends_on: [\"/example-cli-system:interfaces/interface\"]",
        "depends_on: [\"/example-cli-system:interfaces/nothing\"]",
    );
    let message = error_text(CliDeclaration::from_yaml(&dangling));
    assert!(message.contains("nothing"), "{message}");
}

// ---------------------------------------------------------------------------------------------
// Session, modes, secrets, fingerprint
// ---------------------------------------------------------------------------------------------

#[test]
fn gcl_sensitive_leaves_become_secret_patterns() {
    // exigence: BRIEF-SEC-5
    let patterns = base().secret_patterns();
    assert!(
        patterns
            .iter()
            .any(|p| p.contains("enable secret") || p.contains("enable-secret")),
        "{patterns:?}"
    );
    assert!(
        patterns.iter().all(|p| !p.contains("hostname")),
        "a non sensitive leaf must not be masked: {patterns:?}"
    );

    // The value itself still goes to the device unchanged (masking is the session's job).
    let value = format!("pw{}", rnd());
    let mut after = new_tree();
    set(&mut after, SECRET, &value);
    let rendered = base()
        .render_commands(&difference(&new_tree(), &after))
        .expected();
    assert_eq!(rendered, vec![format!("enable secret {value}")]);

    // Leaf no longer sensitive: no pattern.
    let none = base_yaml().replace("sensitive: true", "sensitive: false");
    assert!(load(&none).secret_patterns().is_empty());
}

#[test]
fn gcl_prompts_and_paging_become_session_rules() {
    // exigence: NSO-DEVICE-AUTHGROUP-07
    let rules = base().session_rules();
    assert!(!rules.prompt.is_empty());
    assert_eq!(rules.pagination.as_deref(), Some("--More--"));
    assert_eq!(rules.pagination_response, " ");

    let other = base_yaml().replace("send: ' '", "send: 'q'");
    assert_eq!(load(&other).session_rules().pagination_response, "q");

    let no_paging = base_yaml().replace("paging: { prompt: '--More--', send: ' ' }\n", "");
    assert_eq!(load(&no_paging).session_rules().pagination, None);
}

#[test]
fn gcl_mode_commands_enter_exit_validate_commit_abort_are_declared() {
    // exigence: NSO-DEVICE-DATASTORE-07
    let plain = GenericCliPlugin::from_declaration(base(), vec![]);
    let caps = plain.capabilities();
    assert_eq!(caps.enter_config, lines(&["configure terminal"]));
    assert_eq!(caps.exit_config, lines(&["end"]));
    assert!(caps.validate.is_empty());
    assert!(plain.lines_abandoned_native().is_empty());
    // No native commit but inverse templates: rollback by inverse commands.
    assert_eq!(caps.rollback, RollbackCapabilities::InverseCommands);

    let native =
        GenericCliPlugin::from_declaration(load(&yaml_with(SHOW_REGEX, MODES_NATIVE)), vec![]);
    let caps = native.capabilities();
    assert_eq!(caps.validate, lines(&["validate", "commit"]));
    assert_eq!(native.lines_abandoned_native(), lines(&["abort"]));
    assert_eq!(caps.rollback, RollbackCapabilities::NativeCommit);

    // Neither native commit nor inverse templates: no rollback.
    let bare = base_yaml().replace(
        "    inverse:\n      create: [\"no interface {name}\"]\n      delete: [\"interface {name}\", \" description {description}\", \" mtu {mtu}\"]\n",
        "",
    );
    let bare = GenericCliPlugin::from_declaration(load(&bare), vec![]);
    assert_eq!(
        bare.capabilities().rollback,
        RollbackCapabilities::NoneValue
    );
}

#[test]
fn gcl_volatile_lines_are_ignored_for_the_fingerprint() {
    // exigence: NSO-DEVICE-CHECKSYNC-07
    let decl = base();
    let host = format!("host{}", rnd());
    let one = format!(
        "! Last configuration change at {}\nUptime: 3 days\nhostname {host}\n",
        rnd()
    );
    let two = format!(
        "! Last configuration change at {}\nUptime: 41 days\nhostname {host}\n",
        rnd()
    );
    assert_eq!(decl.fingerprint_text(&one), decl.fingerprint_text(&two));
    assert_eq!(decl.fingerprint_text(&one).len(), 64);

    let changed = format!("Uptime: 3 days\nhostname other{}\n", rnd());
    assert_ne!(decl.fingerprint_text(&one), decl.fingerprint_text(&changed));
}

// ---------------------------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------------------------

#[test]
fn gcl_rendering_and_parsing_are_deterministic() {
    // exigence: BRIEF-SIG-1
    let mut after = new_tree();
    for i in 0..5u16 {
        add_iface(
            &mut after,
            &format!("eth{i}{}", rnd()),
            &format!("d{i}"),
            1500 + i,
        );
    }
    add_route(&mut after, "192.0.2.0/24", "gw");
    let d = difference(&new_tree(), &after);
    let first = base().render_commands(&d).expected();
    let second = load(&base_yaml()).render_commands(&d).expected();
    assert_eq!(first, second);
    assert!(!first.is_empty());

    let text = format!(
        "interface a{} mtu 1500 description x\ninterface b{} mtu 9000 description y\n",
        rnd(),
        rnd()
    );
    let t1 = base().parse_show(IFACES, &text, &schema()).expected();
    let t2 = base().parse_show(IFACES, &text, &schema()).expected();
    assert!(same(&t1, &t2));
    assert_eq!(
        base().fingerprint_text(&text),
        base().fingerprint_text(&text)
    );
}
