//! Locked acceptance tests (WP418T): parsing of the lines of the C-style interactive CLI and
//! completion from YANG (`parse_line`, `complete_now`, `targeted_device`).
//!
//! Written against the WP402 CONTRACT (types and grammar of `cli_interactive/analysis.rs`) and the WP418T
//! spec. Everything is pure: no network, no core. The example schemas are written here (no Cisco
//! or NSO content) and loaded by the context constructor of `nos-yang`.
//!
//! Example schema:
//! - module `example`: root container `example` (the word `example` of the example lines) > `top` (leaves `name`,
//!   `note`, `description`, `active` (`empty`), `verbose` (`boolean`), `priorite` (`uint8`), `mode`
//!   (enum), leaf-list `tags`, choice `ip` / `host`, lists `item` (key `name`, action `restart_server`),
//!   `link` (keys `de` and `to`), `port` (integer key `id`), container `state` in `config false`);
//!   root container `common`;
//! - module `aut`: roots `common` (same name as that of `example`) and `zone` (unique name);
//! - module `ncs`: `devices/device[name]` (the devices);
//! - device schema (module `eq`): `interfaces/interface[name]`.
//!
//! Deviations from the WP418T spec, all justified in the report `agentwork/reports/wp418t.md`:
//! - the word `example` of the example lines is a root container of module `example` (path
//!   `/example:example/top/...`): `example` is also a prefix of `exit`, so the exact match must win;
//! - the list `item` has a text key (`a`); the integer ranges apply to the list `port`;
//! - the contract has no type for an action, a multiple target, `display`, `tab`, `select`,
//!   `include -c`, a multi-valued leaf, and `parse_line` does not receive the
//!   configuration (`*`, existing keys): these cases are tested by `is_ok` / `is_err` only.

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use nos_data::path::DataPath;
    use nos_north::cli_interactive::analysis::{
        AnalysisError, CliCommand, CliContext, ModeCli, OutputFilter, Proposal, ProposalKind,
        SourceShow, complete_now, parse_line, targeted_device,
    };
    use nos_north::tls::NorthboundTarget;
    use nos_store::engine::{CommitNumber, DeviceId};
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use proptest::prelude::{ProptestConfig, Strategy, any, prop, prop_assert, proptest};

    const YANG_EXAMPLE: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:test:ex";
  prefix ex;

  container ex {
    description "Root of the example.";
    container top {
      description "Main container.";
      leaf name { type string; description "Name of the top. Second sentence ignored."; }
      leaf note { type string; description "Free note."; }
      leaf description { type string; description "Free text."; }
      leaf actif { type empty; description "Activity flag."; }
      leaf verbeux { type boolean; description "Mode bavard."; }
      leaf priorite { type uint8; description "Priority from 0 to 255."; }
      leaf mode {
        type enumeration { enum normal; enum maintenance; enum arret; }
        description "Operating mode.";
      }
      leaf-list tags { type string; description "Tags."; }
      choice adresse {
        leaf ip { type string; description "IP address."; }
        leaf hote { type string; description "Host name."; }
      }
      list item {
        key "nom";
        description "Named elements.";
        leaf nom { type string; description "Name of the element."; }
        leaf mtu { type uint16; description "Maximum size."; }
        leaf actif { type empty; description "Actif."; }
        leaf description { type string; description "Free text."; }
        action redemarrer {
          description "Restarts the element.";
          input { leaf delai { type uint8; description "Delay in seconds."; } }
          output { leaf accepte { type boolean; } }
        }
      }
      list lien {
        key "de vers";
        description "Links between two elements.";
        leaf de { type string; description "Origin."; }
        leaf vers { type string; description "Destination."; }
        leaf cout { type uint32; description "Cost."; }
      }
      list port {
        key "id";
        description "Numbered ports.";
        leaf id { type uint32; description "Number."; }
        leaf mtu { type uint16; description "Maximum size."; }
      }
      container etat {
        config false;
        description "Operational state.";
        leaf compteur { type uint32; description "Counter."; }
      }
    }
  }
  container commun {
    description "Shared root (module ex).";
    leaf v1 { type string; description "Value 1."; }
  }
}
"#;

    const YANG_AUT: &str = r#"
module aut {
  yang-version 1.1;
  namespace "urn:test:aut";
  prefix aut;

  container commun {
    description "Shared root (module aut).";
    leaf v2 { type string; description "Value 2."; }
  }
  container zone {
    description "Single zone.";
    leaf x { type uint8; description "Value x."; }
  }
}
"#;

    const YANG_NCS: &str = r#"
module ncs {
  yang-version 1.1;
  namespace "urn:test:ncs";
  prefix ncs;

  container devices {
    description "Devices.";
    list device {
      key "name";
      description "A device.";
      leaf name { type string; description "Name of the device."; }
      leaf comment { type string; description "Comment."; }
    }
  }
}
"#;

    const YANG_DEV: &str = r#"
module eq {
  yang-version 1.1;
  namespace "urn:test:eq";
  prefix eq;

  container interfaces {
    description "Interfaces.";
    list interface {
      key "name";
      description "An interface.";
      leaf name { type string; description "Name."; }
      leaf mtu { type uint16; description "Maximum size."; }
    }
  }
}
"#;

    /// Schema of the server (modules `example`, `aut`, `ncs`).
    fn server() -> &'static YangContext {
        static S: OnceLock<YangContext> = OnceLock::new();
        S.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(YANG_EXAMPLE, FormatSource::Yang)
                .and_then(|b| b.add_module_text(YANG_AUT, FormatSource::Yang))
                .and_then(|b| b.add_module_text(YANG_NCS, FormatSource::Yang))
                .and_then(ContextBuilder::compile)
                .expect("example server schema")
        })
    }

    /// Schema of a device (module `eq`).
    fn device() -> &'static YangContext {
        static S: OnceLock<YangContext> = OnceLock::new();
        S.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(YANG_DEV, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("example device schema")
        })
    }

    fn cfg() -> CliContext {
        CliContext {
            mode: ModeCli::Configuration,
            position: None,
        }
    }

    fn op() -> CliContext {
        CliContext::new()
    }

    /// Normalized path of the server (via the M2 resolution of the schema).
    fn server_path(text: &str) -> DataPath {
        DataPath::parse(text)
            .and_then(|c| c.resolve(server()).map(|(n, _)| n))
            .expect("example server path")
    }

    fn target(text: &str) -> NorthboundTarget {
        NorthboundTarget::Server(server_path(text))
    }

    fn id(text: &str) -> DeviceId {
        DeviceId::new(text).expect("example identifier")
    }

    fn analysis(line: &str, ctx: &CliContext) -> Result<CliCommand, AnalysisError> {
        parse_line(line, ctx, server(), None)
    }

    fn ok(line: &str, ctx: &CliContext) -> CliCommand {
        match analysis(line, ctx) {
            Ok(c) => c,
            Err(e) => panic!("line {line:?} should be accepted: {e}"),
        }
    }

    fn err(line: &str, ctx: &CliContext) -> AnalysisError {
        match analysis(line, ctx) {
            Err(e) => e,
            Ok(c) => panic!("line {line:?} should be rejected, got {c:?}"),
        }
    }

    fn define(path: &str, value: Option<&str>) -> CliCommand {
        CliCommand::Define {
            target: target(path),
            value: value.map(str::to_owned),
        }
    }

    /// `(source, target, filters)` of a `show`.
    fn show(c: &CliCommand) -> (SourceShow, Option<NorthboundTarget>, Vec<OutputFilter>) {
        match c {
            CliCommand::Show {
                source,
                target,
                filters,
                ..
            } => (*source, target.clone(), filters.clone()),
            other => panic!("a show was expected, got {other:?}"),
        }
    }

    fn filters(line: &str) -> Vec<OutputFilter> {
        show(&ok(line, &op())).2
    }

    /// Path and value written by a `Define`, on a single text (the contract does not fix whether the
    /// value of a `leaf-list` is in the path or in the value).
    fn written(c: &CliCommand) -> String {
        match c {
            CliCommand::Define { target, value } => {
                format!("{} {}", target.path(), value.clone().unwrap_or_default())
            }
            other => panic!("a Define was expected, got {other:?}"),
        }
    }

    fn texts(proposals: &[Proposal]) -> Vec<String> {
        proposals.iter().map(|p| p.text.clone()).collect()
    }

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    fn propose(line: &str, ctx: &CliContext) -> Vec<Proposal> {
        complete_now(line, ctx, server(), None)
    }

    /// Text of the proposals and their help, in lowercase (to search for the expected type in it).
    fn complete_text(proposals: &[Proposal]) -> String {
        proposals
            .iter()
            .map(|x| format!("{} {}", x.text, x.help.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    }

    fn is_sorted(v: &[String]) -> bool {
        v.windows(2).all(|w| w[0] <= w[1])
    }

    const BOUND: Duration = Duration::from_secs(5);

    // ------------------------------------------------------------------ analysis, configuration

    #[test]
    fn parse_leaf_assignment() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Multiple spaces between words have no effect.
        assert_eq!(
            ok("  ex   top  name   R1  ", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // One word more than the leaf takes is an error at the extra word.
        let e = err("ex top name R1 R2", &cfg());
        assert_eq!(e.position, "ex top name R1 ".len());
    }

    #[test]
    fn parse_list_one_key() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top item a mtu 1500", &cfg()),
            define("/ex:ex/top/item[nom='a']/mtu", Some("1500"))
        );
        // The key is read after the list name, not after the leaf.
        assert_eq!(
            ok("ex top item b mtu 1400", &cfg()),
            define("/ex:ex/top/item[nom='b']/mtu", Some("1400"))
        );
    }

    #[test]
    fn parse_list_two_keys() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(
            ok("ex top lien a b cout 5", &cfg()),
            define("/ex:ex/top/lien[de='a'][vers='b']/cout", Some("5"))
        );
        // The order of the keys is that of `key`: (a, b) and (b, a) are two distinct entries.
        assert_eq!(
            ok("ex top lien b a cout 5", &cfg()),
            define("/ex:ex/top/lien[de='b'][vers='a']/cout", Some("5"))
        );
        // Only one of two keys: error (the second key is missing at the end of the line).
        let e = err("ex top lien a", &cfg());
        assert!(e.position <= "ex top lien a".len());
    }

    #[test]
    fn parse_list_entry_in_sub_mode() {
        // exigence: NSO-CLI-CONFIG-13
        assert_eq!(
            ok("ex top item a", &cfg()),
            define("/ex:ex/top/item[nom='a']", None)
        );
        assert_eq!(
            ok("ex top lien a b", &cfg()),
            define("/ex:ex/top/lien[de='a'][vers='b']", None)
        );
        // A container alone: entry into the container, without value.
        assert_eq!(ok("ex top", &cfg()), define("/ex:ex/top", None));
    }

    #[test]
    fn parse_deletion_no() {
        // exigence: NSO-CLI-CONFIG-13
        assert_eq!(
            ok("no ex top item a", &cfg()),
            CliCommand::Delete {
                target: target("/ex:ex/top/item[nom='a']")
            }
        );
        assert_eq!(
            ok("no ex top name", &cfg()),
            CliCommand::Delete {
                target: target("/ex:ex/top/name")
            }
        );
        // `no` alone: error.
        assert!(analysis("no", &cfg()).is_err());
    }

    #[test]
    fn parse_leaf_list() {
        // exigence: NSO-CLI-CONFIG-01
        // One value: it appears in the path (`tags[.='rouge']`) or in the value.
        let sole = ok("ex top tags rouge", &cfg());
        assert!(written(&sole).contains("rouge"), "{}", written(&sole));
        // Two values in brackets: accepted. The contract has no form for several values: only `Ok` is
        // checked (see the report).
        assert!(analysis("ex top tags [ rouge vert ]", &cfg()).is_ok());
        assert!(analysis("ex top tags [rouge vert]", &cfg()).is_ok());
    }

    #[test]
    fn parse_leaf_empty() {
        // exigence: NSO-CLI-CONFIG-01
        assert_eq!(ok("ex top actif", &cfg()), define("/ex:ex/top/actif", None));
        // A value after a leaf `empty`: rejected, at the extra word.
        let e = err("ex top actif oui", &cfg());
        assert_eq!(e.position, "ex top actif ".len());
        // In a list entry as well.
        assert_eq!(
            ok("ex top item a actif", &cfg()),
            define("/ex:ex/top/item[nom='a']/actif", None)
        );
    }

    #[test]
    fn parse_unknown_enum_position() {
        // exigence: NSO-CLI-CONFIG-01
        let line = "ex top mode bleu";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("bleu").expect("word"));
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        for v in ["arret", "maintenance", "normal"] {
            assert!(
                e.expected_all.iter().any(|a| a == v),
                "{v} missing: {:?}",
                e.expected_all
            );
        }
        // A valid value passes.
        assert_eq!(
            ok("ex top mode maintenance", &cfg()),
            define("/ex:ex/top/mode", Some("maintenance"))
        );
    }

    #[test]
    fn parse_position_out_of_range() {
        // exigence: NSO-CLI-CONFIG-01
        let line = "ex top priorite 300";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("300").expect("word"));
        let e = err("ex top priorite -1", &cfg());
        assert_eq!(e.position, "ex top priorite ".len());
        let e = err("ex top priorite abc", &cfg());
        assert_eq!(e.position, "ex top priorite ".len());
        assert_eq!(
            ok("ex top priorite 255", &cfg()),
            define("/ex:ex/top/priorite", Some("255"))
        );
        assert_eq!(
            ok("ex top priorite 0", &cfg()),
            define("/ex:ex/top/priorite", Some("0"))
        );
    }

    #[test]
    fn parse_unknown_word_position() {
        // exigence: NSO-CLI-CONFIG-01
        let line = "ex top unknown";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("unknown").expect("word"));
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        assert!(
            e.expected_all.iter().any(|a| a == "name"),
            "{:?}",
            e.expected_all
        );
        // Unknown word at the first word.
        let e = err("zzz top", &cfg());
        assert_eq!(e.position, 0);
        // Unknown word after a list key.
        let line = "ex top item a bidule 1";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("bidule").expect("word"));
    }

    #[test]
    fn parse_unique_and_ambiguous_abbreviation() {
        // exigence: NSO-CLI-COMPLETION-01
        // Unique abbreviations: same as the full form.
        assert_eq!(ok("ex to na R1", &cfg()), ok("ex top name R1", &cfg()));
        assert_eq!(
            ok("ex top it a mt 1500", &cfg()),
            ok("ex top item a mtu 1500", &cfg())
        );
        // `n`: `name` and `note` start with `n`.
        let e = err("ex top n R1", &cfg());
        assert_eq!(e.position, "ex top ".len());
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        assert!(
            e.expected_all.iter().any(|a| a == "name"),
            "{:?}",
            e.expected_all
        );
        assert!(
            e.expected_all.iter().any(|a| a == "note"),
            "{:?}",
            e.expected_all
        );
        assert!(
            !e.expected_all.iter().any(|a| a == "item"),
            "{:?}",
            e.expected_all
        );
        // `p`: `port` and `priorite`.
        let e = err("ex top p 5", &cfg());
        assert!(
            e.expected_all.iter().any(|a| a == "port"),
            "{:?}",
            e.expected_all
        );
        assert!(
            e.expected_all.iter().any(|a| a == "priorite"),
            "{:?}",
            e.expected_all
        );
        // An exact word wins over a longer prefix: `example` is also a prefix of `exit`.
        assert_eq!(
            ok("ex top name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(ok("exit", &cfg()), CliCommand::Exit);
    }

    #[test]
    fn parse_node_other_module() {
        // exigence: NSO-CLI-MODE-01
        // `zone` exists only in `aut`: simple name.
        assert_eq!(ok("zone x 5", &cfg()), define("/aut:zone/x", Some("5")));
        // `common` exists in `example` and in `aut`: ambiguous without a prefix, with both prefixed forms
        // among the permitted words.
        let e = err("commun v1 a", &cfg());
        assert_eq!(e.position, 0);
        assert!(
            e.expected_all.iter().any(|a| a == "ex:commun"),
            "{:?}",
            e.expected_all
        );
        assert!(
            e.expected_all.iter().any(|a| a == "aut:commun"),
            "{:?}",
            e.expected_all
        );
        // With the prefix: accepted.
        assert_eq!(
            ok("ex:commun v1 a", &cfg()),
            define("/ex:commun/v1", Some("a"))
        );
        assert_eq!(
            ok("aut:commun v2 b", &cfg()),
            define("/aut:commun/v2", Some("b"))
        );
        // An unknown module prefix: error at the first word.
        let e = err("zzz:commun v1 a", &cfg());
        assert_eq!(e.position, 0);
    }

    #[test]
    fn parse_config_false_refused() {
        // exigence: NSO-CLI-MODE-04
        let line = "ex top etat compteur 3";
        let e = err(line, &cfg());
        assert_eq!(e.position, line.find("etat").expect("word"));
        // The container alone is rejected too, and so is the deletion of state data.
        assert!(analysis("ex top etat", &cfg()).is_err());
        assert!(analysis("no ex top etat", &cfg()).is_err());
    }

    #[test]
    fn parse_current_position() {
        // exigence: NSO-CLI-MODE-08
        let in_item = CliContext {
            mode: ModeCli::Configuration,
            position: Some(target("/ex:ex/top/item[nom='a']")),
        };
        assert_eq!(
            ok("mtu 1400", &in_item),
            define("/ex:ex/top/item[nom='a']/mtu", Some("1400"))
        );
        assert_eq!(
            ok("no mtu", &in_item),
            CliCommand::Delete {
                target: target("/ex:ex/top/item[nom='a']/mtu")
            }
        );
        // A node of another parent does not exist at this position.
        let e = err("name R1", &in_item);
        assert_eq!(e.position, 0);
        // From the root, the same word does not exist either: the full path is needed.
        assert!(analysis("mtu 1400", &cfg()).is_err());
        // In container `top`.
        let in_top = CliContext {
            mode: ModeCli::Configuration,
            position: Some(target("/ex:ex/top")),
        };
        assert_eq!(
            ok("item a mtu 1400", &in_top),
            define("/ex:ex/top/item[nom='a']/mtu", Some("1400"))
        );
        // `top` and `up` keep their meaning as built-in commands.
        assert_eq!(ok("top", &in_item), CliCommand::Root);
        assert_eq!(ok("up", &in_item), CliCommand::Mount);
    }

    #[test]
    fn parse_integrated_configuration_commands() {
        // exigence: NSO-CLI-MODE-03, NSO-CLI-MODE-07, NSO-CLI-MODE-08, NSO-CLI-CONFIG-03, NSO-CLI-CONFIG-05, NSO-CLI-CONFIG-08, NSO-CLI-AFFICHAGE-04
        let c = cfg();
        assert_eq!(
            ok("commit", &c),
            CliCommand::Commit {
                confirmed: None,
                comment: None,
                label: None,
                without_effect: false,
                commit_queue: None,
            }
        );
        assert_eq!(
            ok("commit dry-run", &c),
            CliCommand::Commit {
                confirmed: None,
                comment: None,
                label: None,
                without_effect: true,
                commit_queue: None,
            }
        );
        assert_eq!(
            ok("commit confirmed 5", &c),
            CliCommand::Commit {
                confirmed: Some(5),
                comment: None,
                label: None,
                without_effect: false,
                commit_queue: None,
            }
        );
        assert!(matches!(
            ok("commit confirmed", &c),
            CliCommand::Commit {
                confirmed: Some(_),
                ..
            }
        ));
        assert_eq!(
            ok("commit comment \"good work\" label l1", &c),
            CliCommand::Commit {
                confirmed: None,
                comment: Some("good work".to_owned()),
                label: Some("l1".to_owned()),
                without_effect: false,
                commit_queue: None,
            }
        );
        // `commit check` and `validate`: validation without publication.
        assert_eq!(ok("commit check", &c), CliCommand::Validate);
        assert_eq!(ok("validate", &c), CliCommand::Validate);
        // `abort` and `revert`: abandon of uncommitted changes.
        assert_eq!(ok("abort", &c), CliCommand::Abandon);
        assert_eq!(ok("revert", &c), CliCommand::Abandon);
        // Navigation.
        assert_eq!(ok("top", &c), CliCommand::Root);
        assert_eq!(ok("up", &c), CliCommand::Mount);
        assert_eq!(ok("exit", &c), CliCommand::Exit);
        assert_eq!(ok("end", &c), CliCommand::Exit);
        assert_eq!(
            ok("rollback configuration 3", &c),
            CliCommand::Back(CommitNumber(3))
        );
        // `show` in configuration mode displays `candidate`.
        let (source, path, f) = show(&ok("show configuration", &c));
        assert_eq!((source, path, f), (SourceShow::Candidate, None, vec![]));
        let (source, path, _) = show(&ok("show full-configuration", &c));
        assert_eq!((source, path), (SourceShow::Candidate, None));
        let (source, path, _) = show(&ok("show full-configuration ex top", &c));
        assert_eq!(
            (source, path),
            (SourceShow::Candidate, Some(target("/ex:ex/top")))
        );
        // `do`: the operational command, parsed as in operational mode.
        assert_eq!(
            ok("do show running-config", &c),
            ok("show running-config", &op())
        );
        // A command that does not exist in this mode.
        assert!(analysis("configure", &c).is_err());
        // A malformed command.
        assert!(analysis("commit confirmed abc", &c).is_err());
        assert!(analysis("rollback configuration x", &c).is_err());
    }

    // ------------------------------------------------------------------ analysis, operational

    #[test]
    fn parse_operational_mode() {
        // exigence: NSO-CLI-MODE-02, NSO-CLI-MODE-03, NSO-CLI-MODE-07
        let o = op();
        assert_eq!(ok("configure", &o), CliCommand::Configure);
        assert_eq!(ok("conf", &o), CliCommand::Configure);
        assert_eq!(ok("", &o), CliCommand::Empty);
        assert_eq!(ok("   ", &o), CliCommand::Empty);
        let (source, path, f) = show(&ok("show running-config", &o));
        assert_eq!((source, path, f), (SourceShow::Running, None, vec![]));
        let (source, path, _) = show(&ok("show running-config ex top", &o));
        assert_eq!(
            (source, path),
            (SourceShow::Running, Some(target("/ex:ex/top")))
        );
        let (source, path, _) = show(&ok("show configuration", &o));
        assert_eq!((source, path), (SourceShow::Running, None));
        let (source, _, _) = show(&ok("show configuration commit changes", &o));
        assert_eq!(source, SourceShow::Differences);
        match ok("show history 5", &o) {
            CliCommand::Show { source, limit, .. } => {
                assert_eq!((source, limit), (SourceShow::History, Some(5)));
            }
            other => panic!("a show was expected : {other:?}"),
        }
        assert_eq!(ok("exit", &o), CliCommand::Exit);
        assert_eq!(ok("quit", &o), CliCommand::Exit);
        assert_eq!(ok("?", &o), CliCommand::Help);
        assert_eq!(ok("help", &o), CliCommand::Help);
        // Configuration commands do not exist in operational mode.
        let e = err("commit", &o);
        assert_eq!(e.position, 0);
        assert!(analysis("abort", &o).is_err());
        assert!(analysis("validate", &o).is_err());
        assert!(analysis("show history x", &o).is_err());
    }

    #[test]
    fn parse_show_state() {
        // exigence: NSO-CLI-MODE-05
        let (_, path, _) = show(&ok("show ex top etat", &op()));
        assert_eq!(path, Some(target("/ex:ex/top/etat")));
        let (_, path, _) = show(&ok("show ex top etat compteur", &op()));
        assert_eq!(path, Some(target("/ex:ex/top/etat/compteur")));
        // A configuration node is also shown.
        let (_, path, _) = show(&ok("show ex top item a", &op()));
        assert_eq!(path, Some(target("/ex:ex/top/item[nom='a']")));
        // A node that does not exist: error at this word.
        let line = "show ex top bidule";
        assert_eq!(
            err(line, &op()).position,
            line.find("bidule").expect("word")
        );
    }

    #[test]
    fn parse_yang_action() {
        // exigence: NSO-CLI-COMMANDE-10
        // The contract has no variant for calling an action: only `Ok` is checked.
        assert!(analysis("ex top item a redemarrer delai 5", &op()).is_ok());
        assert!(analysis("ex top item a redemarrer", &op()).is_ok());
        // The action input is validated by its type (`uint8`), at the value position.
        let line = "ex top item a redemarrer delai 300";
        let e = err(line, &op());
        assert_eq!(e.position, line.find("300").expect("word"));
        // An unknown input.
        let line = "ex top item a redemarrer bidule 1";
        let e = err(line, &op());
        assert_eq!(e.position, line.find("bidule").expect("word"));
        // An action on an entry without a key: error.
        assert!(analysis("ex top item redemarrer", &op()).is_err());
    }

    #[test]
    fn parse_assignment_refused_in_operational() {
        // exigence: NSO-CLI-MODE-04
        let line = "ex top name R1";
        let e = err(line, &op());
        assert!(e.position <= line.len());
        assert!(analysis("no ex top name", &op()).is_err());
        // The same line passes in configuration mode.
        assert!(analysis(line, &cfg()).is_ok());
    }

    // ------------------------------------------------------------------ quotes, comments

    #[test]
    fn parse_quotes() {
        // exigence: NSO-CLI-COMPLETION-05, NSO-CLI-ECHAPPEMENT-01
        assert_eq!(
            ok("ex top description \"two words\"", &cfg()),
            define("/ex:ex/top/description", Some("two words"))
        );
        // Multiple spaces within quotes are kept.
        assert_eq!(
            ok("ex top description \"a   b\"", &cfg()),
            define("/ex:ex/top/description", Some("a   b"))
        );
        // Single quotes.
        assert_eq!(
            ok("ex top description 'two words'", &cfg()),
            define("/ex:ex/top/description", Some("two words"))
        );
        // Empty string.
        assert_eq!(
            ok("ex top description \"\"", &cfg()),
            define("/ex:ex/top/description", Some(""))
        );
        // `|` inside a string is not a pipe.
        assert_eq!(
            ok("ex top description \"a | count\"", &cfg()),
            define("/ex:ex/top/description", Some("a | count"))
        );
    }

    #[test]
    fn parse_escaped_space() {
        // exigence: NSO-CLI-COMPLETION-05
        assert_eq!(
            ok("ex top description two\\ words", &cfg()),
            define("/ex:ex/top/description", Some("two words"))
        );
        assert_eq!(
            ok("ex top description two\\ words", &cfg()),
            ok("ex top description \"two words\"", &cfg())
        );
    }

    #[test]
    fn parse_unclosed_quote() {
        // exigence: NSO-CLI-ECHAPPEMENT-01
        let t = Instant::now();
        let line = "ex top description \"two words";
        let e = err(line, &cfg());
        assert!(e.position <= line.len());
        assert!(analysis("ex top description 'two", &cfg()).is_err());
        assert!(analysis("\"", &cfg()).is_err());
        assert!(analysis("\"", &op()).is_err());
        assert!(t.elapsed() < BOUND);
    }

    #[test]
    fn parse_comment_exclamation_point() {
        // exigence: NSO-CLI-ANNOTATION-01
        assert_eq!(ok("! a remark", &cfg()), CliCommand::Empty);
        assert_eq!(ok("!", &cfg()), CliCommand::Empty);
        assert_eq!(ok("! ex top name R1", &cfg()), CliCommand::Empty);
        assert_eq!(ok("! a remark", &op()), CliCommand::Empty);
        // Text after `!` outside quotes is ignored.
        assert_eq!(
            ok("ex top name R1 ! this is ignored {[|", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Within quotes, `!` is an ordinary character.
        assert_eq!(
            ok("ex top description \"a ! b\"", &cfg()),
            define("/ex:ex/top/description", Some("a ! b"))
        );
    }

    #[test]
    fn parse_escaped_quote() {
        // exigence: NSO-CLI-ECHAPPEMENT-02
        assert_eq!(
            ok("ex top description \"said \\\"yes\\\"\"", &cfg()),
            define("/ex:ex/top/description", Some("said \"yes\""))
        );
        // An escaped backslash.
        assert_eq!(
            ok("ex top description \"a\\\\b\"", &cfg()),
            define("/ex:ex/top/description", Some("a\\b"))
        );
    }

    #[test]
    fn parse_comment_slash_star() {
        // exigence: NSO-CLI-ANNOTATION-02
        assert_eq!(
            ok("ex top /* a note */ name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(
            ok("ex /* a */ top /* b */ name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        // Unclosed: error, without blocking.
        let t = Instant::now();
        let line = "ex top /* never closed name R1";
        let e = err(line, &cfg());
        assert!(e.position <= line.len());
        assert!(t.elapsed() < BOUND);
        // Within quotes, `/*` is text.
        assert_eq!(
            ok("ex top description \"a /* b\"", &cfg()),
            define("/ex:ex/top/description", Some("a /* b"))
        );
    }

    #[test]
    fn parse_octal() {
        // exigence: NSO-CLI-ECHAPPEMENT-04
        assert_eq!(
            ok("ex top description \\123", &cfg()),
            define("/ex:ex/top/description", Some("S"))
        );
        assert_eq!(
            ok("ex top description \"a\\101b\"", &cfg()),
            define("/ex:ex/top/description", Some("aAb"))
        );
        // Fewer than three digits: rejected, without panic.
        assert!(analysis("ex top description \\12", &cfg()).is_err());
    }

    #[test]
    fn parse_line_cut_by_backslash() {
        // exigence: NSO-CLI-COMPLETION-04
        assert_eq!(
            ok("ex top \\\n  name R1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
        assert_eq!(
            ok("ex top name \\\nR1", &cfg()),
            define("/ex:ex/top/name", Some("R1"))
        );
    }

    // ------------------------------------------------------------------ output filters

    #[test]
    fn filters_count_include_exclude_display() {
        // exigence: NSO-CLI-PIPE-03, NSO-CLI-PIPE-04, NSO-CLI-AFFICHAGE-08
        assert_eq!(
            filters("show running-config | count"),
            vec![OutputFilter::Tally]
        );
        assert_eq!(
            filters("show running-config | include mtu"),
            vec![OutputFilter::Include("mtu".to_owned())]
        );
        assert_eq!(
            filters("show running-config | exclude mtu"),
            vec![OutputFilter::Exclude("mtu".to_owned())]
        );
        assert_eq!(
            filters("show running-config | nomore"),
            vec![OutputFilter::WithoutPagination]
        );
        // `show` keeps its target and its source with a filter.
        let (source, path, _) = show(&ok("show running-config ex top | count", &op()));
        assert_eq!(
            (source, path),
            (SourceShow::Running, Some(target("/ex:ex/top")))
        );
        // `display`: five formats. The contract has no variant for this filter: `Ok` only.
        for format in ["json", "xml", "keypath", "xpath", "curly-braces"] {
            let line = format!("show running-config | display {format}");
            assert!(analysis(&line, &op()).is_ok(), "{line}");
        }
        assert!(analysis("show running-config | display bidule", &op()).is_err());
        assert!(analysis("show running-config | display", &op()).is_err());
        // `include` without text: error.
        assert!(analysis("show running-config | include", &op()).is_err());
        assert!(analysis("show running-config | exclude", &op()).is_err());
    }

    #[test]
    fn chained_filters() {
        // exigence: NSO-CLI-PIPE-02
        assert_eq!(
            filters("show running-config | include a | count"),
            vec![OutputFilter::Include("a".to_owned()), OutputFilter::Tally]
        );
        assert_eq!(
            filters("show running-config | exclude a | include b | nomore"),
            vec![
                OutputFilter::Exclude("a".to_owned()),
                OutputFilter::Include("b".to_owned()),
                OutputFilter::WithoutPagination
            ]
        );
        // An empty pipe in the middle: error.
        assert!(analysis("show running-config | include a | | count", &op()).is_err());
    }

    #[test]
    fn filter_unknown_error() {
        // exigence: NSO-CLI-PIPE-01
        let line = "show running-config | bidule";
        let e = err(line, &op());
        assert_eq!(e.position, line.find("bidule").expect("word"));
        assert!(is_sorted(&e.expected_all), "{:?}", e.expected_all);
        assert!(
            e.expected_all.iter().any(|a| a == "count"),
            "{:?}",
            e.expected_all
        );
        assert!(
            e.expected_all.iter().any(|a| a == "include"),
            "{:?}",
            e.expected_all
        );
        // Nothing after the pipe: error.
        assert!(analysis("show running-config |", &op()).is_err());
        assert!(analysis("show running-config | ", &op()).is_err());
        // A filter is typed in full or as a unique abbreviation: `cou` means `count`.
        assert_eq!(
            filters("show running-config | cou"),
            vec![OutputFilter::Tally]
        );
    }

    #[test]
    fn filter_include_context() {
        // exigence: NSO-CLI-PIPE-05
        // The contract has no form for the context: only `Ok` / `Err` is checked.
        assert!(analysis("show running-config | include -c 1 mtu", &op()).is_ok());
        assert!(analysis("show running-config | include -c 0 mtu", &op()).is_ok());
        assert!(analysis("show running-config | include -c x mtu", &op()).is_err());
        assert!(analysis("show running-config | include -c 1", &op()).is_err());
    }

    #[test]
    fn filter_tab() {
        // exigence: NSO-CLI-PIPE-06, NSO-CLI-AFFICHAGE-03
        // On a list: accepted.
        assert!(analysis("show running-config ex top item | tab", &op()).is_ok());
        assert!(analysis("show running-config ex top port | tab", &op()).is_ok());
        // On a nested element (container): rejected, the table only suits lists.
        let e = err("show running-config ex top | tab", &op());
        assert!(e.position <= "show running-config ex top | tab".len());
        assert!(analysis("show running-config ex top name | tab", &op()).is_err());
    }

    #[test]
    fn filters_select_and_deselect() {
        // exigence: NSO-CLI-AFFICHAGE-07, NSO-CLI-PIPE-02
        assert!(
            analysis(
                "show running-config ex top item | select mtu | select actif",
                &op()
            )
            .is_ok()
        );
        assert!(analysis("show running-config ex top item | de-select mtu", &op()).is_ok());
        // `select` without a field: error.
        assert!(analysis("show running-config ex top item | select", &op()).is_err());
        // `select` after anything other than a `show`: error.
        let line = "commit dry-run | select mtu";
        let e = err(line, &cfg());
        assert!(e.position <= line.len());
        assert!(analysis("commit dry-run | de-select mtu", &cfg()).is_err());
    }

    #[test]
    fn filter_regular_expressions() {
        // exigence: NSO-CLI-PIPE-08
        // Patterns are kept as they are in the filter (the pattern text does not change).
        for pattern in ["a+", "a*b", "ab?c", "(ab)+c", "(a|b)c"] {
            let line = format!("show running-config | include \"{pattern}\"");
            assert_eq!(
                filters(&line),
                vec![OutputFilter::Include(pattern.to_owned())],
                "{line}"
            );
            let line = format!("show running-config | exclude \"{pattern}\"");
            assert_eq!(
                filters(&line),
                vec![OutputFilter::Exclude(pattern.to_owned())],
                "{line}"
            );
        }
        // `|` in quotes is the alternation, not a pipe: a single filter.
        assert_eq!(filters("show running-config | include \"a|b\"").len(), 1);
        // Malformed pattern or one with exponential backtracking: error or accepted, but in bounded time.
        for pattern in ["(a+)+b", "(a*)*b", "(a|a)*b", "(a", "a)", "[a", "*a", "a**"] {
            let t = Instant::now();
            let line = format!("show running-config | include \"{pattern}\"");
            let _ = analysis(&line, &op());
            assert!(t.elapsed() < BOUND, "{line} : too long");
        }
        // A long pattern to parse does not block either.
        let t = Instant::now();
        let long = format!("show running-config | include \"{}b\"", "(a+)+".repeat(200));
        let _ = analysis(&long, &op());
        assert!(t.elapsed() < BOUND);
    }

    #[test]
    fn filter_help_lists_targets() {
        // exigence: NSO-CLI-PIPE-01, NSO-CLI-PIPE-02
        // After `show`: all the pipes of J4.
        let after_show = texts(&propose("show running-config | ", &op()));
        assert_eq!(
            after_show,
            words(&[
                "count",
                "de-select",
                "display",
                "exclude",
                "include",
                "more",
                "nomore",
                "select",
                "tab"
            ])
        );
        // In a configuration line other than `show`: without `select` or `de-select`.
        let after_other = texts(&propose("commit dry-run | ", &cfg()));
        assert_eq!(
            after_other,
            words(&[
                "count", "display", "exclude", "include", "more", "nomore", "tab"
            ])
        );
        // A prefix keeps only the pipes that carry it.
        assert_eq!(
            texts(&propose("show running-config | de", &op())),
            words(&["de-select"])
        );
        assert_eq!(
            texts(&propose("show running-config | in", &op())),
            words(&["include"])
        );
    }

    // ------------------------------------------------------------------ intervalles

    #[test]
    fn interval_integers() {
        // exigence: NSO-CLI-INTERVALLE-01, NSO-CLI-INTERVALLE-02
        // The contract has no type for multiple targets: only `Ok` is checked (see the
        // report). The same line with a simple key does yield a single target.
        assert_eq!(
            ok("ex top port 5 mtu 1400", &cfg()),
            define("/ex:ex/top/port[id='5']/mtu", Some("1400"))
        );
        assert!(analysis("ex top port 1..3,7 mtu 1400", &cfg()).is_ok());
        assert!(analysis("ex top port 1..3", &cfg()).is_ok());
        assert!(analysis("ex top port 2,4,6 mtu 1400", &cfg()).is_ok());
        assert!(analysis("ex top port 5..5 mtu 1400", &cfg()).is_ok());
        assert!(analysis("no ex top port 1..3,7", &cfg()).is_ok());
        assert!(analysis("show running-config ex top port 1..3", &op()).is_ok());
        // A value outside the type of the key (`uint32`) in a range: rejected.
        assert!(analysis("ex top port 1..3,-2 mtu 1400", &cfg()).is_err());
        assert!(analysis("ex top port 1..a mtu 1400", &cfg()).is_err());
        // The value of a leaf is validated after the range.
        assert!(analysis("ex top port 1..3 mtu 70000", &cfg()).is_err());
    }

    #[test]
    fn interval_device_names() {
        // exigence: NSO-CLI-INTERVALLE-04
        assert!(analysis("show running-config devices device ce0..1,3", &op()).is_ok());
        assert!(analysis("show running-config devices device ce7", &op()).is_ok());
        assert!(analysis("show running-config devices device ce0..3", &op()).is_ok());
        // Inverted range on names.
        assert!(analysis("show running-config devices device ce3..1", &op()).is_err());
        // A key without the pattern `lettres + count`: error.
        assert!(analysis("show running-config ex top item a..c", &op()).is_err());
        assert!(analysis("show running-config devices device r..x", &op()).is_err());
        // Ranges with different letter prefixes do not form a range.
        assert!(analysis("show running-config devices device ce0..pe3", &op()).is_err());
    }

    #[test]
    fn interval_invalid_and_bounded() {
        // exigence: NSO-CLI-INTERVALLE-01
        // Inverted, empty, or malformed.
        for line in [
            "ex top port 3..1 mtu 1",
            "ex top port 1.. mtu 1",
            "ex top port ..3 mtu 1",
            "ex top port 1,, mtu 1",
            "ex top port ,1 mtu 1",
            "ex top port 1...3 mtu 1",
            "ex top port 1..3..5 mtu 1",
        ] {
            let e = err(line, &cfg());
            assert!(e.position <= line.len(), "{line}");
        }
        // Limit of 100,000 items: 100,000 passes, 100,001 is rejected, without costly enumeration.
        let t = Instant::now();
        assert!(analysis("ex top port 1..100000 mtu 1", &cfg()).is_ok());
        let e = err("ex top port 1..100001 mtu 1", &cfg());
        assert!(e.position <= "ex top port 1..100001 mtu 1".len());
        // A huge limit neither exceeds memory nor takes long.
        assert!(analysis("ex top port 0..4294967295 mtu 1", &cfg()).is_err());
        assert!(analysis("ex top port 0..99999999999999999999999 mtu 1", &cfg()).is_err());
        // Two ranges whose sum exceeds the limit.
        assert!(analysis("ex top port 1..60000,70000..130000 mtu 1", &cfg()).is_err());
        assert!(t.elapsed() < BOUND);
    }

    #[test]
    fn interval_command_with_multiple_targets() {
        // exigence: NSO-CLI-INTERVALLE-05
        // A write on a range is
        // a parsed command (`Ok`); the contract has no type for
        // the list of targets (see the report). The same write
        // on a single instance is indeed a `Define`.
        assert!(matches!(
            ok("ex top port 5 mtu 1400", &cfg()),
            CliCommand::Define { .. }
        ));
        assert!(analysis("ex top port 1..3 mtu 1400", &cfg()).is_ok());
        // The range on a submode (entry into the instances): accepted too.
        assert!(analysis("ex top port 1..3", &cfg()).is_ok());
        // In operational mode, a write with a range remains rejected.
        assert!(analysis("ex top port 1..3 mtu 1400", &op()).is_err());
    }

    // ------------------------------------------------------------------ completion and help

    #[test]
    fn completion_prefix_unique() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("ex to", &cfg());
        assert_eq!(texts(&p), words(&["top"]));
        assert_eq!(p[0].kind, ProposalKind::Node);
        // `na`: `name` alone (`note` starts with `no`).
        assert_eq!(texts(&propose("ex top na", &cfg())), words(&["name"]));
        // A prefix that carries no word: no proposals.
        assert!(propose("ex top zzz", &cfg()).is_empty());
        // A unique complete word: itself.
        assert_eq!(texts(&propose("ex top", &cfg())), words(&["top"]));
        // An ambiguous prefix: all the proposals that carry it, sorted, without duplicates.
        assert_eq!(
            texts(&propose("ex top n", &cfg())),
            words(&["name", "note"])
        );
        assert_eq!(
            texts(&propose("ex top p", &cfg())),
            words(&["port", "priorite"])
        );
    }

    #[test]
    fn completion_children_with_description() {
        // exigence: NSO-CLI-COMPLETION-01, NSO-CLI-COMPLETION-06
        let p = propose("ex top ", &cfg());
        assert_eq!(
            texts(&p),
            words(&[
                "actif",
                "description",
                "hote",
                "ip",
                "item",
                "lien",
                "mode",
                "name",
                "note",
                "port",
                "priorite",
                "tags",
                "verbeux"
            ])
        );
        for prop in &p {
            assert_eq!(prop.kind, ProposalKind::Node, "{}", prop.text);
            assert!(prop.help.is_some(), "{} without help", prop.text);
        }
        // The description is the first sentence of that of the model.
        let name = p.iter().find(|x| x.text == "name").expect("name");
        let help = name.help.clone().expect("help");
        assert!(help.starts_with("Name of the top"), "{help}");
        assert!(!help.contains("Second"), "{help}");
        let item = p.iter().find(|x| x.text == "item").expect("item");
        assert!(
            item.help
                .clone()
                .expect("help")
                .starts_with("Named elements")
        );
        // `state` (config false) is not proposed in configuration, it is in `show`.
        assert!(!texts(&p).iter().any(|t| t == "etat"));
        let p = propose("show ex top ", &op());
        assert!(texts(&p).iter().any(|t| t == "etat"), "{:?}", texts(&p));
        assert!(texts(&p).iter().any(|t| t == "name"), "{:?}", texts(&p));
        // Children of another parent are not proposed.
        let p = texts(&propose("ex top item a ", &cfg()));
        assert!(p.iter().any(|t| t == "mtu"), "{p:?}");
        assert!(p.iter().any(|t| t == "description"), "{p:?}");
        assert!(!p.iter().any(|t| t == "name"), "{p:?}");
        assert!(!p.iter().any(|t| t == "cout"), "{p:?}");
        // Two modules: a unique name is simple, a shared name is prefixed.
        let root = texts(&propose("", &cfg()));
        assert!(root.iter().any(|t| t == "zone"), "{root:?}");
        assert!(root.iter().any(|t| t == "ex:commun"), "{root:?}");
        assert!(root.iter().any(|t| t == "aut:commun"), "{root:?}");
        assert!(!root.iter().any(|t| t == "commun"), "{root:?}");
    }

    #[test]
    fn completion_existing_keys() {
        // exigence: NSO-CLI-COMPLETION-01
        // `complete_now` does not receive the configuration: the existing keys are not testable
        // with the current contract (see the report). What is testable: after the name of a list, a
        // key is expected, so no child node is proposed, and the indication of a key to enter
        // is present.
        let p = propose("ex top item ", &cfg());
        assert!(!p.is_empty(), "no key hint");
        let t = texts(&p);
        assert!(!t.iter().any(|x| x == "mtu" || x == "description"), "{t:?}");
        // Same thing for a list with two keys, before the second key.
        let p = propose("ex top lien a ", &cfg());
        assert!(!p.is_empty());
        assert!(!texts(&p).iter().any(|x| x == "cout"));
        // Once all the keys are given, the children of the entry.
        let t = texts(&propose("ex top lien a b ", &cfg()));
        assert!(t.iter().any(|x| x == "cout"), "{t:?}");
    }

    #[test]
    fn completion_enum_and_boolean() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("ex top mode ", &cfg());
        assert_eq!(texts(&p), words(&["arret", "maintenance", "normal"]));
        assert!(p.iter().all(|x| x.kind == ProposalKind::DataValue));
        assert_eq!(
            texts(&propose("ex top mode ma", &cfg())),
            words(&["maintenance"])
        );
        let p = propose("ex top verbeux ", &cfg());
        assert_eq!(texts(&p), words(&["false", "true"]));
        assert!(p.iter().all(|x| x.kind == ProposalKind::DataValue));
        assert_eq!(
            texts(&propose("ex top verbeux t", &cfg())),
            words(&["true"])
        );
        // A leaf `empty` expects nothing after it.
        assert!(propose("ex top actif ", &cfg()).is_empty());
    }

    #[test]
    fn completion_not_in_quotes() {
        // exigence: NSO-CLI-COMPLETION-02
        assert!(propose("ex top description \"ex to", &cfg()).is_empty());
        assert!(propose("ex top name \"", &cfg()).is_empty());
        assert!(propose("ex top description 'ex to", &cfg()).is_empty());
        // Even when the quoted text looks like a command word.
        assert!(propose("ex top description \"co", &op()).is_empty());
        assert!(propose("show \"run", &op()).is_empty());
    }

    #[test]
    fn help_question_mark() {
        // exigence: NSO-CLI-COMPLETION-06
        // `?` after `example top `: the same list as the completion of `example top `.
        let list = propose("ex top ", &cfg());
        assert_eq!(propose("ex top ?", &cfg()), list);
        for prop in &list {
            assert!(prop.help.is_some(), "{} without help", prop.text);
        }
        // When a value is expected, the expected type is given in the help.
        let p = propose("ex top priorite ", &cfg());
        assert!(!p.is_empty(), "no help for an expected value");
        let everything = complete_text(&p);
        assert!(
            everything.contains("uint8"),
            "expected type missing: {everything}"
        );
        let p = propose("ex top item a mtu ", &cfg());
        let everything = complete_text(&p);
        assert!(
            everything.contains("uint16"),
            "expected type missing: {everything}"
        );
    }

    #[test]
    fn completion_integrated_commands_operational() {
        // exigence: NSO-CLI-COMPLETION-01
        let p = propose("", &op());
        let t = texts(&p);
        for command in ["configure", "show", "exit", "help"] {
            assert!(t.iter().any(|x| x == command), "{command} missing: {t:?}");
        }
        // Configuration commands are not proposed in operational mode.
        for command in ["commit", "abort", "validate"] {
            assert!(!t.iter().any(|x| x == command), "{command} present: {t:?}");
        }
        let command_kind = |text: &str| {
            p.iter()
                .find(|x| x.text == text)
                .map(|x| x.kind == ProposalKind::Command)
        };
        assert_eq!(command_kind("configure"), Some(true));
        assert_eq!(command_kind("show"), Some(true));
        // Unique prefix.
        assert_eq!(texts(&propose("conf", &op())), words(&["configure"]));
        // The list is sorted and without duplicates.
        assert!(is_sorted(&t));
        let mut unique_constraints = t.clone();
        unique_constraints.dedup();
        assert_eq!(unique_constraints, t);
        // In configuration mode: the configuration commands.
        let t = texts(&propose("", &cfg()));
        for command in [
            "commit", "abort", "validate", "top", "exit", "end", "no", "show",
        ] {
            assert!(t.iter().any(|x| x == command), "{command} missing: {t:?}");
        }
    }

    // ------------------------------------------------------------------ first pass

    #[test]
    fn targeted_device_first_pass() {
        // exigence: NSO-CLI-MODE-01
        // Outside a device: none.
        assert_eq!(targeted_device("ex top name R1", &cfg()), Ok(None));
        assert_eq!(targeted_device("", &cfg()), Ok(None));
        // In `devices device <id> config`: the device.
        assert_eq!(
            targeted_device("devices device r1 config", &cfg()),
            Ok(Some(id("r1")))
        );
        assert_eq!(
            targeted_device(
                "devices device r1 config interfaces interface eth0 mtu 1500",
                &cfg()
            ),
            Ok(Some(id("r1")))
        );
        // From the current position.
        let in_r1 = CliContext {
            mode: ModeCli::Configuration,
            position: Some(NorthboundTarget::Device {
                id: id("r1"),
                path: DataPath::root(),
            }),
        };
        assert_eq!(targeted_device("interfaces", &in_r1), Ok(Some(id("r1"))));
        // Badly written identifier: error.
        let line = "devices device \"a b\" config";
        let e = targeted_device(line, &cfg()).expect_err("invalid identifier");
        assert!(e.position <= line.len());
    }

    #[test]
    fn parse_line_in_device() {
        // exigence: NSO-CLI-MODE-01
        let line = "devices device r1 config interfaces interface eth0 mtu 1500";
        let expected_path = DataPath::parse("/eq:interfaces/interface[name='eth0']/mtu")
            .and_then(|c| c.resolve(device()).map(|(n, _)| n))
            .expect("device path");
        assert_eq!(
            parse_line(line, &cfg(), server(), Some(device())),
            Ok(CliCommand::Define {
                target: NorthboundTarget::Device {
                    id: id("r1"),
                    path: expected_path.clone()
                },
                value: Some("1500".to_owned())
            })
        );
        // From the current position in the device.
        let in_r1 = CliContext {
            mode: ModeCli::Configuration,
            position: Some(NorthboundTarget::Device {
                id: id("r1"),
                path: DataPath::root(),
            }),
        };
        assert_eq!(
            parse_line(
                "interfaces interface eth0 mtu 1500",
                &in_r1,
                server(),
                Some(device())
            ),
            Ok(CliCommand::Define {
                target: NorthboundTarget::Device {
                    id: id("r1"),
                    path: expected_path
                },
                value: Some("1500".to_owned())
            })
        );
        // A node of the server tree does not exist in the device schema.
        assert!(parse_line("ex top name R1", &in_r1, server(), Some(device())).is_err());
        // An out-of-range value in the device schema: rejected at the value position.
        let line = "interfaces interface eth0 mtu 70000";
        let e = parse_line(line, &in_r1, server(), Some(device())).expect_err("out of range");
        assert_eq!(e.position, line.find("70000").expect("word"));
    }

    // ------------------------------------------------------------------ robustness

    fn token() -> impl Strategy<Value = String> {
        prop::sample::select(vec![
            "ex",
            "top",
            "name",
            "show",
            "running-config",
            "|",
            "\"",
            "'",
            "\\",
            "[",
            "]",
            "!",
            "/*",
            "*/",
            "..",
            ",",
            "no",
            "commit",
            "?",
            "é",
            "\n",
            "\\123",
            "1..3",
            "\0",
            "include",
            "(a+)+b",
            "devices",
            "device",
            "ce0..1,3",
            "item",
            "port",
            "mtu",
            "-c",
            "do",
            "configure",
            "tab",
            "select",
            "display",
            "\u{202e}",
            "日本語",
        ])
        .prop_map(String::from)
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn analyse_lignes_aleatoires_sans_panique(
            tokens in prop::collection::vec(token(), 0..14),
            raw in "\\PC{0,300}",
            avec_brut in any::<bool>(),
            config in any::<bool>(),
            equipement_present in any::<bool>(),
        ) {
            // exigence: BRIEF-TEST-7
            let mut line = tokens.join(" ");
            if avec_brut {
                line.push_str(&raw);
            }
            let context = if config { cfg() } else { op() };
            let schema_dev = if equipement_present { Some(device()) } else { None };
            let t = Instant::now();
            if let Err(e) = parse_line(&line, &context, server(), schema_dev) {
                prop_assert!(e.position <= line.len(), "position {} outside the line", e.position);
                prop_assert!(line.is_char_boundary(e.position), "position outside the boundary");
                prop_assert!(is_sorted(&e.expected_all), "expected words not sorted: {:?}", e.expected_all);
            }
            let proposals = complete_now(&line, &context, server(), schema_dev);
            let mut unique_constraints = texts(&proposals);
            unique_constraints.sort();
            let prior = unique_constraints.len();
            unique_constraints.dedup();
            prop_assert!(unique_constraints.len() == prior, "duplicates in the proposals");
            let _ = targeted_device(&line, &context);
            prop_assert!(t.elapsed() < BOUND, "too long : {:?}", t.elapsed());
        }
    }

    #[test]
    fn parse_line_1_mib_limit() {
        // exigence: BRIEF-TEST-7
        let t = Instant::now();
        let long_word = format!("ex top name {}", "x".repeat(1 << 20));
        let e = err(&long_word, &cfg());
        assert!(e.position <= long_word.len());
        let many_words = "a ".repeat(1 << 19);
        assert!(analysis(&many_words, &cfg()).is_err());
        let only_spaces = " ".repeat(1 << 20);
        assert!(analysis(&only_spaces, &op()).is_err());
        // Completion on a huge line: returns without panic and without taking long.
        let _ = complete_now(&long_word, &cfg(), server(), None);
        let _ = targeted_device(&long_word, &cfg());
        assert!(t.elapsed() < BOUND, "too long : {:?}", t.elapsed());
        // A line of reasonable size remains accepted.
        assert!(analysis(&format!("ex top name {}", "x".repeat(1000)), &cfg()).is_ok());
    }
}
