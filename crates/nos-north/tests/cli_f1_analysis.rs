//! Acceptance and property tests for `WP-F1-2`: multi-engineer CLI grammar, completion, bounded
//! `| match` regular expressions, `| compare`, `commit dry-run outformat`, and `terminal length`.

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    use nos_north::cli_interactive::analysis::{
        CliCommand, CliContext, CompareTarget, DryRunOutformat, ModeCli, OutputFilter,
        complete_now, parse_line,
    };
    use nos_north::cli_interactive::pipes::{
        MAX_MATCH_PATTERN_BYTES, apply_text_filters, compile_bounded_regex, paginate_output,
        render_compare_diff,
    };
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use proptest::prelude::*;

    const TEST_YANG: &str = r#"
module f1-ex {
  yang-version 1.1;
  namespace "urn:nos:test:f1-ex";
  prefix f1;
  container interfaces {
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#;

    fn schema() -> &'static YangContext {
        static SCHEMA: OnceLock<YangContext> = OnceLock::new();
        SCHEMA.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(TEST_YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("compile test yang")
        })
    }

    fn op() -> CliContext {
        CliContext::new()
    }

    fn cfg() -> CliContext {
        CliContext {
            mode: ModeCli::Configuration,
            position: None,
        }
    }

    fn names(line: &str, ctx: &CliContext) -> Vec<String> {
        complete_now(line, ctx, schema(), None)
            .into_iter()
            .map(|p| p.text)
            .collect()
    }

    #[test]
    fn parse_configure_modes_rebase_and_terminal_length_boundaries() {
        // Shared, exclusive, private (full and unique prefix abbreviations).
        assert_eq!(
            parse_line("configure", &op(), schema(), None),
            Ok(CliCommand::Configure)
        );
        assert_eq!(
            parse_line("conf", &op(), schema(), None),
            Ok(CliCommand::Configure)
        );
        assert_eq!(
            parse_line("configure exclusive", &op(), schema(), None),
            Ok(CliCommand::ConfigureExclusive)
        );
        assert_eq!(
            parse_line("conf excl", &op(), schema(), None),
            Ok(CliCommand::ConfigureExclusive)
        );
        assert_eq!(
            parse_line("configure private", &op(), schema(), None),
            Ok(CliCommand::ConfigurePrivate)
        );
        assert_eq!(
            parse_line("conf priv", &op(), schema(), None),
            Ok(CliCommand::ConfigurePrivate)
        );
        assert!(parse_line("configure bogus", &op(), schema(), None).is_err());
        assert!(parse_line("configure private extra", &op(), schema(), None).is_err());
        assert!(parse_line("configure private", &cfg(), schema(), None).is_err());

        // `rebase` in configuration mode only.
        assert_eq!(
            parse_line("rebase", &cfg(), schema(), None),
            Ok(CliCommand::Rebase)
        );
        assert!(parse_line("rebase now", &cfg(), schema(), None).is_err());
        assert!(parse_line("rebase", &op(), schema(), None).is_err());

        // `terminal length <0..512>` boundaries in both operational and configuration modes.
        for ctx in [op(), cfg()] {
            assert_eq!(
                parse_line("terminal length 0", &ctx, schema(), None),
                Ok(CliCommand::TerminalLength(0))
            );
            assert_eq!(
                parse_line("terminal length 1", &ctx, schema(), None),
                Ok(CliCommand::TerminalLength(1))
            );
            assert_eq!(
                parse_line("term len 512", &ctx, schema(), None),
                Ok(CliCommand::TerminalLength(512))
            );
            assert!(parse_line("terminal length 513", &ctx, schema(), None).is_err());
            assert!(parse_line("terminal length -1", &ctx, schema(), None).is_err());
            assert!(parse_line("terminal length abc", &ctx, schema(), None).is_err());
            assert!(parse_line("terminal length", &ctx, schema(), None).is_err());
            assert!(parse_line("terminal width 80", &ctx, schema(), None).is_err());
        }
    }

    #[test]
    fn parse_commit_dry_run_outformat_and_chained_pipes() {
        // Plain `commit dry-run` preserves legacy `CliCommand::Commit` variant.
        assert_eq!(
            parse_line("commit dry-run", &cfg(), schema(), None),
            Ok(CliCommand::Commit {
                confirmed: None,
                comment: None,
                label: None,
                without_effect: true,
                commit_queue: None,
            })
        );

        for (word, expected_fmt) in [
            ("cli", DryRunOutformat::Cli),
            ("native", DryRunOutformat::Native),
            ("xml", DryRunOutformat::Xml),
            ("nat", DryRunOutformat::Native),
        ] {
            let cmd = parse_line(
                &format!("commit dry-run outformat {word} comment \"preview\" label pre1"),
                &cfg(),
                schema(),
                None,
            )
            .expect("valid commit dry-run outformat");
            assert_eq!(
                cmd,
                CliCommand::CommitDryRun {
                    outformat: expected_fmt,
                    confirmed: None,
                    comment: Some("preview".to_owned()),
                    label: Some("pre1".to_owned()),
                    commit_queue: None,
                    filters: Vec::new(),
                }
            );
        }

        // Chained output pipes on `commit dry-run outformat`.
        let piped = parse_line(
            "commit dry-run outformat native | match \"mtu (1500|9000)\" | nomore",
            &cfg(),
            schema(),
            None,
        )
        .expect("piped commit dry-run");
        assert_eq!(
            piped,
            CliCommand::CommitDryRun {
                outformat: DryRunOutformat::Native,
                confirmed: None,
                comment: None,
                label: None,
                commit_queue: None,
                filters: vec![
                    OutputFilter::Match("mtu (1500|9000)".to_owned()),
                    OutputFilter::WithoutPagination,
                ],
            }
        );

        // Invalid forms are rejected cleanly.
        assert!(parse_line("commit outformat native", &cfg(), schema(), None).is_err());
        assert!(parse_line("commit dry-run outformat", &cfg(), schema(), None).is_err());
        assert!(parse_line("commit dry-run outformat yaml", &cfg(), schema(), None).is_err());
        assert!(
            parse_line(
                "commit dry-run outformat cli outformat xml",
                &cfg(),
                schema(),
                None
            )
            .is_err()
        );
        assert!(parse_line("commit | count", &cfg(), schema(), None).is_err());
        assert!(
            parse_line(
                "commit dry-run outformat cli | compare running",
                &cfg(),
                schema(),
                None
            )
            .is_err()
        );
        assert!(parse_line("commit dry-run | select mtu", &cfg(), schema(), None).is_err());
    }

    #[test]
    fn parse_match_and_compare_pipes_with_bounded_regex_safety() {
        let extract_filters = |line: &str, ctx: &CliContext| -> Vec<OutputFilter> {
            match parse_line(line, ctx, schema(), None).expect("valid show command") {
                CliCommand::Show { filters, .. } => filters,
                other => panic!("expected Show, got {other:?}"),
            }
        };

        assert_eq!(
            extract_filters(
                "show running-config | match \"^interface eth[0-9]+\"",
                &op()
            ),
            vec![OutputFilter::Match("^interface eth[0-9]+".to_owned())]
        );
        assert_eq!(
            extract_filters("show configuration | compare", &cfg()),
            vec![OutputFilter::Compare(CompareTarget::Running)]
        );
        assert_eq!(
            extract_filters("show configuration | compare running", &cfg()),
            vec![OutputFilter::Compare(CompareTarget::Running)]
        );
        assert_eq!(
            extract_filters("show running-config | compare rollback 2 | nomore", &op()),
            vec![
                OutputFilter::Compare(CompareTarget::Rollback(2)),
                OutputFilter::WithoutPagination,
            ]
        );

        // Exact regex length boundary: 1024 accepted, 1025 rejected.
        let pat_1024 = "x".repeat(MAX_MATCH_PATTERN_BYTES);
        assert!(
            parse_line(
                &format!("show running-config | match \"{pat_1024}\""),
                &op(),
                schema(),
                None
            )
            .is_ok()
        );
        let pat_1025 = "x".repeat(MAX_MATCH_PATTERN_BYTES + 1);
        assert!(
            parse_line(
                &format!("show running-config | match \"{pat_1025}\""),
                &op(),
                schema(),
                None
            )
            .is_err()
        );

        // Malformed or NFA-bomb patterns rejected in bounded time (< 200 ms).
        let start = Instant::now();
        assert!(
            parse_line(
                "show running-config | match \"[unclosed\"",
                &op(),
                schema(),
                None
            )
            .is_err()
        );
        assert!(
            parse_line(
                "show running-config | match \"(a{200}){200}\"",
                &op(),
                schema(),
                None
            )
            .is_err()
        );
        assert!(start.elapsed() < Duration::from_millis(200));

        assert!(parse_line("show running-config | compare bogus", &op(), schema(), None).is_err());
        assert!(
            parse_line(
                "show running-config | compare rollback -1",
                &op(),
                schema(),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn completion_preserves_locked_pipe_lists_and_completes_f1_commands() {
        // Locked pipe lists on `show running-config | ` and `commit dry-run | ` remain 100% intact.
        assert_eq!(
            names("show running-config | ", &op()),
            vec![
                "count",
                "de-select",
                "display",
                "exclude",
                "include",
                "more",
                "nomore",
                "select",
                "tab"
            ]
        );
        assert_eq!(
            names("commit dry-run | ", &cfg()),
            vec![
                "count", "display", "exclude", "include", "more", "nomore", "tab"
            ]
        );

        // Prefix completion on `| ma` and `| comp` resolves cleanly everywhere.
        assert_eq!(names("show running-config | ma", &op()), vec!["match"]);
        assert_eq!(names("show running-config | comp", &op()), vec!["compare"]);
        assert_eq!(
            names("commit dry-run outformat native | ma", &cfg()),
            vec!["match"]
        );
        assert!(names("commit dry-run outformat native | comp", &cfg()).is_empty());

        // `show configuration | ` proposes both `compare` and `match` directly.
        let show_cfg_pipes = names("show configuration | ", &cfg());
        assert!(show_cfg_pipes.iter().any(|w| w == "compare"));
        assert!(show_cfg_pipes.iter().any(|w| w == "match"));
        assert_eq!(
            names("show configuration | compare ", &cfg()),
            vec!["rollback", "running"]
        );
        assert_eq!(
            names("show configuration | compare rollback ", &cfg()),
            vec!["<commit-number>"]
        );
        assert_eq!(
            names("show configuration | match ", &cfg()),
            vec!["<regex>"]
        );

        // `configure `, `terminal `, `commit dry-run outformat `.
        assert_eq!(names("configure ", &op()), vec!["exclusive", "private"]);
        assert_eq!(names("configure pr", &op()), vec!["private"]);
        assert_eq!(names("terminal ", &op()), vec!["length"]);
        assert_eq!(names("terminal length ", &op()), vec!["<0..512>"]);
        assert_eq!(
            names("commit dry-run ", &cfg()),
            vec!["comment", "confirmed", "label", "outformat"]
        );
        assert_eq!(
            names("commit dry-run outformat ", &cfg()),
            vec!["cli", "native", "xml"]
        );
        assert_eq!(names("commit dry-run outformat na", &cfg()), vec!["native"]);
    }

    #[test]
    fn pipes_public_api_executes_filters_diff_and_pagination() {
        assert!(compile_bounded_regex("mtu [0-9]+").is_ok());
        let filtered = apply_text_filters(
            "a 1\r\nb 2\r\na 3".to_owned(),
            &[OutputFilter::Match("^a".to_owned()), OutputFilter::Tally],
        )
        .expect("filters");
        assert_eq!(filtered, "2");

        let diff = render_compare_diff("interfaces\r\n mtu 1500", "interfaces\r\n mtu 9000");
        assert!(diff.contains("-  mtu 1500") && diff.contains("+  mtu 9000"));

        let page = paginate_output("l1\r\nl2\r\nl3".to_owned(), 2, Some(0), &[]);
        assert!(!page.first_page.contains("--More--"));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 48, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn f1_grammar_and_completion_never_panic_or_stall(
            words in prop::collection::vec(
                prop::sample::select(vec![
                    "configure", "private", "exclusive", "rebase", "terminal", "length",
                    "0", "512", "513", "commit", "dry-run", "outformat", "cli", "native", "xml",
                    "show", "running-config", "configuration", "|", "match", "compare",
                    "running", "rollback", "1", "nomore", "more", "count", "\"mtu (1500|9000)\"",
                    "\"[unclosed\"", "interfaces", "interface", "eth0", "mtu", "1500",
                ]),
                0..12
            ),
            in_cfg in any::<bool>(),
        ) {
            let line = words.join(" ");
            let ctx = if in_cfg { cfg() } else { op() };
            let t0 = Instant::now();
            if let Err(err) = parse_line(&line, &ctx, schema(), None) {
                prop_assert!(err.position <= line.len());
                prop_assert!(line.is_char_boundary(err.position));
                prop_assert!(err.expected_all.windows(2).all(|w| w[0] <= w[1]));
            }
            let props = complete_now(&line, &ctx, schema(), None);
            let mut texts: Vec<String> = props.into_iter().map(|p| p.text).collect();
            texts.sort();
            let len_before = texts.len();
            texts.dedup();
            prop_assert_eq!(texts.len(), len_before);
            prop_assert!(t0.elapsed() < Duration::from_secs(2));
        }
    }
}
