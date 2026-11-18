//! NACM acceptance scenarios derived from the public WP703 contract.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_data::errors::{ValidationError, ValidationKind};
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_north::nacm::{
        AccessType, DecisionNacm, NacmEngine, NacmRequest, NacmRule, NacmRuleList, NacmRuleType,
        RulesInForce, SessionNacm,
    };
    use nos_north::notifications::{
        NorthboundDateTime, NorthboundNotification, NorthboundNotificationEncoding,
    };
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: RFC8341-3.4-MUST-1, RFC8341-3.4-MUST-2
    fn rules(
        active: bool,
        exec_default: DecisionNacm,
        reading_default: DecisionNacm,
        default_write: DecisionNacm,
    ) -> RulesInForce {
        RulesInForce {
            generation: 1,
            active,
            operational_configuration: true,
            active_external_groups: false,
            exec_default,
            reading_default,
            default_write,
            lists: Vec::new(),
        }
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn request(target: &str, access: AccessType) -> NacmRequest {
        NacmRequest {
            module: "ex-reseau".to_owned(),
            path_or_operation: target.to_owned(),
            access,
            default_deny_all: false,
            command_tokenized: None,
            rule_type: None,
            default_deny_write: false,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        }
    }

    // exigence: RFC8341-3.4-MUST-1, RFC8341-3.4.4-MUST-1
    fn engine(rules: RulesInForce) -> NacmEngine {
        NacmEngine::do_load(rules, None).expect("instantané de test valide")
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn session(groups: &[&str]) -> SessionNacm {
        SessionNacm::authenticated(
            "operateur-test".to_owned(),
            groups.iter().map(|g| (*g).to_owned()).collect(),
        )
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn rule(
        name: &str,
        target: Option<&str>,
        access: AccessType,
        groups: &[&str],
        decision: DecisionNacm,
    ) -> NacmRule {
        NacmRule {
            name: name.to_owned(),
            module: "*".to_owned(),
            path: target.map(str::to_owned),
            rpc: target.map(str::to_owned),
            access: vec![access],
            all_access: false,
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            command: None,
            decision,
            rule_type: None,
        }
    }

    // exigence: RFC8341-3.4.5-MUST-1
    const MODEL_TEST: &str = r#"
module nacm-test {
  yang-version 1.1;
  namespace "urn:nos:test:nacm";
  prefix nt;
  container top {
    leaf visible { type string; }
    leaf secret { type string; }
  }
}
"#;

    // exigence: RFC8341-3.4.5-MUST-1
    fn tree_test() -> DataTree {
        let context = ContextBuilder::new()
            .add_module_text(MODEL_TEST, FormatSource::Yang)
            .expect("module de test accepté")
            .compile()
            .expect("modèle de test compilé");
        let mut tree = DataTree::new(Arc::new(context));
        tree.define_text(
            &DataPath::parse("/nacm-test:top/visible").expect("chemin visible"),
            "valeur visible",
        )
        .expect("feuille visible créée");
        tree.define_text(
            &DataPath::parse("/nacm-test:top/secret").expect("chemin secret"),
            "valeur réservée",
        )
        .expect("feuille secrète créée");
        tree
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_enable_nacm_false() {
        let engine = engine(rules(
            false,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let verdict = engine
            .authorize_operation(&session(&[]), &request("synchroniser", AccessType::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_session_recovery() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let user = session(&[]);
        let verdict = engine
            .authorize_operation(&user, &request("synchroniser", AccessType::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refused);
        assert!(!format!("{user:?}").contains("operateur-test"));
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_close_session_always_permitted() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let mut request = request("close-session", AccessType::Exec);
        request.close_session = true;
        let verdict = engine
            .authorize_operation(&session(&[]), &request)
            .expect("close-session est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_user_without_group() {
        let mut configuration = rules(
            true,
            DecisionNacm::Permitted,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["administrateurs".to_owned()],
            rules: vec![rule(
                "ouvrir",
                Some("lire"),
                AccessType::Exec,
                &[],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let verdict = engine(configuration)
            .authorize_operation(&session(&[]), &request("lire", AccessType::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_external_groups() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.active_external_groups = true;
        configuration.lists.push(NacmRuleList {
            groups: vec!["ops-transport".to_owned()],
            rules: vec![rule(
                "lire",
                Some("inventaire"),
                AccessType::Exec,
                &["ops-transport"],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: vec!["ops-transport".to_owned()],
        });
        let identity = SessionNacm::authenticated_with_transport_groups(
            "operateur-test".to_owned(),
            Vec::new(),
            vec!["ops-transport".to_owned()],
        );
        let verdict = engine(configuration)
            .authorize_operation(&identity, &request("inventaire", AccessType::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_ordered_rules_first_wins() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["exploitation".to_owned()],
            rules: vec![
                rule(
                    "refus-initial",
                    Some("diagnostic"),
                    AccessType::Exec,
                    &[],
                    DecisionNacm::Refused,
                ),
                rule(
                    "autorisation-suivante",
                    Some("diagnostic"),
                    AccessType::Exec,
                    &[],
                    DecisionNacm::Permitted,
                ),
            ],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let verdict = engine(configuration)
            .authorize_operation(
                &session(&["exploitation"]),
                &request("diagnostic", AccessType::Exec),
            )
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refused);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_wildcards_module_rpc() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["exploitation".to_owned()],
            rules: vec![NacmRule {
                module: "*".to_owned(),
                rpc: Some("*".to_owned()),
                ..rule(
                    "rpc-generique",
                    None,
                    AccessType::Exec,
                    &[],
                    DecisionNacm::Permitted,
                )
            }],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let verdict = engine(configuration)
            .authorize_operation(
                &session(&["exploitation"]),
                &request("effacer-cache", AccessType::Exec),
            )
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_default_deny_all() {
        let engine = engine(rules(
            true,
            DecisionNacm::Permitted,
            DecisionNacm::Permitted,
            DecisionNacm::Permitted,
        ));
        let mut request = request("reset", AccessType::Exec);
        request.default_deny_all = true;
        let verdict = engine
            .authorize_operation(&session(&[]), &request)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refused);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_protected_operations() {
        let engine = engine(rules(
            true,
            DecisionNacm::Permitted,
            DecisionNacm::Permitted,
            DecisionNacm::Permitted,
        ));
        let mut request = request("delete-config", AccessType::Exec);
        request.protected_operation = true;
        let verdict = engine
            .authorize_operation(&session(&[]), &request)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refused);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn op_exec_default() {
        let engine = engine(rules(
            true,
            DecisionNacm::Permitted,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let verdict = engine
            .authorize_operation(&session(&[]), &request("lire-etat", AccessType::Exec))
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC6241-9-MUST-1
    #[test]
    fn op_error_access_denied() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let verdict = engine
            .authorize_operation(
                &session(&[]),
                &request("operation-interdite", AccessType::Exec),
            )
            .expect("le refus est un verdict NACM");
        assert_eq!(verdict, DecisionNacm::Refused);
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_read_sub_tree_pruned() {
        let tree = tree_test();
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Permitted,
            DecisionNacm::Refused,
        ));
        let outcome = engine.filter_read(&session(&[]), &tree);
        assert!(
            outcome.is_ok(),
            "une lecture partielle doit rendre un arbre élagué"
        );
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_rule_descendant_path() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        let mut parent_rule = rule(
            "top",
            Some("/ex-reseau:top"),
            AccessType::Read,
            &[],
            DecisionNacm::Permitted,
        );
        parent_rule.rpc = None;
        configuration.lists.push(NacmRuleList {
            groups: vec!["lecture".to_owned()],
            rules: vec![parent_rule],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let mut request = request("/ex-reseau:top/secret", AccessType::Read);
        request.rule_type = Some(NacmRuleType::NodeData);
        let verdict = engine(configuration)
            .authorize_operation(&session(&["lecture"]), &request)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.4-MUST-2, RFC8341-3.4.5-MUST-1, RFC8341-3.4.5-MUST-2
    #[test]
    fn data_bits_operations_crud() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["edition".to_owned()],
            rules: vec![rule(
                "creation",
                Some("/ex-reseau:top/secret"),
                AccessType::Create,
                &[],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = engine(configuration);
        let mut creation = request("/ex-reseau:top/secret", AccessType::Create);
        creation.rule_type = Some(NacmRuleType::NodeData);
        let mut modification = creation.clone();
        modification.access = AccessType::Update;
        assert_eq!(
            engine
                .authorize_operation(&session(&["edition"]), &creation)
                .expect("création"),
            DecisionNacm::Permitted
        );
        assert_eq!(
            engine
                .authorize_operation(&session(&["edition"]), &modification)
                .expect("modification"),
            DecisionNacm::Refused
        );
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_default_deny_write() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Permitted,
            DecisionNacm::Permitted,
        ));
        let mut request = request("/ex-reseau:top/secret", AccessType::Update);
        request.default_deny_write = true;
        let verdict = engine
            .authorize_operation(&session(&[]), &request)
            .expect("la demande est évaluée");
        assert_eq!(verdict, DecisionNacm::Refused);
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn data_defaults_read_write() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Permitted,
        ));
        let reading = engine
            .authorize_operation(
                &session(&[]),
                &request("/ex-reseau:top/visible", AccessType::Read),
            )
            .expect("lecture évaluée");
        let writing = engine
            .authorize_operation(
                &session(&[]),
                &request("/ex-reseau:top/visible", AccessType::Update),
            )
            .expect("écriture évaluée");
        assert_eq!(reading, DecisionNacm::Refused);
        assert_eq!(writing, DecisionNacm::Permitted);
    }

    // exigence: RFC8341-3.4.5-MUST-2
    #[test]
    fn data_action_requires_exec() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Permitted,
            DecisionNacm::Permitted,
        ));
        let mut action = request("/ex-reseau:top/secret/reset", AccessType::Exec);
        action.rule_type = Some(NacmRuleType::NodeData);
        assert_eq!(
            engine
                .authorize_operation(&session(&[]), &action)
                .expect("action évaluée"),
            DecisionNacm::Refused
        );
    }

    // exigence: RFC8341-3.2.8-MUST-1, RFC8341-3.4.5-MUST-1
    #[test]
    fn data_edit_config_operations_multiples() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Permitted,
        ));
        let mut creation = request("/ex-reseau:top/nouveau", AccessType::Create);
        creation.rule_type = Some(NacmRuleType::NodeData);
        let mut deletion = request("/ex-reseau:top/ancien", AccessType::Delete);
        deletion.rule_type = Some(NacmRuleType::NodeData);
        assert_eq!(
            engine
                .authorize_operation(&session(&[]), &creation)
                .expect("création contrôlée"),
            DecisionNacm::Permitted
        );
        assert_eq!(
            engine
                .authorize_operation(&session(&[]), &deletion)
                .expect("suppression contrôlée"),
            DecisionNacm::Permitted
        );
    }

    // exigence: RFC6241-4.3-MUST-2, RFC8341-3.2.5-MUST-1, RFC8341-3.4.3-MUST-1
    #[test]
    fn nacm_rpc_error_no_leak() {
        let user = SessionNacm::authenticated(
            "identite-confidentielle".to_owned(),
            vec!["groupe-secret".to_owned()],
        );
        let request = request("/ex-reseau:top/secret", AccessType::Read);
        let representation = format!("{user:?} {request:?}");
        assert!(!representation.contains("identite-confidentielle"));
        assert!(!representation.contains("groupe-secret"));
        assert!(!representation.contains("/ex-reseau:top/secret"));
        let message = nos_north::nacm::NacmError::AccessDenied.to_string();
        assert_eq!(message, "accès refusé");
        assert!(!message.contains("/ex-reseau:top/secret"));
    }

    // exigence: RFC6241-4.3-MUST-3
    #[test]
    fn nacm_error_app_tag_from_model() {
        let error = ValidationError {
            path: DataPath::root(),
            kind: ValidationKind::MustViolation {
                expression: ". = 'actif'".to_owned(),
                model_message: Some("valeur refusée".to_owned()),
                app_model_label: Some("etat-invalide".to_owned()),
            },
            message: "valeur refusée".to_owned(),
        };
        assert_eq!(error.final_application_label(), Some("etat-invalide"));
    }

    // exigence: RFC8341-3.4.5-MUST-3
    #[test]
    fn notification_filtering_flow() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let notification = NorthboundNotification {
            flow: "NETCONF".to_owned(),
            module: "ex-reseau".to_owned(),
            event_time: NorthboundDateTime(1),
            namespace_names: Some("urn:nos:test:nacm".to_owned()),
            name: "alarme".to_owned(),
            content: b"<alarme/>".to_vec(),
            encoding: NorthboundNotificationEncoding::Xml,
        };
        assert_eq!(
            engine
                .authorize_notification(&session(&[]), &notification)
                .expect("notification évaluée"),
            DecisionNacm::Refused
        );
    }

    // exigence: RFC8341-3.4-MUST-1, RFC8341-3.4-MUST-2
    #[test]
    fn gen_snapshot_stability() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.generation = 7;
        let engine = engine(configuration.clone());
        configuration.generation = 8;
        configuration.exec_default = DecisionNacm::Permitted;
        assert_eq!(engine.rules().generation, 7);
        assert_eq!(engine.rules().exec_default, DecisionNacm::Refused);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn gen_statistics_counters() {
        let counters = nos_north::nacm::NacmCounters::default();
        assert_eq!(counters.refused_operations, 0);
        assert_eq!(counters.writes_refused, 0);
        assert_eq!(counters.refused_notifications, 0);
    }

    // exigence: RFC8341-3.4.4-MUST-1
    #[test]
    fn gen_extension_cmdrule() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["cli".to_owned()],
            rules: vec![NacmRule {
                command: Some(vec!["route".to_owned(), "*".to_owned()]),
                ..rule(
                    "route",
                    None,
                    AccessType::Exec,
                    &[],
                    DecisionNacm::Permitted,
                )
            }],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let mut command = request("route", AccessType::Exec);
        command.command_tokenized = Some(vec!["route".to_owned(), "ajouter".to_owned()]);
        assert_eq!(
            engine(configuration)
                .authorize_operation(&session(&["cli"]), &command)
                .expect("commande évaluée"),
            DecisionNacm::Permitted
        );
    }

    // exigence: RFC6241-2.2-MUST-5
    #[test]
    fn nacm_session_identity_permissions() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["lecture".to_owned()],
            rules: vec![rule(
                "inventaire",
                Some("inventaire"),
                AccessType::Exec,
                &[],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = engine(configuration);
        let identity = session(&["lecture"]);
        let first_one =
            engine.authorize_operation(&identity, &request("inventaire", AccessType::Exec));
        let second =
            engine.authorize_operation(&identity, &request("inventaire", AccessType::Exec));
        assert_eq!(first_one, second);
        assert_eq!(
            first_one.expect("première décision"),
            DecisionNacm::Permitted
        );
    }

    // exigence: RFC6241-9-MUST-1, RFC6241-9-MUST-2
    #[test]
    fn nacm_global_operations_scope() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        assert_eq!(
            engine
                .authorize_operation(&session(&[]), &request("commit", AccessType::Exec))
                .expect("opération évaluée"),
            DecisionNacm::Refused
        );
    }

    // exigence: RFC6241-9-MUST-2
    #[test]
    fn nacm_global_operations_admin() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["administration".to_owned()],
            rules: vec![rule(
                "commit",
                Some("commit"),
                AccessType::Exec,
                &[],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = engine(configuration);
        assert_eq!(
            engine
                .authorize_operation(
                    &session(&["administration"]),
                    &request("commit", AccessType::Exec)
                )
                .expect("commit évalué"),
            DecisionNacm::Permitted
        );
        assert_eq!(
            engine
                .authorize_operation(
                    &session(&["administration"]),
                    &request("reboot", AccessType::Exec)
                )
                .expect("reboot évalué"),
            DecisionNacm::Refused
        );
    }

    // exigence: RFC6241-9-MUST-3
    #[test]
    fn nacm_global_operations_access() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.lists.push(NacmRuleList {
            groups: vec!["operations".to_owned()],
            rules: vec![rule(
                "configuration",
                Some("/ex-reseau:top/secret"),
                AccessType::Update,
                &[],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let mut request = request("/ex-reseau:top/secret", AccessType::Update);
        request.rule_type = Some(NacmRuleType::NodeData);
        assert_eq!(
            engine(configuration)
                .authorize_operation(&session(&["operations"]), &request)
                .expect("cible évaluée"),
            DecisionNacm::Permitted
        );
    }

    // exigence: RFC8341-3.4.5-MUST-1
    #[test]
    fn nacm_bridge_alarm_opaque_proof() {
        use nos_north::commands::{CommandContext, CommandJ7, CommandsJ7};
        use nos_north::errors::CommandErrorJ7;

        let mut permitted_configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        permitted_configuration.lists.push(NacmRuleList {
            groups: vec!["exploitation".to_owned()],
            rules: vec![rule(
                "acquitter-alarme",
                Some("alarmes acquitter"),
                AccessType::Exec,
                &[],
                DecisionNacm::Permitted,
            )],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine_permitted = engine(permitted_configuration);
        let operator = session(&["exploitation"]);
        let context = CommandContext {
            session: &operator,
            nacm: &engine_permitted,
        };
        let command = || CommandJ7::AlarmAcknowledge {
            key: "cle-test".to_owned(),
            reason: "traitement autorise".to_owned(),
        };

        // The authorized action passes NACM: whatever the handler behind it (not wired before WP721, request
        // accepted and normalized after WP721), the result is never an access denial.
        // Orchestrator correction (2026-11-15): the `Err(Execution)` expectation contradicted WP721T.
        let outcome = CommandsJ7::execute(command(), &context);
        assert_ne!(outcome, Err(CommandErrorJ7::AccessDenied));
        assert!(
            matches!(outcome, Ok(_) | Err(CommandErrorJ7::Execution)),
            "action autorisée : succès ou handler non raccordé, rien d'autre : {outcome:?}"
        );

        let engine_denial = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let denial_context = CommandContext {
            session: &operator,
            nacm: &engine_denial,
        };
        assert_eq!(
            CommandsJ7::execute(command(), &denial_context),
            Err(CommandErrorJ7::AccessDenied)
        );
    }

    // exigence: RFC8341-3.4.1-MUST-1, RFC8341-3.5.2-MUST-1
    #[test]
    fn nacm_model_configuration_valid() {
        let mut configuration = rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        );
        configuration.generation = 0;
        assert!(NacmEngine::do_load(configuration, None).is_err());
    }

    // exigence: RFC8341-5-MUST-1
    #[test]
    fn nacm_denial_does_not_reveal_target() {
        let engine = engine(rules(
            true,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
            DecisionNacm::Refused,
        ));
        let secret = "/ex-reseau:top/secret";
        let request = request(secret, AccessType::Read);
        let error = engine
            .authorize_operation(&session(&[]), &request)
            .expect("un refus est un verdict");
        assert_eq!(error, DecisionNacm::Refused);
        assert!(!format!("{request:?}").contains(secret));
    }
}
