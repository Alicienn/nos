//! NACM properties tested through the public API of the WP703 engine.

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_north::nacm::{
        DecisionNacm, NacmRequest, NacmRuleList, NacmEngine, NacmRule, RulesInForce,
        SessionNacm, AccessType, NacmRuleType,
    };
    use nos_yang::context::{ContextBuilder, FormatSource};
    use proptest::prelude::{ProptestConfig, any, prop_assert, prop_assert_eq, proptest};

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn rules(active: bool, exec: DecisionNacm, reading: DecisionNacm) -> RulesInForce {
        RulesInForce {
            generation: 1,
            active,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: exec,
            reading_default: reading,
            default_write: DecisionNacm::Refused,
            lists: Vec::new(),
        }
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn request(target: &str, access: AccessType) -> NacmRequest {
        NacmRequest {
            module: "ex-propriete".to_owned(),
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

    // exigence: RFC8341-3.4-MUST-1
    fn engine(rules: RulesInForce) -> NacmEngine {
        NacmEngine::do_load(rules, None).expect("instantané valide")
    }

    // exigence: RFC8341-3.4.4-MUST-1, RFC8341-3.4.5-MUST-1
    fn session() -> SessionNacm {
        SessionNacm::authenticated(
            "testeur-propriete".to_owned(),
            vec!["groupe-test".to_owned()],
        )
    }

    // exigence: RFC8341-3.4.4-MUST-1
    fn rule_deny(target: &str) -> NacmRule {
        NacmRule {
            name: "refus-cible".to_owned(),
            module: "*".to_owned(),
            path: Some(target.to_owned()),
            rpc: Some(target.to_owned()),
            access: vec![AccessType::Exec],
            all_access: false,
            groups: Vec::new(),
            command: None,
            decision: DecisionNacm::Refused,
            rule_type: None,
        }
    }

    // exigence: RFC8341-3.4.5-MUST-1
    const MODEL: &str = r#"
module nacm-propriete {
  yang-version 1.1;
  namespace "urn:nos:test:nacm-propriete";
  prefix np;
  container top {
    leaf public { type string; }
    leaf secret { type string; }
  }
}
"#;

    // exigence: RFC8341-3.4.5-MUST-1
    fn tree(secret: &str) -> DataTree {
        let context = ContextBuilder::new()
            .add_module_text(MODEL, FormatSource::Yang)
            .expect("module valide")
            .compile()
            .expect("modèle compilé");
        let mut tree = DataTree::new(Arc::new(context));
        tree
            .define_text(
                &DataPath::parse("/nacm-propriete:top/public").expect("chemin public"),
                "visible",
            )
            .expect("feuille publique créée");
        tree
            .define_text(
                &DataPath::parse("/nacm-propriete:top/secret").expect("chemin secret"),
                secret,
            )
            .expect("feuille secrète créée");
        tree
    }

    // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
    proptest! {
        #![proptest_config(ProptestConfig {
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
        #[test]
        fn prop_enable_false_omnipresent(target in "[a-z][a-z0-9-]{0,24}", index_value in 0u8..5) {
            let access = [AccessType::Read, AccessType::Create, AccessType::Update, AccessType::Delete, AccessType::Exec][usize::from(index_value)];
            let engine = engine(rules(false, DecisionNacm::Refused, DecisionNacm::Refused));
            let verdict = engine.authorize_operation(&session(), &request(&target, access));
            prop_assert_eq!(verdict, Ok(DecisionNacm::Permitted));
        }

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
        #[test]
        fn prop_monotonie_deny(target in "[a-z][a-z0-9-]{0,24}", base_permis in any::<bool>()) {
            let decision_base = if base_permis { DecisionNacm::Permitted } else { DecisionNacm::Refused };
            let mut configuration = rules(true, decision_base, DecisionNacm::Refused);
            let request = request(&target, AccessType::Exec);
            let prior = engine(configuration.clone()).authorize_operation(&session(), &request)
                .expect("verdict initial");
            configuration.lists.push(NacmRuleList {
                groups: vec!["groupe-test".to_owned()],
                rules: vec![rule_deny(&target)],
                users: Vec::new(),
                external_groups: Vec::new(),
            });
            let after = engine(configuration).authorize_operation(&session(), &request)
                .expect("verdict après ajout de refus");
            prop_assert!(prior != DecisionNacm::Refused || after != DecisionNacm::Permitted);
            prop_assert_eq!(after, DecisionNacm::Refused);
        }

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.5-MUST-1
        #[test]
        fn prop_filtrage_sous_ensemble(secret in "[a-z]{1,23}") {
            let tree_initial = tree(&secret);
            let mut configuration = rules(true, DecisionNacm::Refused, DecisionNacm::Refused);
            configuration.lists.push(NacmRuleList {
                groups: vec!["groupe-test".to_owned()],
                rules: vec![
                    NacmRule {
                        name: "autoriser-public".to_owned(), module: "*".to_owned(),
                        path: Some("/nacm-propriete:top/public".to_owned()), rpc: None,
                        access: vec![AccessType::Read], all_access: false,
                        groups: Vec::new(), command: None,
                        decision: DecisionNacm::Permitted,
                        rule_type: Some(NacmRuleType::NodeData),
                    },
                ],
                users: Vec::new(), external_groups: Vec::new(),
            });
            let output = engine(configuration).filter_read(&session(), &tree_initial);
            prop_assert!(output.is_ok(), "un utilisateur doit recevoir l'arbre expurgé");
            let output = output.expect("arbre filtré attendu");
            let public = DataPath::parse("/nacm-propriete:top/public").expect("chemin public");
            let secret = DataPath::parse("/nacm-propriete:top/secret").expect("chemin secret");
            prop_assert!(output.obtain(&public).is_some());
            prop_assert!(output.obtain(&secret).is_none());
            prop_assert!(output.size() < tree_initial.size());
        }

        // exigence: BRIEF-TEST-1, BRIEF-TEST-3, RFC8341-3.4.4-MUST-1
        #[test]
        fn prop_determinisme(target in "[a-z][a-z0-9-]{0,24}", index_value in 0u8..5) {
            let access = [AccessType::Read, AccessType::Create, AccessType::Update, AccessType::Delete, AccessType::Exec][usize::from(index_value)];
            let engine = engine(rules(true, DecisionNacm::Permitted, DecisionNacm::Refused));
            let request = request(&target, access);
            let first = engine.authorize_operation(&session(), &request);
            let second = engine.authorize_operation(&session(), &request);
            prop_assert_eq!(first, second);
        }
    }
}
