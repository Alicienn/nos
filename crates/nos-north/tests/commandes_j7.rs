//! Acceptance tests of the J7 operations commands of `nos-north`.

use nos_north::commands::{
    AlarmFilterJ7, AuditFilterJ7, CommandContext, CommandJ7, CommandsJ7, PaginationJ7,
};
use nos_north::errors::CommandErrorJ7;
use nos_north::nacm::{
    AccessType, DecisionNacm, NacmEngine, NacmRule, NacmRuleList, NacmRuleType, RulesInForce,
    SessionNacm,
};

fn context(exec_default: DecisionNacm) -> Option<(SessionNacm, NacmEngine)> {
    let session = SessionNacm::authenticated("operateur-j7".to_owned(), Vec::new());
    let engine = NacmEngine::do_load(
        RulesInForce {
            generation: 1,
            active: true,
            operational_configuration: true,
            active_external_groups: false,
            exec_default,
            reading_default: DecisionNacm::Refused,
            default_write: DecisionNacm::Refused,
            lists: Vec::new(),
        },
        None,
    )
    .ok()?;
    Some((session, engine))
}

fn command_context<'a>(session: &'a SessionNacm, engine: &'a NacmEngine) -> CommandContext<'a> {
    CommandContext {
        session,
        nacm: engine,
    }
}

// exigence: NSO-OPS-ALARME-06
// exigence: BRIEF-SIG-3
// exigence: BRIEF-TEST-3
#[test]
fn command_alarm_list() {
    let fixture = context(DecisionNacm::Permitted);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, engine)) = fixture else {
        return;
    };
    let context = command_context(&session, &engine);
    let command = CommandJ7::AlarmsList {
        filter: AlarmFilterJ7 {
            active_set: Some(true),
            severity: Some("majeure".to_owned()),
            device: Some("routeur-lac-17".to_owned()),
            alarm_type: Some("lien-instables".to_owned()),
            page: PaginationJ7 {
                start: 0,
                limit: 25,
            },
        },
        json: true,
    };

    let outcome = CommandsJ7::execute(command, &context);
    assert!(
        outcome.is_ok(),
        "la liste filtrée autorisée doit être rendue"
    );
    if let Ok(output) = outcome {
        assert!(
            output.json.is_some(),
            "--json doit produire une sortie structurée"
        );
    }
}

// exigence: NSO-OPS-ALARME-07
// exigence: BRIEF-TEST-3
#[test]
fn command_alarm_ack() {
    let fixture = context(DecisionNacm::Permitted);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, engine)) = fixture else {
        return;
    };
    let authorized_context = command_context(&session, &engine);
    let acknowledgement = CommandsJ7::execute(
        CommandJ7::AlarmAcknowledge {
            key: "alarme-bleu-204".to_owned(),
            reason: "vérification terrain terminée".to_owned(),
        },
        &authorized_context,
    );
    assert!(
        acknowledgement.is_ok(),
        "l'acquittement autorisé doit réussir"
    );

    let fixture_refused = context(DecisionNacm::Refused);
    assert!(
        fixture_refused.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session_refusee, moteur_refuse)) = fixture_refused else {
        return;
    };
    let forbidden_context = command_context(&session_refusee, &moteur_refuse);
    let denial = CommandsJ7::execute(
        CommandJ7::AlarmAcknowledge {
            key: "alarme-bleu-204".to_owned(),
            reason: "raison de test".to_owned(),
        },
        &forbidden_context,
    );
    assert_eq!(denial, Err(CommandErrorJ7::AccessDenied));
}

// exigence: NSO-OPS-AUDIT-02
// exigence: BRIEF-SIG-3
// exigence: BRIEF-TEST-3
#[test]
fn command_audit_history() {
    let fixture = context(DecisionNacm::Permitted);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, engine)) = fixture else {
        return;
    };
    let context = command_context(&session, &engine);
    let command = CommandJ7::AuditList {
        filter: AuditFilterJ7 {
            since: Some("2026-05-01T00:00:00Z".to_owned()),
            up_to: Some("2026-05-03T12:00:00Z".to_owned()),
            user: Some("operateur-j7".to_owned()),
            device: Some("routeur-lac-17".to_owned()),
            listener: Some("cli".to_owned()),
            page: PaginationJ7 {
                start: 10,
                limit: 20,
            },
        },
    };

    let outcome = CommandsJ7::execute(command, &context);
    assert!(
        outcome.is_ok(),
        "l'historique autorisé et borné doit être rendu"
    );
    if let Ok(output) = outcome {
        assert!(
            !output.text.is_empty(),
            "la page d'audit doit contenir ses résultats"
        );
    }
}

// exigence: BRIEF-PRUD-1
// exigence: BRIEF-PRUD-2
// exigence: BRIEF-TEST-3
#[test]
fn command_wave_pause_resume() {
    let fixture = context(DecisionNacm::Permitted);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, engine)) = fixture else {
        return;
    };
    let context = command_context(&session, &engine);
    let pause = CommandsJ7::execute(
        CommandJ7::WavePause {
            identifier: "vague-littoral-8".to_owned(),
        },
        &context,
    );
    assert!(
        pause.is_ok(),
        "la mise en pause autorisée doit rendre le nouvel état"
    );

    let resumption = CommandsJ7::execute(
        CommandJ7::WaveResume {
            identifier: "vague-littoral-8".to_owned(),
        },
        &context,
    );
    assert!(
        resumption.is_ok(),
        "la reprise autorisée doit rendre le nouvel état"
    );
    if let (Ok(pause), Ok(resumption)) = (pause, resumption) {
        assert_ne!(
            pause.text, resumption.text,
            "les états après pause et reprise diffèrent"
        );
    }

    let rules = CommandsJ7::execute(
        CommandJ7::TestRules {
            file: "plan-lac-17.json".to_owned(),
        },
        &context,
    );
    assert!(
        rules.is_ok(),
        "l'évaluation hors ligne des règles doit être disponible"
    );
}

// exigence: BRIEF-SIG-3
// exigence: BRIEF-SIG-1
// exigence: NSO-OPS-CONFORMITE-06
// exigence: NSO-OPS-CONFORMITE-07
// exigence: BRIEF-TEST-3
#[test]
fn command_proposal_approve() {
    let fixture = context(DecisionNacm::Permitted);
    assert!(
        fixture.is_some(),
        "les règles NACM de test doivent être valides"
    );
    let Some((session, engine)) = fixture else {
        return;
    };
    let context = command_context(&session, &engine);
    let outcome = CommandsJ7::execute(
        CommandJ7::ProposalApprove {
            identifier: "proposition-ambre-52".to_owned(),
        },
        &context,
    );
    assert!(
        outcome.is_ok(),
        "l'approbation autorisée par un tiers doit réussir"
    );
    if let Ok(output) = outcome {
        assert!(
            !output.text.is_empty(),
            "la réponse doit confirmer l'approbation"
        );
    }
}

// exigence: RFC8341-3.4.4-MUST-1
// exigence: NSO-OPS-NACM-03
// exigence: BRIEF-TEST-3
#[test]
fn command_nacm_denied() {
    let session = SessionNacm::authenticated("operateur-j7".to_owned(), Vec::new());
    let engine = NacmEngine::do_load(
        RulesInForce {
            generation: 1,
            active: true,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: DecisionNacm::Permitted,
            reading_default: DecisionNacm::Refused,
            default_write: DecisionNacm::Refused,
            lists: vec![NacmRuleList {
                groups: Vec::new(),
                rules: vec![NacmRule {
                    name: "refus-audit-verify".to_owned(),
                    module: "nos-north".to_owned(),
                    path: None,
                    rpc: Some("audit verify".to_owned()),
                    access: vec![AccessType::Exec],
                    all_access: false,
                    groups: Vec::new(),
                    command: None,
                    decision: DecisionNacm::Refused,
                    rule_type: Some(NacmRuleType::ProtocolOperation),
                }],
                users: vec!["operateur-j7".to_owned()],
                external_groups: Vec::new(),
            }],
        },
        None,
    );
    assert!(engine.is_ok(), "la règle ciblée doit être valide");
    let Ok(engine) = engine else {
        return;
    };
    let context = command_context(&session, &engine);
    let outcome = CommandsJ7::execute(CommandJ7::AuditVerify, &context);

    assert_eq!(outcome, Err(CommandErrorJ7::AccessDenied));
    if let Err(error) = outcome {
        assert_eq!(error.to_string(), "accès refusé");
    }
}
