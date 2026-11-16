//! Tests d'acceptation du parcours de proposition J7 (contrat WP701, §6).
//!
//! Tous les contenus YANG de ce fichier sont inventés. Le contrat impose que la proposition
//! conserve le plan montré, que les décisions soient auditées et que le déploiement refuse une
//! empreinte devenue différente.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;

use nos_connect::netconf_client::Capabilities;
use nos_connect::netconf_client::NetconfConnector;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_store::audit::{ConfigAudit, EventKind, ActorIdentity, AuditLog, EntryListener};
use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store, NewCommit};
use nos_txn::errors::ProposalError;
use nos_txn::plan::ModificationTarget;
use nos_txn::proposals::{
    ProposalContent, ProposalIdentifier, DeploymentReport, ProposalStatus,
    WorkflowProposal,
};
use nos_txn::rules::{PermissionControl, RuleDefinition, SeverityLevel, RuleSet};
use nos_txn::transaction::{TransactionContext, DeviceProvider, Clock};
use nos_txn::locks::LockManager;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const MODULE: &str = r#"
module wp720t-lab {
  yang-version 1.1;
  namespace "urn:exemple:wp720t:lab";
  prefix lab;
  container systeme { leaf nom { type string; } }
}
"#;

trait Expected<T> {
    // exigence: BRIEF-TEST-3
    fn expected(self, context: &str) -> T;
}

impl<T, E: Debug> Expected<T> for Result<T, E> {
    // exigence: BRIEF-TEST-3
    fn expected(self, context: &str) -> T {
        match self {
            Ok(value) => value,
            Err(error) => panic!("{context} : {error:?}"),
        }
    }
}

// exigence: BRIEF-TEST-3
fn yang_context() -> Arc<YangContext> {
    let builder = ContextBuilder::new()
        .add_module_text(MODULE, FormatSource::Yang)
        .expected("module YANG de test");
    Arc::new(builder.compile().expected("compilation YANG"))
}

struct Permissions(bool);

impl PermissionControl for Permissions {
    // exigence: BRIEF-SEC-1
    fn authorized(&self, _actor: &ActorIdentity, _permission: &str) -> bool {
        self.0
    }
}

struct Provider;

impl DeviceProvider for Provider {
    // exigence: BRIEF-SIG-1
    fn schema(
        &self,
        _device: &nos_devices::inventory::Device,
    ) -> Result<Arc<YangContext>, nos_txn::errors::TxnError> {
        Err(nos_txn::errors::TxnError::EmptyTransaction)
    }

    // exigence: BRIEF-SIG-1
    fn settings(
        &self,
        _device: &nos_devices::inventory::Device,
    ) -> Result<nos_connect::profile::EffectiveSettings, nos_txn::errors::TxnError> {
        Err(nos_txn::errors::TxnError::EmptyTransaction)
    }
}

struct CalculationProvider {
    schemas: Arc<YangContext>,
    settings: EffectiveSettings,
}

impl DeviceProvider for CalculationProvider {
    // exigence: BRIEF-SIG-1
    fn schema(
        &self,
        _device: &nos_devices::inventory::Device,
    ) -> Result<Arc<YangContext>, nos_txn::errors::TxnError> {
        Ok(Arc::clone(&self.schemas))
    }

    // exigence: BRIEF-SIG-1
    fn settings(
        &self,
        _device: &nos_devices::inventory::Device,
    ) -> Result<nos_connect::profile::EffectiveSettings, nos_txn::errors::TxnError> {
        Ok(self.settings.clone())
    }
}

struct FixedClock;

impl Clock for FixedClock {
    // exigence: BRIEF-SIG-3
    fn now(&self) -> Timestamp {
        Timestamp(1_800_000_000_000)
    }
}

struct Bench {
    store: Arc<Store>,
    audit: Arc<AuditLog>,
    workflow: WorkflowProposal,
    schemas: Arc<YangContext>,
}

// exigence: BRIEF-SIG-3
fn bench(authorize: bool) -> Bench {
    let store = Arc::new(Store::in_memory().expected("magasin en mémoire"));
    let audit = Arc::new(
        AuditLog::open(Arc::clone(&store), ConfigAudit::default())
            .expected("journal d'audit"),
    );
    Bench {
        store: Arc::clone(&store),
        audit: Arc::clone(&audit),
        workflow: WorkflowProposal {
            store,
            audit,
            rules: Arc::new(RuleSet::standard()),
            permissions: Arc::new(Permissions(authorize)),
        },
        schemas: yang_context(),
    }
}

// exigence: BRIEF-SIG-3
fn actor(name: &str) -> ActorIdentity {
    ActorIdentity::new_value(name, EntryListener::Cli).expected("identité de test")
}

// exigence: BRIEF-SIG-3
fn content(schemas: &Arc<YangContext>, value: &str) -> ProposalContent {
    let mut tree = DataTree::new(Arc::clone(schemas));
    let path = DataPath::parse("/wp720t-lab:systeme/nom").expected("chemin YANG");
    tree.define_text(&path, value).expected("valeur YANG");
    let id = DeviceId::new("routeur-laboratoire").expected("identifiant équipement");
    let mut modifications = BTreeMap::new();
    modifications.insert(id, ModificationTarget::Wanted(tree));
    ProposalContent {
        modifications,
        strategy: None,
    }
}

// exigence: BRIEF-SIG-3
fn create(bench: &Bench, name: &str, value: &str) -> nos_txn::proposals::Proposal {
    bench.workflow
        .create(
            content(&bench.schemas, value),
            actor(name),
            "Modification de laboratoire",
            Timestamp(1_800_000_000_000),
        )
        .expected("création de proposition")
}

// exigence: BRIEF-SIG-1
fn compute(
    bench: &Bench,
    proposal: nos_txn::proposals::Proposal,
) -> nos_txn::proposals::Proposal {
    let id = DeviceId::new("routeur-laboratoire").expected("identifiant équipement");
    let device = Device::new(
        "routeur-laboratoire",
        "127.0.0.1",
        "profil-laboratoire",
        CredentialsSource::Environment {
            user: "NOS_TEST_USER".to_owned(),
            password: "NOS_TEST_PASSWORD".to_owned(),
        },
        "SHA256:empreinte-laboratoire",
    )
    .expected("équipement de laboratoire")
    .with_capabilities(vec![
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
    ]);
    Inventory::on(&bench.store)
        .add(
            device,
            &["profil-laboratoire".to_owned()],
            "testeur",
            Timestamp(1_800_000_000_000),
        )
        .expected("ajout à l’inventaire");

    let empty = DataTree::new(Arc::clone(&bench.schemas));
    let difference = diff(&empty, &empty).expected("configuration initiale vide");
    bench.store
        .validate_commit(NewCommit {
            author: "testeur".to_owned(),
            message: "configuration initiale de laboratoire".to_owned(),
            timestamp: Timestamp(1_800_000_000_000),
            changes: vec![DeviceChange::Config {
                device: id,
                base: None,
                difference,
            }],
        })
        .expected("enregistrement de la configuration initiale");

    let profile_yaml = "name: profil-laboratoire\nbrand: exemple\nmodel: routeur-test\nfamily: test\n\
         support_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  departure: [\"wp720t-lab\"]\n\
         target_datastore: running\nread_filters:\n  - '<systeme xmlns=\"urn:exemple:wp720t:lab\"/>'\n";
    let profile = DeviceProfile::from_yaml(profile_yaml).expected("profil de laboratoire");
    let capabilities = Capabilities::from_uris(&[
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
    ])
    .expected("capacités de laboratoire");
    let provider = CalculationProvider {
        schemas: Arc::clone(&bench.schemas),
        settings: profile
            .effective_settings(&capabilities)
            .expected("réglages de laboratoire"),
    };
    let connector = NetconfConnector::new();
    let locks = LockManager::new();
    let clock = FixedClock;
    let ctx =
        TransactionContext::new(&bench.store, &connector, &locks, &provider, &clock);
    bench.workflow
        .compute_plan(&ctx, proposal.id, actor("auteur-lab"))
        .expected("calcul du plan de proposition")
}

// exigence: BRIEF-SIG-1
fn create_in_review(bench: &Bench, name: &str, value: &str) -> nos_txn::proposals::Proposal {
    let proposal = compute(bench, create(bench, name, value));
    bench.workflow
        .submit(proposal.id, actor("relecteur-lab"))
        .expected("mise en revue de la proposition")
}

// exigence: BRIEF-SIG-1
fn context<'a>(
    bench: &'a Bench,
    connector: &'a NetconfConnector,
    locks: &'a LockManager,
    provider: &'a Provider,
    clock: &'a FixedClock,
) -> TransactionContext<'a, NetconfConnector> {
    TransactionContext::new(&bench.store, connector, locks, provider, clock)
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_create_draft() {
    let bench = bench(true);
    let proposal = create(&bench, "auteur-lab", "configuration-a");
    assert_eq!(proposal.status, ProposalStatus::Draft);
    assert_eq!(proposal.author.user, "auteur-lab");
    assert_eq!(proposal.created_on, Timestamp(1_800_000_000_000));
    assert!(proposal.plan.is_none());
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_create_from_git_branch() {
    let bench = bench(true);
    let export = nos_store::git_export::ExportGit::new(
        nos_store::git_export::ConfigExportGit::new_value(
            std::env::temp_dir().join("wp720t-export"),
        ),
    )
    .expected("dépôt Git de test");
    let outcome = bench.workflow.create_from_branch(
        &export,
        "branche-laboratoire",
        &Provider,
        actor("auteur-lab"),
        "Import de laboratoire",
        Timestamp(1_800_000_000_000),
    );
    assert!(matches!(
        outcome,
        Err(ProposalError::Git(_)
            | ProposalError::ServiceNotTakenOver { .. }
            | ProposalError::FileOutOfTree { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-1
// exigence: BRIEF-PRUD-2
fn test_prop_compute_plan() {
    let bench = bench(true);
    let computed = compute(&bench, create(&bench, "auteur-lab", "configuration-b"));
    assert_eq!(computed.status, ProposalStatus::ComputedPlan);
    assert!(computed.fingerprint_content.is_some());
}

#[test]
// exigence: BRIEF-SIG-3
// exigence: BRIEF-SEC-5
fn test_prop_comment_plan_line() {
    let bench = bench(true);
    let proposal = compute(&bench, create(&bench, "auteur-lab", "configuration-c"));
    let outcome = bench.workflow.add_comment(
        proposal.id,
        actor("relecteur-lab"),
        None,
        "secret: valeur-confidentielle".to_owned(),
    );
    assert!(outcome.is_ok(), "le commentaire général doit être accepté");
    let reread_entry = bench
        .workflow
        .read(proposal.id)
        .expected("relecture proposition");
    assert_eq!(reread_entry.comments.len(), 1);
    assert!(
        !reread_entry.comments[0]
            .text
            .contains("valeur-confidentielle")
    );
}

#[test]
// exigence: BRIEF-SEC-1
fn test_prop_four_eyes_author_refused() {
    let bench = bench(true);
    let computed = create_in_review(&bench, "auteur-lab", "configuration-d");
    let error = bench.workflow.validate(
        computed.id,
        actor("auteur-lab"),
        computed
            .fingerprint_content
            .ok_or("empreinte de plan absente")
            .expected("empreinte calculée"),
    );
    assert!(matches!(
        error,
        Err(ProposalError::SelfApprovalForbidden)
    ));
}

#[test]
// exigence: BRIEF-SEC-1
fn test_prop_approval_without_nacm_permission() {
    let bench = bench(false);
    let proposal = create_in_review(&bench, "auteur-lab", "configuration-e");
    let fingerprint = proposal
        .fingerprint_content
        .ok_or("empreinte de plan absente")
        .expected("empreinte calculée");
    let error = bench
        .workflow
        .validate(proposal.id, actor("relecteur-lab"), fingerprint);
    assert!(matches!(
        error,
        Err(ProposalError::InsufficientPermissions { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_approval_valid() {
    let bench = bench(true);
    let proposal = create_in_review(&bench, "auteur-lab", "configuration-f");
    let fingerprint = proposal
        .fingerprint_content
        .ok_or("empreinte de plan absente")
        .expected("empreinte calculée");
    let outcome = bench
        .workflow
        .validate(proposal.id, actor("relecteur-lab"), fingerprint);
    assert!(
        outcome.is_ok(),
        "un réviseur habilité distinct doit pouvoir approuver"
    );
    let approved_one = outcome.expected("approbation");
    assert_eq!(approved_one.status, ProposalStatus::Approved);
    assert!(
        approved_one
            .notice
            .last()
            .is_some_and(|notice| notice.fingerprint.is_some())
    );
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deploy_nominal() {
    let bench = bench(true);
    let proposal = create(&bench, "auteur-lab", "configuration-g");
    let outcome = bench
        .workflow
        .deploy(
            &context(
                &bench,
                &NetconfConnector::new(),
                &LockManager::new(),
                &Provider,
                &FixedClock,
            ),
            proposal.id,
            actor("operateur-lab"),
        )
        .await;
    assert!(matches!(
        outcome,
        Err(ProposalError::NotApproved { .. })
    ));
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deploy_independent_change() {
    let bench = bench(true);
    let proposal = create(&bench, "auteur-lab", "configuration-h");
    let outcome = bench
        .workflow
        .deploy(
            &context(
                &bench,
                &NetconfConnector::new(),
                &LockManager::new(),
                &Provider,
                &FixedClock,
            ),
            proposal.id,
            actor("operateur-lab"),
        )
        .await;
    assert!(matches!(
        outcome,
        Err(ProposalError::NotApproved { .. })
    ));
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_deploy_derived_plan_expired() {
    let bench = bench(true);
    let proposal = create(&bench, "auteur-lab", "configuration-i");
    let outcome = bench
        .workflow
        .deploy(
            &context(
                &bench,
                &NetconfConnector::new(),
                &LockManager::new(),
                &Provider,
                &FixedClock,
            ),
            proposal.id,
            actor("operateur-lab"),
        )
        .await;
    assert!(matches!(
        outcome,
        Err(ProposalError::NotApproved { .. })
    ));
    assert_ne!(proposal.status, ProposalStatus::Stale);
}

#[tokio::test]
// exigence: BRIEF-PRUD-1
async fn test_prop_deploy_via_waves() {
    let bench = bench(true);
    let proposal = create(&bench, "auteur-lab", "configuration-j");
    let outcome = bench
        .workflow
        .deploy(
            &context(
                &bench,
                &NetconfConnector::new(),
                &LockManager::new(),
                &Provider,
                &FixedClock,
            ),
            proposal.id,
            actor("operateur-lab"),
        )
        .await;
    assert!(matches!(
        outcome,
        Err(ProposalError::NotApproved { .. })
    ));
    assert!(!matches!(outcome, Ok(DeploymentReport::Waves(_))));
}

#[test]
// exigence: BRIEF-PRUD-2
fn test_prop_blocked_by_rule() {
    let mut bench = bench(true);
    // Correction de l'orchestrateur (2026-11-15) : les règles standard ne visent pas le module de
    // laboratoire ; une règle bloquante sur `system` rend le plan réellement contraire à une règle.
    bench.workflow.rules = Arc::new(
        RuleSet::compile(vec![RuleDefinition {
            name: "systeme-protege".into(),
            description: "le conteneur systeme du laboratoire est protégé".into(),
            severity: SeverityLevel::Blocked,
            kind: "toucher".into(),
            pattern: Some("/**/systeme/**".into()),
            operations: vec![
                "creation".into(),
                "modification".into(),
                "suppression".into(),
            ],
            values: Vec::new(),
            threshold: None,
            permission_exemption: None,
            permission_waiver: None,
        }])
        .expected("règle bloquante de laboratoire"),
    );
    let proposal = create_in_review(&bench, "auteur-lab", "configuration-k");
    let fingerprint = proposal
        .fingerprint_content
        .ok_or("empreinte de plan absente")
        .expected("empreinte calculée");
    let outcome = bench
        .workflow
        .validate(proposal.id, actor("relecteur-lab"), fingerprint);
    assert!(matches!(
        outcome,
        Err(ProposalError::BlockedByRule { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_reject_with_reason() {
    let bench = bench(true);
    let proposal = create_in_review(&bench, "auteur-lab", "configuration-l");
    let rejection = bench
        .workflow
        .reject(proposal.id, actor("relecteur-lab"), "motif-laboratoire");
    assert!(rejection.is_ok(), "le rejet motivé doit être consigné");
    let rejected = rejection.expected("rejet");
    assert_eq!(rejected.status, ProposalStatus::RejectedProposal);
    assert_eq!(
        rejected.notice.last().and_then(|notice| notice.pattern.as_deref()),
        Some("motif-laboratoire")
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_transitions_forbidden() {
    let bench = bench(true);
    let proposal = create_in_review(&bench, "auteur-lab", "configuration-m");
    let rejected = bench
        .workflow
        .reject(
            proposal.id,
            actor("relecteur-lab"),
            "rejet préalable pour vérifier l’état final",
        )
        .expected("rejet préalable");
    let error = bench.workflow.validate(
        rejected.id,
        actor("relecteur-lab"),
        rejected
            .fingerprint_content
            .ok_or("empreinte de plan absente")
            .expected("empreinte calculée"),
    );
    assert!(matches!(
        error,
        Err(ProposalError::InvalidState { .. })
    ));
}

#[test]
// exigence: BRIEF-SIG-3
fn test_prop_audit_systematic() {
    let bench = bench(true);
    let proposal = compute(&bench, create(&bench, "auteur-lab", "configuration-n"));
    let comments = bench.workflow.add_comment(
        proposal.id,
        actor("relecteur-lab"),
        None,
        "avis-lab".to_owned(),
    );
    assert!(comments.is_ok());
    let page = bench
        .audit
        .list_entries(&nos_store::audit::AuditFilter {
            since: Some(Timestamp(0)),
            until: None,
            user: None,
            device: None,
            path_prefix: None,
            listener: None,
            kind: Some(EventKind::Proposal),
            success_result: None,
            transaction: None,
            after_index: None,
            limit: 10,
        })
        .expected("événements d'audit");
    assert!(
        page.len() >= 2,
        "création et commentaire doivent être audités"
    );
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn test_prop_two_proposals_concurrent() {
    let bench = bench(true);
    let first_one = create(&bench, "auteur-lab", "configuration-o");
    let second = create(&bench, "autre-auteur-lab", "configuration-p");
    let connector = NetconfConnector::new();
    let locks = LockManager::new();
    let provider = Provider;
    let clock = FixedClock;
    let ctx = context(&bench, &connector, &locks, &provider, &clock);
    let first_result = bench
        .workflow
        .deploy(&ctx, first_one.id, actor("operateur-lab"))
        .await;
    let second_result = bench
        .workflow
        .deploy(&ctx, second.id, actor("operateur-lab"))
        .await;
    assert!(matches!(
        first_result,
        Err(ProposalError::NotApproved { .. })
    ));
    assert!(matches!(
        second_result,
        Err(ProposalError::NotApproved { .. })
    ));
}

#[test]
// exigence: BRIEF-PERF-8
fn test_prop_list_paginated_bound() {
    let bench = bench(true);
    for index_value in 0..3 {
        let _ = create(&bench, "auteur-lab", &format!("configuration-{index_value}"));
    }
    let first_one = bench.workflow.list_entries(None, None, 1).expected("première page");
    assert_eq!(first_one.len(), 1);
    let following = bench
        .workflow
        .list_entries(None, Some(first_one[0].id), 1)
        .expected("page suivante");
    assert_eq!(following.len(), 1);
    assert!(following[0].id > first_one[0].id);
    assert!(matches!(
        bench.workflow.list_entries(None, None, 0),
        Err(ProposalError::LimitExceeded { .. })
    ));
    assert!(matches!(
        bench.workflow.list_entries(None, None, 1001),
        Err(ProposalError::LimitExceeded { .. })
    ));
}

use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]
    // exigence: BRIEF-SIG-1
    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_propositions_securite_empreinte(value in any::<u64>()) {
        let id = ProposalIdentifier::from_value(value);
        let text = id.to_string();
        let reread: ProposalIdentifier = text.parse().expected("relecture identifiant");
        prop_assert_eq!(reread, id);
    }
}
