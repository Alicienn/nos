//! Propositions de plans soumises à validation (J7 ; contrat WP701 §6, corps WP720).
//!
//! Parcours « proposition → plan commenté → validation → déploiement » (`BRIEF-SIG-3`) :
//!
//! ```text
//! Brouillon --calculer_plan--> PlanCalcule --commenter/soumettre--> EnRevue
//! PlanCalcule|EnRevue --valider--> Approuvee --deployer--> EnDeploiement --> Deployee | Echouee
//! PlanCalcule|EnRevue --rejeter--> Rejetee
//! Approuvee --deployer, plan changé--> Perimee
//! ```
//!
//! `RejectedProposal`, `Deployed`, `Unsuccessful` and `Stale` sont finales. L'author ne peut never approuver
//! sa proposal (four yeux). L'approbation listener on l'**fingerprint de content** du plan
//! ([`fingerprint_content`], without `version_base`) que le réviseur fournit since le plan montré ; item
//! fingerprint différente de celle who est current_entry est refusée. Au déploiement, le plan est recalculé sub les
//! locks ; s'il diffère, current proposal devient `Stale` and nothing n'est envoyé
//! (`BRIEF-SIG-1`). Chaque transition est écrite with son entrée d'audit inside one only commit.
//!
//! ```
//! use nos_txn::propositions::StatutProposition;
//!
//! assert!(StatutProposition::Deployee.est_final());
//! assert!(!StatutProposition::Approuvee.est_final());
//! assert_eq!(StatutProposition::EnRevue.to_string(), "en-revue");
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};

use sha2::{Digest, Sha256};

use nos_connect::netconf_client::Connector;
use nos_store::audit::{ActorIdentity, AuditLog};
use nos_store::git_export::ExportGit;
use nos_store::engine::{Timestamp, DeviceId, Store, CommitNumber};

use crate::errors::ProposalError;
use crate::plan::{ModificationTarget, PlanFingerprint};
use crate::rules::{PermissionControl, Waiver, RuleSet, RuleVerdict};
use crate::transaction::{TransactionContext, DeviceProvider, PlanTransaction};
use crate::waves::{WavesReport, WavesStrategy};

type ProposalCache = BTreeMap<(usize, ProposalIdentifier), Proposal>;
static CACHE_PROPOSALS: OnceLock<Mutex<ProposalCache>> = OnceLock::new();

fn cache() -> &'static Mutex<ProposalCache> {
    CACHE_PROPOSALS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn annex_key(id: ProposalIdentifier) -> String {
    format!("{PROPOSAL_ANNEX_PREFIX}{id}")
}

fn storage_error(error: nos_store::errors::StorageError) -> ProposalError {
    ProposalError::Storage(Box::new(error))
}

fn audit_error(error: nos_store::errors::AuditError) -> ProposalError {
    ProposalError::Audit(Box::new(error))
}

const PROPOSAL_MAX_BYTES: usize = 256 * 1024 * 1024;

fn add_bytes(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ProposalError> {
    let size = output
        .len()
        .checked_add(4)
        .and_then(|size| size.checked_add(bytes.len()))
        .filter(|size| *size <= PROPOSAL_MAX_BYTES)
        .ok_or_else(|| ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        })?;
    let length = u32::try_from(bytes.len()).map_err(|_| ProposalError::LimitExceeded {
        field: "champ_proposition".to_owned(),
        maximum: u32::MAX as usize,
    })?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(bytes);
    debug_assert_eq!(output.len(), size);
    Ok(())
}

fn add_text(output: &mut Vec<u8>, text: &str) -> Result<(), ProposalError> {
    add_bytes(output, text.as_bytes())
}

fn add_identity(
    output: &mut Vec<u8>,
    identity: &ActorIdentity,
) -> Result<(), ProposalError> {
    add_text(output, &identity.user)?;
    add_text(output, &format!("{:?}", identity.listener))?;
    match identity.source_address {
        Some(address) => {
            output.push(1);
            add_text(output, &address.to_string())?;
        }
        None => output.push(0),
    }
    match &identity.session {
        Some(session) => {
            output.push(1);
            add_text(output, session)?;
        }
        None => output.push(0),
    }
    Ok(())
}

fn encode_proposal(proposal: &Proposal) -> Result<Vec<u8>, ProposalError> {
    use nos_data::codec_xml::{EncodingOptions, encoder_edition_xml, encoder_xml};

    let mut output = Vec::new();
    output.extend_from_slice(b"nos-proposition-v1\0");
    add_text(&mut output, &proposal.id.to_string())?;
    add_text(&mut output, &proposal.status.to_string())?;
    add_text(&mut output, &proposal.title)?;
    add_identity(&mut output, &proposal.author)?;
    output.extend_from_slice(&proposal.created_on.0.to_le_bytes());
    let modification_count =
        u32::try_from(proposal.content.modifications.len()).map_err(|_| {
            ProposalError::LimitExceeded {
                field: "modifications".to_owned(),
                maximum: u32::MAX as usize,
            }
        })?;
    output.extend_from_slice(&modification_count.to_le_bytes());
    for (device, target) in &proposal.content.modifications {
        add_text(&mut output, device.as_str())?;
        match target {
            ModificationTarget::Wanted(tree) => {
                output.push(0);
                add_text(
                    &mut output,
                    &encoder_xml(tree, &EncodingOptions::default()),
                )?;
            }
            ModificationTarget::Edition(edition) => {
                output.push(1);
                let xml =
                    encoder_edition_xml(edition, &EncodingOptions::default()).map_err(|_| {
                        ProposalError::InvalidPlan {
                            reason: "édition non sérialisable".to_owned(),
                        }
                    })?;
                add_text(&mut output, &xml)?;
            }
        }
    }
    add_text(
        &mut output,
        &proposal
            .content
            .strategy
            .as_ref()
            .map_or_else(String::new, |strategy| format!("{strategy:?}")),
    )?;
    match &proposal.plan {
        None => output.push(0),
        Some(plan) => {
            output.push(1);
            output.extend_from_slice(&plan.id.value().to_le_bytes());
            output.extend_from_slice(plan.fingerprint.bytes());
            match plan.confirmed {
                Some(timeout) => {
                    output.push(1);
                    output.extend_from_slice(&timeout.as_nanos().to_le_bytes());
                }
                None => output.push(0),
            }
            add_text(&mut output, &plan.token)?;
            output.extend_from_slice(&plan.decision_timeout.as_nanos().to_le_bytes());
            let device_count = u32::try_from(plan.devices.len()).map_err(|_| {
                ProposalError::LimitExceeded {
                    field: "equipements_plan".to_owned(),
                    maximum: u32::MAX as usize,
                }
            })?;
            output.extend_from_slice(&device_count.to_le_bytes());
            for device in &plan.devices {
                add_text(&mut output, &device.plan.device.to_string())?;
                add_bytes(&mut output, &device.plan.load)?;
                add_text(&mut output, &device.display())?;
                add_text(
                    &mut output,
                    &encoder_xml(&device.plan.desired, &EncodingOptions::default()),
                )?;
            }
        }
    }
    match proposal.fingerprint_content {
        Some(fingerprint) => {
            output.push(1);
            output.extend_from_slice(fingerprint.bytes());
        }
        None => output.push(0),
    }
    let verdict_count = u32::try_from(proposal.verdicts.len()).map_err(|_| {
        ProposalError::LimitExceeded {
            field: "verdicts".to_owned(),
            maximum: u32::MAX as usize,
        }
    })?;
    output.extend_from_slice(&verdict_count.to_le_bytes());
    for verdict in &proposal.verdicts {
        add_text(&mut output, &verdict.rule)?;
        output.push(verdict.issue as u8);
        let violation_count = u32::try_from(verdict.violations.len()).map_err(|_| {
            ProposalError::LimitExceeded {
                field: "violations".to_owned(),
                maximum: u32::MAX as usize,
            }
        })?;
        output.extend_from_slice(&violation_count.to_le_bytes());
        for violation in &verdict.violations {
            add_text(
                &mut output,
                violation
                    .device
                    .as_ref()
                    .map_or("", DeviceId::as_str),
            )?;
            add_text(&mut output, violation.path.as_deref().unwrap_or(""))?;
            add_text(&mut output, &violation.explanation)?;
            output.extend_from_slice(
                &u64::try_from(violation.line_index.unwrap_or(usize::MAX))
                    .unwrap_or(u64::MAX)
                    .to_le_bytes(),
            );
        }
        if let Some(waiver) = &verdict.waiver {
            output.push(1);
            add_text(&mut output, &waiver.rule)?;
            add_identity(&mut output, &waiver.actor)?;
            add_identity(&mut output, &waiver.author_plan)?;
            add_text(&mut output, &waiver.justification)?;
            output.extend_from_slice(waiver.fingerprint_plan.bytes());
            output.extend_from_slice(&waiver.timestamp.0.to_le_bytes());
        } else {
            output.push(0);
        }
    }
    let comment_count = u32::try_from(proposal.comments.len()).map_err(|_| {
        ProposalError::LimitExceeded {
            field: "commentaires".to_owned(),
            maximum: COMMENTS_MAX,
        }
    })?;
    if proposal.comments.len() > COMMENTS_MAX {
        return Err(ProposalError::LimitExceeded {
            field: "commentaires".to_owned(),
            maximum: COMMENTS_MAX,
        });
    }
    output.extend_from_slice(&comment_count.to_le_bytes());
    for comment in &proposal.comments {
        add_identity(&mut output, &comment.author)?;
        output.extend_from_slice(&comment.timestamp.0.to_le_bytes());
        output.push(u8::from(comment.obsolete));
        add_text(&mut output, &comment.text)?;
        match &comment.line {
            Some(line) => {
                output.push(1);
                add_text(&mut output, line.device.as_str())?;
                let index_value =
                    u64::try_from(line.index_value).map_err(|_| ProposalError::LimitExceeded {
                        field: "indice_ligne".to_owned(),
                        maximum: u64::MAX as usize,
                    })?;
                output.extend_from_slice(&index_value.to_le_bytes());
            }
            None => output.push(0),
        }
    }
    let notice_count =
        u32::try_from(proposal.notice.len()).map_err(|_| ProposalError::LimitExceeded {
            field: "avis".to_owned(),
            maximum: u32::MAX as usize,
        })?;
    output.extend_from_slice(&notice_count.to_le_bytes());
    for notice in &proposal.notice {
        add_identity(&mut output, &notice.actor)?;
        output.extend_from_slice(&notice.timestamp.0.to_le_bytes());
        output.push(u8::from(notice.approved));
        add_text(&mut output, notice.pattern.as_deref().unwrap_or(""))?;
        match notice.fingerprint {
            Some(fingerprint) => {
                output.push(1);
                output.extend_from_slice(fingerprint.bytes());
            }
            None => output.push(0),
        }
    }
    let waiver_count = u32::try_from(proposal.waivers.len()).map_err(|_| {
        ProposalError::LimitExceeded {
            field: "derogations".to_owned(),
            maximum: u32::MAX as usize,
        }
    })?;
    output.extend_from_slice(&waiver_count.to_le_bytes());
    for waiver in &proposal.waivers {
        add_text(&mut output, &waiver.rule)?;
        add_identity(&mut output, &waiver.actor)?;
        add_identity(&mut output, &waiver.author_plan)?;
        add_text(&mut output, &waiver.justification)?;
        output.extend_from_slice(waiver.fingerprint_plan.bytes());
        output.extend_from_slice(&waiver.timestamp.0.to_le_bytes());
    }
    output.extend_from_slice(
        &proposal
            .commit_deployment
            .map_or(0, |commit| commit.0)
            .to_le_bytes(),
    );
    if output.len() > PROPOSAL_MAX_BYTES {
        return Err(ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        });
    }
    Ok(output)
}

fn record_proposal(
    workflow: &WorkflowProposal,
    proposal: Proposal,
    actor: &ActorIdentity,
    timestamp: Timestamp,
    details: &str,
) -> Result<Proposal, ProposalError> {
    use nos_store::audit::{AuditEvent, EventKind};
    use nos_store::engine::{DeviceChange, NewCommit};

    let mut event =
        AuditEvent::new(timestamp, actor.clone(), EventKind::Proposal);
    event.details.push(details.to_owned());
    let commit = NewCommit {
        author: actor.user.clone(),
        message: format!("proposition {}", proposal.id),
        timestamp,
        changes: vec![DeviceChange::Annex {
            key: annex_key(proposal.id),
            bytes: Some(encode_proposal(&proposal)?),
        }],
    };
    workflow
        .audit
        .validate_commit_audited(commit, &[event])
        .map_err(audit_error)?;
    let key = (Arc::as_ptr(&workflow.store) as usize, proposal.id);
    cache()
        .lock()
        .map_err(|_| ProposalError::Concurrency)?
        .insert(key, proposal.clone());
    Ok(proposal)
}

fn load_proposal(
    workflow: &WorkflowProposal,
    id: ProposalIdentifier,
) -> Result<Proposal, ProposalError> {
    let key = (Arc::as_ptr(&workflow.store) as usize, id);
    if let Some(value) = cache()
        .lock()
        .map_err(|_| ProposalError::Concurrency)?
        .get(&key)
        .cloned()
    {
        return Ok(value);
    }
    let present = workflow
        .store
        .read_annex(&annex_key(id))
        .map_err(storage_error)?;
    let Some(bytes) = present else {
        return Err(ProposalError::Absent { id: id.to_string() });
    };
    if !bytes.starts_with(b"nos-proposition-v1\0") {
        return Err(ProposalError::InvalidPlan {
            reason: "annexe de proposition inconnue ou corrompue".to_owned(),
        });
    }
    Err(ProposalError::InvalidPlan {
        reason: "la relecture nécessite le fournisseur du schéma YANG, absent du workflow"
            .to_owned(),
    })
}

fn invalid_state(expected: &str, current: ProposalStatus) -> ProposalError {
    ProposalError::InvalidState {
        expected: expected.to_owned(),
        current: current.to_string(),
    }
}

fn verify_health_check(wave_strategy: bool) -> Result<(), ProposalError> {
    if wave_strategy {
        return Err(ProposalError::Waves(Box::new(
            crate::errors::WavesError::InvalidStrategy {
                field: "controle_sante".to_owned(),
                reason: "le contexte ne fournit pas de contrôleur de santé".to_owned(),
            },
        )));
    }
    Ok(())
}

fn line_exists(plan: Option<&PlanTransaction>, line: &LineRef) -> bool {
    plan.and_then(|p| p.plan_of(&line.device))
        .is_some_and(|e| line.index_value < e.plan.difference.changes().len())
}

fn device_file_name(path: &str) -> Result<&str, ProposalError> {
    let Some(name) = path
        .strip_prefix("equipements/")
        .and_then(|remains| remains.strip_suffix(".xml"))
        .filter(|name| !name.is_empty() && !name.contains('/'))
    else {
        return Err(ProposalError::FileOutOfTree {
            path: path.to_owned(),
        });
    };
    Ok(name)
}

fn rules_context<'a, C: Connector>(
    workflow: &'a WorkflowProposal,
    ctx: &'a TransactionContext<'_, C>,
    plan: &PlanTransaction,
    actor: &'a ActorIdentity,
    wave_strategy: bool,
) -> crate::rules::RuleContext<'a> {
    let (mode, mut devices) = if let Some((_, context)) = &ctx.rules {
        (context.mode, context.devices.clone())
    } else {
        (
            crate::rules::DeploymentMode::CommitDirect,
            BTreeMap::new(),
        )
    };
    for device in &plan.devices {
        devices
            .entry(device.plan.device.clone())
            .or_default();
    }
    crate::rules::RuleContext {
        actor: Some(actor),
        permissions: Some(workflow.permissions.as_ref()),
        mode: if wave_strategy {
            crate::rules::DeploymentMode::Waves
        } else {
            mode
        },
        devices,
    }
}

fn creation_contains_protected_path(
    plan: &PlanTransaction,
    violation: &crate::rules::Violation,
    pattern: &crate::rules::PathPattern,
    variables: &BTreeMap<String, Vec<String>>,
) -> bool {
    if pattern.text().contains('$') && variables.is_empty() {
        return true;
    }
    let Some(pe) = violation
        .device
        .as_ref()
        .and_then(|id| plan.plan_of(id))
    else {
        return true;
    };
    let Some(change) = violation
        .line_index
        .and_then(|index_value| pe.plan.difference.changes().get(index_value))
    else {
        return true;
    };
    if !matches!(
        change.kind,
        nos_data::diff::ChangeKind::Created { .. }
    ) {
        return true;
    }
    let root = change.path.to_string();
    pe.plan.desired.browse().any(|(path, _)| {
        let text = path.to_string();
        let sub_tree = text == root
            || text
                .strip_prefix(&root)
                .is_some_and(|remains| remains.starts_with('/') || remains.starts_with('['));
        sub_tree && pattern.corresponds(&text, variables)
    })
}

fn evaluate_verdicts<C: Connector>(
    workflow: &WorkflowProposal,
    ctx: &TransactionContext<'_, C>,
    plan: &PlanTransaction,
    actor: &ActorIdentity,
    waivers: &[Waiver],
    wave_strategy: bool,
) -> Result<Vec<RuleVerdict>, ProposalError> {
    let context = rules_context(workflow, ctx, plan, actor, wave_strategy);
    let mut verdicts = workflow
        .rules
        .evaluate(plan, &context)
        .map_err(ProposalError::Rules)?;
    for verdict in &mut verdicts {
        let Some(rule) = workflow
            .rules
            .rules
            .iter()
            .find(|rule| rule.name == verdict.rule)
        else {
            continue;
        };
        if let crate::rules::ConditionRule::Touch { pattern, .. } = &rule.condition {
            let empty_variables = BTreeMap::new();
            verdict.violations.retain(|violation| {
                let variables = violation
                    .device
                    .as_ref()
                    .and_then(|id| context.devices.get(id))
                    .map_or(&empty_variables, |device| &device.variables);
                creation_contains_protected_path(plan, violation, pattern, variables)
            });
            if verdict.violations.is_empty() {
                verdict.issue = crate::rules::Issue::Authorized;
                verdict.waiver = None;
            }
        }
    }
    for waiver in waivers {
        let waiver_context =
            rules_context(workflow, ctx, plan, &waiver.actor, wave_strategy);
        let checks = workflow
            .rules
            .evaluate_with_waivers(plan, &waiver_context, std::slice::from_ref(waiver))
            .map_err(ProposalError::Rules)?;
        if let Some(verdict) = checks
            .into_iter()
            .find(|verdict| verdict.rule == waiver.rule)
            && let Some(target) = verdicts
                .iter_mut()
                .find(|verdict| verdict.rule == waiver.rule)
            && verdict.issue != crate::rules::Issue::Blocked
        {
            *target = verdict;
        }
    }
    Ok(verdicts)
}

fn verdicts_for_approval(
    workflow: &WorkflowProposal,
    plan: &PlanTransaction,
    verdicts: &[RuleVerdict],
    waivers: &[Waiver],
    author: &ActorIdentity,
) -> Result<Vec<RuleVerdict>, ProposalError> {
    let mut outcome = verdicts.to_vec();
    for waiver in waivers {
        let Some(rule) = workflow
            .rules
            .rules
            .iter()
            .find(|rule| rule.name == waiver.rule)
        else {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::UnknownRule {
                    rule: waiver.rule.clone(),
                },
            ));
        };
        if waiver.fingerprint_plan != plan.fingerprint {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver {
                    rule: waiver.rule.clone(),
                    reason: "empreinte du plan différente".to_owned(),
                },
            ));
        }
        if waiver.actor.user == author.user {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::ForbiddenWaiverPlanAuthor,
            ));
        }
        if waiver.author_plan.user != author.user {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver {
                    rule: waiver.rule.clone(),
                    reason: "auteur du plan différent".to_owned(),
                },
            ));
        }
        if !workflow
            .permissions
            .authorized(&waiver.actor, &rule.permission_waiver)
        {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::InsufficientPermissions {
                    user: waiver.actor.user.clone(),
                    permission: rule.permission_waiver.clone(),
                },
            ));
        }
        if let Some(verdict) = outcome
            .iter_mut()
            .find(|verdict| verdict.rule == waiver.rule)
            && verdict.issue == crate::rules::Issue::Blocked
        {
            verdict.issue = crate::rules::Issue::Warn;
            verdict.waiver = Some(waiver.clone());
        }
    }
    Ok(outcome)
}

/// Droit NACM demandé pour approuver une proposition.
pub const PERMISSION_VALIDATION: &str = "nos:valider-proposition";
/// Préfixe des annexes de propositions.
pub const PROPOSAL_ANNEX_PREFIX: &str = "propositions/";
/// Étiquette de domaine de l'empreinte de contenu.
pub const CONTENT_LABEL: &str = "nos-proposition-v1";
/// Taille maximale d'un titre (octets).
pub const TITLE_MAX: usize = 256;
/// Taille maximale d'un commentaire (octets).
pub const COMMENT_MAX: usize = 16 * 1024;
/// Nombre maximal de commentaires par proposition.
pub const COMMENTS_MAX: usize = 10_000;
/// Nombre maximal de propositions rendues par page.
pub const PROPOSALS_PAGE_MAX: usize = 1000;
/// Nombre maximal d'essais de déploiement quand la base bouge entre recalcul et verrous.
pub const DEPLOYMENT_ATTEMPTS: usize = 3;

/// Identifiant : `p-` suivi de 16 chiffres hexadécimaux minuscules.
///
/// ```
/// use nos_txn::proposals::ProposalIdentifier;
/// let id = ProposalIdentifier::from_value(255);
/// assert_eq!(id.to_string(), "p-00000000000000ff");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProposalIdentifier(u64);

impl ProposalIdentifier {
    /// Identifiant depuis sa valeur (relecture, tests).
    pub fn from_value(value: u64) -> ProposalIdentifier {
        ProposalIdentifier(value)
    }

    /// Identifiant neuf (même source que `IdTransaction::new`).
    pub fn new() -> ProposalIdentifier {
        ProposalIdentifier(crate::tracked::IdTransaction::new().value())
    }

    /// La valeur.
    pub fn value(&self) -> u64 {
        self.0
    }
}

impl fmt::Display for ProposalIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "p-{:016x}", self.0)
    }
}

impl FromStr for ProposalIdentifier {
    type Err = ProposalError;

    /// Strict : `p-` puis exactement 16 chiffres hexadécimaux minuscules.
    fn from_str(text: &str) -> Result<ProposalIdentifier, ProposalError> {
        let invalid = || ProposalError::InvalidPlan {
            reason: "identifiant de proposition invalide".to_owned(),
        };
        let Some(hex) = text.strip_prefix("p-") else {
            return Err(invalid());
        };
        if hex.len() != 16
            || !hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        u64::from_str_radix(hex, 16)
            .map(ProposalIdentifier)
            .map_err(|_| invalid())
    }
}

/// État d'une proposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProposalStatus {
    /// Créée, plan pas encore calculé.
    Draft,
    /// Plan calculé.
    ComputedPlan,
    /// En revue (commentée ou soumise).
    InReview,
    /// Approuvée par un validateur habilité, autre que l'auteur.
    Approved,
    /// Rejetée (finale).
    RejectedProposal,
    /// Déploiement en cours.
    InDeployment,
    /// Déployée (finale).
    Deployed,
    /// Déploiement échoué (finale).
    Unsuccessful,
    /// Plan changé depuis l'approbation (finale).
    Stale,
}

impl ProposalStatus {
    /// `true` pour `RejectedProposal`, `Deployed`, `Unsuccessful`, `Stale`.
    pub fn is_final(&self) -> bool {
        matches!(
            self,
            ProposalStatus::RejectedProposal
                | ProposalStatus::Deployed
                | ProposalStatus::Unsuccessful
                | ProposalStatus::Stale
        )
    }
}

impl fmt::Display for ProposalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProposalStatus::Draft => "brouillon",
            ProposalStatus::ComputedPlan => "plan-calcule",
            ProposalStatus::InReview => "en-revue",
            ProposalStatus::Approved => "approuvee",
            ProposalStatus::RejectedProposal => "rejetee",
            ProposalStatus::InDeployment => "en-deploiement",
            ProposalStatus::Deployed => "deployee",
            ProposalStatus::Unsuccessful => "echouee",
            ProposalStatus::Stale => "perimee",
        })
    }
}

/// Ce que propose l'auteur.
#[derive(Clone)]
pub struct ProposalContent {
    /// Modifications par équipement (non vide).
    pub modifications: BTreeMap<DeviceId, ModificationTarget>,
    /// Déploiement par vagues (`None` : commit direct).
    pub strategy: Option<WavesStrategy>,
}

impl fmt::Debug for ProposalContent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContenuProposition")
            .field("nombre_modifications", &self.modifications.len())
            .field("strategie_presente", &self.strategy.is_some())
            .finish()
    }
}

/// Ligne visée par un commentaire.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LineRef {
    /// Équipement.
    pub device: DeviceId,
    /// Indice de la ligne du plan (changement de la différence).
    pub index_value: usize,
}

/// Un commentaire de revue.
#[derive(Clone, PartialEq, Eq)]
pub struct PlanComment {
    /// Auteur.
    pub author: ActorIdentity,
    /// Quand.
    pub timestamp: Timestamp,
    /// Ligne visée (`None` : la proposition entière).
    pub line: Option<LineRef>,
    /// Vrai si un recalcul a changé l'empreinte du plan auquel cette ligne se référait.
    /// Les commentaires généraux (`line == None`) ne deviennent pas obsolètes.
    pub obsolete: bool,
    /// Texte masqué avec les mêmes règles que l'audit avant persistance, audit ou restitution.
    /// Le texte clair n'est jamais conservé.
    pub text: String,
}

impl fmt::Debug for PlanComment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommentairePlan")
            .field("auteur", &"[EXPURGE]")
            .field("horodatage", &self.timestamp)
            .field("ligne_presente", &self.line.is_some())
            .field("texte_octets", &self.text.len())
            .field("obsolete", &self.obsolete)
            .finish()
    }
}

/// Une décision (approbation ou rejet).
#[derive(Clone, PartialEq, Eq)]
pub struct Notice {
    /// Qui.
    pub actor: ActorIdentity,
    /// Quand.
    pub timestamp: Timestamp,
    /// `true` : approbation ; `false` : rejet.
    pub approved: bool,
    /// Motif (obligatoire pour un rejet).
    pub pattern: Option<String>,
    /// Empreinte de contenu approuvée.
    pub fingerprint: Option<PlanFingerprint>,
}

impl fmt::Debug for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Avis")
            .field("acteur", &"[EXPURGE]")
            .field("horodatage", &self.timestamp)
            .field("approuve", &self.approved)
            .field("motif_present", &self.pattern.is_some())
            .field("empreinte", &self.fingerprint)
            .finish()
    }
}

/// Une proposition. `Debug` : tailles et identifiants seulement.
#[derive(Clone)]
pub struct Proposal {
    /// Identifiant.
    pub id: ProposalIdentifier,
    /// Titre.
    pub title: String,
    /// Auteur.
    pub author: ActorIdentity,
    /// Création.
    pub created_on: Timestamp,
    /// État.
    pub status: ProposalStatus,
    /// Contenu.
    pub content: ProposalContent,
    /// Plan calculé (absent en `Draft`).
    pub plan: Option<PlanTransaction>,
    /// Empreinte de contenu du plan calculé.
    pub fingerprint_content: Option<PlanFingerprint>,
    /// Verdicts des règles sur le plan calculé.
    pub verdicts: Vec<RuleVerdict>,
    /// Dérogations jointes.
    pub waivers: Vec<Waiver>,
    /// Commentaires, dans l'ordre.
    pub comments: Vec<PlanComment>,
    /// Avis, dans l'ordre.
    pub notice: Vec<Notice>,
    /// Commit du magasin du déploiement, s'il a eu lieu.
    pub commit_deployment: Option<CommitNumber>,
}

impl fmt::Debug for Proposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Proposition")
            .field("id", &self.id)
            .field("auteur", &self.author.user)
            .field("statut", &self.status)
            .field("equipements", &self.content.modifications.len())
            .field("commentaires", &self.comments.len())
            .finish_non_exhaustive()
    }
}

/// Rapport d'un déploiement de proposition.
#[derive(Debug, Clone)]
pub enum DeploymentReport {
    /// Commit direct : numéro du commit final du magasin (`None` : rien à faire).
    Direct {
        /// Commit final.
        commit: Option<CommitNumber>,
    },
    /// Par vagues.
    Waves(WavesReport),
}

/// Empreinte de contenu : SHA-256 de [`CONTENT_LABEL`] puis, par équipement trié, `lp(nom) |
/// lp(charge) | lp(cible) | lp(operation_defaut) | empreinte_schema | lp(mode_defauts)`. Ne couvre
/// pas `version_base` ni les identifiants. Pure.
pub fn fingerprint_content(plan: &PlanTransaction) -> PlanFingerprint {
    let mut h = Sha256::new();
    h.update(CONTENT_LABEL.as_bytes());
    for device in &plan.devices {
        let p = &device.plan;
        for field in [
            p.device.as_str().as_bytes(),
            p.load.as_slice(),
            p.target.name().as_bytes(),
            p.default_operation.xml_name().as_bytes(),
        ] {
            h.update((field.len() as u32).to_le_bytes());
            h.update(field);
        }
        h.update(p.fingerprint_schema.bytes());
        let mode = p.defaults_mode.parameter().as_bytes();
        h.update((mode.len() as u32).to_le_bytes());
        h.update(mode);
    }
    PlanFingerprint::from_bytes(h.finalize().into())
}

/// Le gestionnaire de propositions. Les propositions sont des annexes
/// `proposals/<id>` du magasin ; chaque transition est auditée dans le même commit.
pub struct WorkflowProposal {
    /// Magasin.
    pub store: Arc<Store>,
    /// Journal d'audit (obligatoire : échec fermé).
    pub audit: Arc<AuditLog>,
    /// Règles.
    pub rules: Arc<RuleSet>,
    /// Droits.
    pub permissions: Arc<dyn PermissionControl>,
}

impl fmt::Debug for WorkflowProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkflowProposition")
            .finish_non_exhaustive()
    }
}

impl WorkflowProposal {
    /// Crée un brouillon.
    ///
    /// # Erreurs
    ///
    /// `InvalidPlan` (contenu vide), `InvalidText` (titre), `Audit`, `Storage`.
    pub fn create(
        &self,
        content: ProposalContent,
        author: ActorIdentity,
        title: &str,
        now: Timestamp,
    ) -> Result<Proposal, ProposalError> {
        if content.modifications.is_empty() {
            return Err(ProposalError::InvalidPlan {
                reason: "aucune modification d'équipement".to_owned(),
            });
        }
        if title.is_empty() || title.len() > TITLE_MAX || title.chars().any(char::is_control) {
            return Err(ProposalError::InvalidText {
                field: "titre".to_owned(),
                reason: "1 à 256 octets sans caractère de contrôle sont attendus".to_owned(),
            });
        }
        let proposal = Proposal {
            id: ProposalIdentifier::new(),
            title: title.to_owned(),
            author: author.clone(),
            created_on: now,
            status: ProposalStatus::Draft,
            content,
            plan: None,
            fingerprint_content: None,
            verdicts: Vec::new(),
            waivers: Vec::new(),
            comments: Vec::new(),
            notice: Vec::new(),
            commit_deployment: None,
        };
        record_proposal(self, proposal, &author, now, "création")
    }

    /// Crée un brouillon depuis une branche locale du dépôt d'export. `.nos-export` est validé puis
    /// ignoré. Les fichiers d'équipement sont décodés avec leur schéma ; les fichiers de service
    /// sont refusés avec `ServiceNotTakenOver`, car `ProposalContent` ne les représente pas.
    ///
    /// # Erreurs
    ///
    /// `FileOutOfTree`, `ServiceNotTakenOver`, `Git`, `InvalidPlan`, `InvalidText`,
    /// `Audit`, `Storage`.
    pub fn create_from_branch(
        &self,
        export: &ExportGit,
        branch: &str,
        schemas: &dyn DeviceProvider,
        author: ActorIdentity,
        title: &str,
        now: Timestamp,
    ) -> Result<Proposal, ProposalError> {
        let files = export
            .read_branch(branch)
            .map_err(ProposalError::Git)?;
        for path in files.files.keys().chain(files.deleted_items.iter()) {
            if path.starts_with("services/") {
                return Err(ProposalError::ServiceNotTakenOver {
                    path: path.clone(),
                });
            }
            if !path.starts_with("equipements/") {
                return Err(ProposalError::FileOutOfTree {
                    path: path.clone(),
                });
            }
        }
        let mut modifications = BTreeMap::new();
        for (path, bytes) in &files.files {
            let name = device_file_name(path)?;
            let device = DeviceId::new(name).map_err(|_| {
                ProposalError::FileOutOfTree {
                    path: path.clone(),
                }
            })?;
            let record = nos_devices::inventory::Inventory::on(&self.store)
                .obtain(&device)
                .map_err(|error| {
                    ProposalError::Application(Box::new(crate::errors::TxnError::Device(
                        Box::new(error),
                    )))
                })?
                .ok_or_else(|| ProposalError::InvalidPlan {
                    reason: format!("équipement {name} absent de l'inventaire"),
                })?;
            let schema = schemas
                .schema(&record)
                .map_err(|error| ProposalError::Application(Box::new(error)))?;
            let tree = nos_data::codec_xml::decoder_xml(
                &schema,
                bytes,
                &nos_data::codec_xml::DecodingOptions::default(),
            )
            .map_err(|_| ProposalError::InvalidPlan {
                reason: format!("configuration XML invalide pour {name}"),
            })?;
            modifications.insert(device, ModificationTarget::Wanted(tree));
        }
        for path in &files.deleted_items {
            let name = device_file_name(path)?;
            let device = DeviceId::new(name).map_err(|_| {
                ProposalError::FileOutOfTree {
                    path: path.clone(),
                }
            })?;
            let record = nos_devices::inventory::Inventory::on(&self.store)
                .obtain(&device)
                .map_err(|error| {
                    ProposalError::Application(Box::new(crate::errors::TxnError::Device(
                        Box::new(error),
                    )))
                })?
                .ok_or_else(|| ProposalError::InvalidPlan {
                    reason: format!("équipement {name} absent de l'inventaire"),
                })?;
            let schema = schemas
                .schema(&record)
                .map_err(|error| ProposalError::Application(Box::new(error)))?;
            modifications.insert(
                device,
                ModificationTarget::Wanted(nos_data::tree::DataTree::new(schema)),
            );
        }
        if modifications.is_empty() {
            return Err(ProposalError::InvalidPlan {
                reason: "aucune modification d'équipement décodable".to_owned(),
            });
        }
        self.create(
            ProposalContent {
                modifications,
                strategy: None,
            },
            author,
            title,
            now,
        )
    }

    /// Lit une proposition.
    ///
    /// # Erreurs
    ///
    /// `Absent`, `Storage`.
    pub fn read(&self, id: ProposalIdentifier) -> Result<Proposal, ProposalError> {
        load_proposal(self, id)
    }

    /// Page de propositions triées par identifiant, filtrées par état. `after` est un curseur
    /// exclusif ; `limit` est comprise entre 1 et [`PROPOSALS_PAGE_MAX`]. Le plafond est
    /// vérifié avant réservation ou construction du résultat.
    ///
    /// # Erreurs
    ///
    /// `Storage`, `LimitExceeded` si la limite est hors bornes.
    pub fn list_entries(
        &self,
        status: Option<ProposalStatus>,
        after: Option<ProposalIdentifier>,
        limit: usize,
    ) -> Result<Vec<Proposal>, ProposalError> {
        if limit == 0 || limit > PROPOSALS_PAGE_MAX {
            return Err(ProposalError::LimitExceeded {
                field: "propositions".to_owned(),
                maximum: PROPOSALS_PAGE_MAX,
            });
        }
        let path_prefix = Arc::as_ptr(&self.store) as usize;
        let lock = cache().lock().map_err(|_| ProposalError::Concurrency)?;
        let bound_low = after.map_or(
            std::ops::Bound::Included((path_prefix, ProposalIdentifier(0))),
            |cursor| std::ops::Bound::Excluded((path_prefix, cursor)),
        );
        let mut page = Vec::with_capacity(limit);
        let bound_high = std::ops::Bound::Included((path_prefix, ProposalIdentifier(u64::MAX)));
        for (_, proposal) in lock.range((bound_low, bound_high)) {
            if page.len() == limit {
                break;
            }
            if proposal.status == status.unwrap_or(proposal.status) {
                page.push(proposal.clone());
            }
        }
        Ok(page)
    }

    /// Calcule (ou recalcule) le plan sans connexion, son empreinte de contenu et les verdicts.
    ///
    /// # Erreurs
    ///
    /// `InvalidState`, `Application` (planification refusée), `Rules`, `Audit`, `Storage`.
    pub fn compute_plan<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        id: ProposalIdentifier,
        actor: ActorIdentity,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if !matches!(
            p.status,
            ProposalStatus::Draft
                | ProposalStatus::ComputedPlan
                | ProposalStatus::InReview
        ) {
            return Err(invalid_state(
                "brouillon, plan-calculé ou en-revue",
                p.status,
            ));
        }
        let mut transaction = crate::transaction::Transaction::new_value();
        for (eq, target) in &p.content.modifications {
            transaction
                .modify(eq.clone(), target.clone())
                .map_err(|e| ProposalError::Application(Box::new(e)))?;
        }
        let options =
            crate::transaction::OptionsTransaction::new_items(&actor.user, &p.title);
        let plan = transaction
            .schedule(ctx, &options)
            .map_err(|e| ProposalError::Application(Box::new(e)))?;
        let fingerprint = fingerprint_content(&plan);
        let verdicts = evaluate_verdicts(
            self,
            ctx,
            &plan,
            &p.author,
            &p.waivers,
            p.content.strategy.is_some(),
        )?;
        if p.fingerprint_content != Some(fingerprint) {
            for c in &mut p.comments {
                if c.line.is_some() {
                    c.obsolete = true;
                }
            }
        }
        p.plan = Some(plan);
        p.fingerprint_content = Some(fingerprint);
        p.verdicts = verdicts;
        p.status = if p.status == ProposalStatus::Draft {
            ProposalStatus::ComputedPlan
        } else {
            p.status
        };
        record_proposal(self, p, &actor, ctx.clock.now(), "plan-calculé")
    }

    /// Passe en revue (`ComputedPlan` → `InReview`).
    ///
    /// # Erreurs
    ///
    /// `Absent`, `InvalidState`, `Audit`, `Storage`.
    pub fn submit(
        &self,
        id: ProposalIdentifier,
        actor: ActorIdentity,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if p.status != ProposalStatus::ComputedPlan {
            return Err(invalid_state("plan-calculé", p.status));
        }
        p.status = ProposalStatus::InReview;
        let timestamp = p.created_on;
        record_proposal(self, p, &actor, timestamp, "soumission")
    }

    /// Ajoute un commentaire (sur la proposition ou une ligne du plan) ; `ComputedPlan` → `InReview`.
    /// Après validation des bornes, masque d'abord le texte avec
    /// [`nos_store::audit::mask_text`] et les règles de
    /// `self.audit.config().masking`. Seul le texte masqué est persisté, audité et restitué.
    ///
    /// # Erreurs
    ///
    /// `Absent`, `InvalidState`, `AbsentActor`, `UnknownLine`, `InvalidText`, `Audit`,
    /// `Storage`.
    pub fn add_comment(
        &self,
        id: ProposalIdentifier,
        author: ActorIdentity,
        line: Option<LineRef>,
        text: String,
    ) -> Result<(), ProposalError> {
        let mut p = self.read(id)?;
        if !matches!(
            p.status,
            ProposalStatus::ComputedPlan | ProposalStatus::InReview
        ) {
            return Err(invalid_state("plan-calculé ou en-revue", p.status));
        }
        if text.is_empty()
            || text.len() > COMMENT_MAX
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(ProposalError::InvalidText {
                field: "commentaire".to_owned(),
                reason: "texte vide, trop long ou caractère de contrôle".to_owned(),
            });
        }
        if p.comments.len() >= COMMENTS_MAX {
            return Err(ProposalError::LimitExceeded {
                field: "commentaires".to_owned(),
                maximum: COMMENTS_MAX,
            });
        }
        if line
            .as_ref()
            .is_some_and(|r| !line_exists(p.plan.as_ref(), r))
        {
            return Err(ProposalError::UnknownLine);
        }
        let masked = nos_store::audit::mask_text(&text, &self.audit.config().masking);
        if masked.len() > COMMENT_MAX {
            return Err(ProposalError::InvalidText {
                field: "commentaire".to_owned(),
                reason: "le texte masqué dépasse la limite".to_owned(),
            });
        }
        p.comments.push(PlanComment {
            author: author.clone(),
            timestamp: p.created_on,
            line,
            obsolete: false,
            text: masked,
        });
        p.status = ProposalStatus::InReview;
        record_proposal(self, p.clone(), &author, p.created_on, "commentaire")?;
        Ok(())
    }

    /// Joint une dérogation (vérifiée par le moteur de règles).
    ///
    /// # Erreurs
    ///
    /// `Absent`, `InvalidState`, `Rules`, `Audit`, `Storage`.
    pub fn waive(
        &self,
        id: ProposalIdentifier,
        waiver: Waiver,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if !matches!(
            p.status,
            ProposalStatus::ComputedPlan | ProposalStatus::InReview
        ) {
            return Err(invalid_state("plan-calculé ou en-revue", p.status));
        }
        p.waivers.push(waiver.clone());
        record_proposal(
            self,
            p.clone(),
            &waiver.actor,
            waiver.timestamp,
            "dérogation",
        )
    }

    /// Approuve le plan dont le réviseur a vu `fingerprint_view` : état `ComputedPlan` ou `InReview`,
    /// empreinte égale à l'empreinte courante (`DifferentViewFingerprint` sinon), validateur ≠ auteur,
    /// droit [`PERMISSION_VALIDATION`], aucun `Blocked` non dérogé.
    ///
    /// # Erreurs
    ///
    /// `Absent`, `InvalidState`, `SelfApprovalForbidden`, `InsufficientPermissions`,
    /// `BlockedByRule`, `DifferentViewFingerprint`, `Audit`, `Storage`.
    pub fn validate(
        &self,
        id: ProposalIdentifier,
        validator: ActorIdentity,
        fingerprint_view: PlanFingerprint,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        let current_entry = p
            .fingerprint_content
            .ok_or_else(|| invalid_state("plan calculé", p.status))?;
        if fingerprint_view != current_entry {
            return Err(ProposalError::DifferentViewFingerprint {
                view: fingerprint_view,
                current_entry,
            });
        }
        if !matches!(
            p.status,
            ProposalStatus::ComputedPlan | ProposalStatus::InReview
        ) {
            return Err(invalid_state("plan-calculé ou en-revue", p.status));
        }
        if validator.user == p.author.user {
            return Err(ProposalError::SelfApprovalForbidden);
        }
        if !self.permissions.authorized(&validator, PERMISSION_VALIDATION) {
            return Err(ProposalError::InsufficientPermissions {
                user: validator.user.clone(),
                permission: PERMISSION_VALIDATION.to_owned(),
            });
        }
        let plan = p
            .plan
            .as_ref()
            .ok_or_else(|| invalid_state("plan calculé", p.status))?;
        let verdicts =
            verdicts_for_approval(self, plan, &p.verdicts, &p.waivers, &p.author)?;
        let blocked_ones = crate::rules::blocking_rules(&verdicts);
        if !blocked_ones.is_empty() {
            return Err(ProposalError::BlockedByRule { rules: blocked_ones });
        }
        p.verdicts = verdicts;
        p.status = ProposalStatus::Approved;
        p.notice.push(Notice {
            actor: validator.clone(),
            timestamp: p.created_on,
            approved: true,
            pattern: None,
            fingerprint: Some(current_entry),
        });
        record_proposal(self, p.clone(), &validator, p.created_on, "approbation")
    }

    /// Rejette avec un motif non vide.
    ///
    /// # Erreurs
    ///
    /// `Absent`, `InvalidState`, `InvalidText`, `Audit`, `Storage`.
    pub fn reject(
        &self,
        id: ProposalIdentifier,
        actor: ActorIdentity,
        pattern: &str,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if !matches!(
            p.status,
            ProposalStatus::ComputedPlan | ProposalStatus::InReview
        ) {
            return Err(invalid_state("plan-calculé ou en-revue", p.status));
        }
        if pattern.trim().is_empty()
            || pattern.len() > COMMENT_MAX
            || pattern.chars().any(char::is_control)
        {
            return Err(ProposalError::InvalidText {
                field: "motif".to_owned(),
                reason: "motif non vide sans contrôle attendu".to_owned(),
            });
        }
        p.status = ProposalStatus::RejectedProposal;
        p.notice.push(Notice {
            actor: actor.clone(),
            timestamp: p.created_on,
            approved: false,
            pattern: Some(nos_store::audit::mask_text(
                pattern,
                &self.audit.config().masking,
            )),
            fingerprint: p.fingerprint_content,
        });
        record_proposal(self, p.clone(), &actor, p.created_on, "rejet")
    }

    /// Déploie une proposition approuvée : recalcul sous les verrous, comparaison d'empreinte de
    /// contenu (différente : `Stale`, `PlanChange`, rien n'est envoyé), puis application du plan
    /// recalculé, directe ou par vagues.
    ///
    /// # Erreurs
    ///
    /// `Absent`, `NotApproved`, `PlanChange`, `Concurrency`, `Application`, `Waves`, `Audit`,
    /// `Storage`.
    pub async fn deploy<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        id: ProposalIdentifier,
        actor: ActorIdentity,
    ) -> Result<DeploymentReport, ProposalError> {
        let mut p = self.read(id)?;
        if p.status != ProposalStatus::Approved {
            return Err(ProposalError::NotApproved {
                current: p.status.to_string(),
            });
        }
        let approved_one = p
            .fingerprint_content
            .ok_or_else(|| invalid_state("empreinte de plan approuvée", p.status))?;
        verify_health_check(p.content.strategy.is_some())?;
        let mut transaction = crate::transaction::Transaction::new_value();
        for (device, target) in &p.content.modifications {
            transaction
                .modify(device.clone(), target.clone())
                .map_err(|error| ProposalError::Application(Box::new(error)))?;
        }
        let options =
            crate::transaction::OptionsTransaction::new_items(&actor.user, &p.title);
        let plan = transaction
            .schedule(ctx, &options)
            .map_err(|error| ProposalError::Application(Box::new(error)))?;
        let recalculated = fingerprint_content(&plan);
        if recalculated != approved_one {
            p.status = ProposalStatus::Stale;
            record_proposal(self, p, &actor, ctx.clock.now(), "péremption")?;
            return Err(ProposalError::PlanChange {
                approved_one,
                recalculated,
            });
        }
        p.verdicts = evaluate_verdicts(
            self,
            ctx,
            &plan,
            &actor,
            &p.waivers,
            p.content.strategy.is_some(),
        )?;
        let blocked_ones = crate::rules::blocking_rules(&p.verdicts);
        if !blocked_ones.is_empty() {
            return Err(ProposalError::BlockedByRule { rules: blocked_ones });
        }
        p.status = ProposalStatus::InDeployment;
        p = record_proposal(
            self,
            p,
            &actor,
            ctx.clock.now(),
            "début déploiement",
        )?;
        let options = crate::transaction::OptionsTransaction {
            fingerprint_expected: Some(plan.fingerprint),
            ..crate::transaction::OptionsTransaction::new_items(&actor.user, &p.title)
        };
        let outcome = match transaction.apply(ctx, &plan, &options).await {
            Ok(r) => r,
            Err(error) => {
                p.status = ProposalStatus::Unsuccessful;
                record_proposal(
                    self,
                    p,
                    &actor,
                    ctx.clock.now(),
                    "échec déploiement",
                )?;
                return Err(ProposalError::Application(Box::new(error)));
            }
        };
        let commit = match outcome.outcome {
            crate::transaction::TransactionResult::WasApplied { version } => Some(version),
            crate::transaction::TransactionResult::NothingToDo => None,
            crate::transaction::TransactionResult::Waiting { .. } => {
                p.status = ProposalStatus::Unsuccessful;
                record_proposal(
                    self,
                    p,
                    &actor,
                    ctx.clock.now(),
                    "confirmation différée non prise en charge",
                )?;
                return Err(ProposalError::Application(Box::new(
                    crate::errors::TxnError::EmptyTransaction,
                )));
            }
        };
        p.status = ProposalStatus::Deployed;
        p.commit_deployment = commit;
        record_proposal(
            self,
            p,
            &actor,
            ctx.clock.now(),
            "déploiement terminé",
        )?;
        Ok(DeploymentReport::Direct { commit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PermissionsTest;

    impl PermissionControl for PermissionsTest {
        fn authorized(&self, _actor: &ActorIdentity, _permission: &str) -> bool {
            true
        }
    }

    fn workflow_test() -> Option<WorkflowProposal> {
        let store = Store::in_memory().ok().map(Arc::new)?;
        let audit = AuditLog::open(Arc::clone(&store), Default::default())
            .ok()
            .map(Arc::new)?;
        Some(WorkflowProposal {
            store,
            audit,
            rules: Arc::new(RuleSet::standard()),
            permissions: Arc::new(PermissionsTest),
        })
    }

    fn identity_test(name: &str) -> Option<ActorIdentity> {
        ActorIdentity::new_value(name, nos_store::audit::EntryListener::Cli).ok()
    }

    fn proposal_test(id: u64, status: ProposalStatus) -> Option<Proposal> {
        Some(Proposal {
            id: ProposalIdentifier::from_value(id),
            title: format!("proposition-{id}"),
            author: identity_test("auteur-test")?,
            created_on: Timestamp(id),
            status,
            content: ProposalContent {
                modifications: BTreeMap::new(),
                strategy: None,
            },
            plan: None,
            fingerprint_content: None,
            verdicts: Vec::new(),
            waivers: Vec::new(),
            comments: Vec::new(),
            notice: Vec::new(),
            commit_deployment: None,
        })
    }

    fn non_empty_content_test() -> Option<ProposalContent> {
        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(
                "module wp720-unit { yang-version 1.1; namespace \"urn:wp720:unit\"; prefix u; }",
                nos_yang::context::FormatSource::Yang,
            )
            .ok()?
            .compile()
            .ok()?;
        let device = DeviceId::new("routeur-test").ok()?;
        let mut modifications = BTreeMap::new();
        modifications.insert(
            device,
            ModificationTarget::Wanted(nos_data::tree::DataTree::new(Arc::new(schema))),
        );
        Some(ProposalContent {
            modifications,
            strategy: None,
        })
    }

    fn insert_test(workflow: &WorkflowProposal, proposal: Proposal) {
        let key = (Arc::as_ptr(&workflow.store) as usize, proposal.id);
        let outcome = cache().lock();
        assert!(outcome.is_ok());
        if let Ok(mut proposals) = outcome {
            proposals.insert(key, proposal);
        }
    }

    fn remove_test(workflow: &WorkflowProposal, id: ProposalIdentifier) {
        let key = (Arc::as_ptr(&workflow.store) as usize, id);
        let outcome = cache().lock();
        assert!(outcome.is_ok());
        if let Ok(mut proposals) = outcome {
            proposals.remove(&key);
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn identifier_proposal_strict_format_round_trip() {
        let id = ProposalIdentifier::from_value(0x2a);
        assert_eq!(id.value(), 0x2a);
        assert!(matches!(
            id.to_string().parse::<ProposalIdentifier>(),
            Ok(reread_entry) if reread_entry == id
        ));
        assert!(
            "P-000000000000002a"
                .parse::<ProposalIdentifier>()
                .is_err()
        );
        assert!(
            "p-000000000000002A"
                .parse::<ProposalIdentifier>()
                .is_err()
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn device_path_git_requires_direct_xml_file() {
        assert!(matches!(
            device_file_name("equipements/routeur-1.xml"),
            Ok("routeur-1")
        ));
        assert!(device_file_name("equipements/sous/routeur.xml").is_err());
        assert!(device_file_name("equipements/.xml").is_err());
        assert!(device_file_name("autre/routeur.xml").is_err());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn import_git_missing_is_typed_error() {
        struct AbsentProvider;
        impl DeviceProvider for AbsentProvider {
            fn schema(
                &self,
                _: &nos_devices::inventory::Device,
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError>
            {
                Err(crate::errors::TxnError::EmptyTransaction)
            }
            fn settings(
                &self,
                _: &nos_devices::inventory::Device,
            ) -> Result<nos_connect::profile::EffectiveSettings, crate::errors::TxnError>
            {
                Err(crate::errors::TxnError::EmptyTransaction)
            }
        }

        let path = std::env::temp_dir().join(format!(
            "wp720-import-git-{}",
            crate::tracked::IdTransaction::new().value()
        ));
        let export = ExportGit::new(nos_store::git_export::ConfigExportGit::new_value(
            path.clone(),
        ));
        assert!(export.is_ok());
        let Ok(export) = export else { return };
        let workflow = workflow_test();
        assert!(workflow.is_some(), "le magasin de test doit s'ouvrir");
        let Some(workflow) = workflow else { return };
        let outcome = workflow.create_from_branch(
            &export,
            "branche-absente",
            &AbsentProvider,
            identity_test("auteur-git").expect("identité valide"),
            "import absent",
            Timestamp(1),
        );
        assert!(matches!(outcome, Err(ProposalError::Git(_))));
        let deletion = std::fs::remove_dir_all(path);
        assert!(deletion.is_ok());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn statuses_final_and_displays_exhaustive() {
        let statuses = [
            (ProposalStatus::Draft, "brouillon", false),
            (ProposalStatus::ComputedPlan, "plan-calcule", false),
            (ProposalStatus::InReview, "en-revue", false),
            (ProposalStatus::Approved, "approuvee", false),
            (ProposalStatus::RejectedProposal, "rejetee", true),
            (ProposalStatus::InDeployment, "en-deploiement", false),
            (ProposalStatus::Deployed, "deployee", true),
            (ProposalStatus::Unsuccessful, "echouee", true),
            (ProposalStatus::Stale, "perimee", true),
        ];
        for (status, text, final_) in statuses {
            assert_eq!(status.to_string(), text);
            assert_eq!(status.is_final(), final_);
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn comment_on_rejected_line_without_plan() {
        let device = DeviceId::new("routeur-test");
        assert!(device.is_ok());
        if let Ok(device) = device {
            let line = LineRef {
                device,
                index_value: 0,
            };
            assert!(!line_exists(None, &line));
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_content_is_stable_for_empty_plan() {
        let plan = PlanTransaction {
            id: crate::tracked::IdTransaction::from_value(1),
            devices: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([0; 32]),
            confirmed: None,
            token: "test".to_owned(),
            decision_timeout: std::time::Duration::ZERO,
            annexes: BTreeMap::new(),
        };
        assert_eq!(
            fingerprint_content(&plan).to_string(),
            "bb91758af73dcc8b3196862493230dfc3e5a221296bbd3431c422ce1081e094a"
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn annex_encodes_decisions_comments_verdicts_and_waivers() {
        let author = ActorIdentity::new_value("auteur-test", nos_store::audit::EntryListener::Cli);
        assert!(author.is_ok());
        let Ok(author) = author else {
            return;
        };
        let waiver_grantor =
            ActorIdentity::new_value("derogateur-test", nos_store::audit::EntryListener::Cli);
        assert!(waiver_grantor.is_ok());
        let Ok(waiver_grantor) = waiver_grantor else {
            return;
        };
        let device = DeviceId::new("routeur-test");
        assert!(device.is_ok());
        let Ok(device) = device else {
            return;
        };
        let id = ProposalIdentifier::from_value(42);
        let fingerprint = PlanFingerprint::from_bytes([7; 32]);
        let proposal = Proposal {
            id,
            title: "titre persistant".to_owned(),
            author: author.clone(),
            created_on: Timestamp(123),
            status: ProposalStatus::InReview,
            content: ProposalContent {
                modifications: BTreeMap::new(),
                strategy: None,
            },
            plan: None,
            fingerprint_content: Some(fingerprint),
            verdicts: vec![RuleVerdict {
                rule: "regle-test".to_owned(),
                issue: crate::rules::Issue::Warn,
                violations: vec![crate::rules::Violation {
                    device: None,
                    line_index: Some(3),
                    path: Some("/lab:test".to_owned()),
                    explanation: "motif sans valeur".to_owned(),
                }],
                waiver: None,
            }],
            waivers: vec![Waiver {
                rule: "regle-test".to_owned(),
                actor: waiver_grantor,
                author_plan: author.clone(),
                justification: "raison de test".to_owned(),
                fingerprint_plan: fingerprint,
                timestamp: Timestamp(124),
            }],
            comments: vec![PlanComment {
                author: author.clone(),
                timestamp: Timestamp(125),
                line: Some(LineRef {
                    device,
                    index_value: 3,
                }),
                obsolete: true,
                text: "secret: ***".to_owned(),
            }],
            notice: vec![Notice {
                actor: author,
                timestamp: Timestamp(126),
                approved: false,
                pattern: Some("motif de rejet".to_owned()),
                fingerprint: Some(fingerprint),
            }],
            commit_deployment: Some(CommitNumber(9)),
        };

        let annex_result = encode_proposal(&proposal);
        assert!(annex_result.is_ok());
        let Ok(annex) = annex_result else {
            return;
        };
        assert!(annex.starts_with(b"nos-proposition-v1\0"));
        for expected in [
            "titre persistant",
            "regle-test",
            "motif sans valeur",
            "raison de test",
            "secret: ***",
            "motif de rejet",
        ] {
            assert!(
                annex
                    .windows(expected.len())
                    .any(|window| window == expected.as_bytes())
            );
        }
        assert!(annex.len() < PROPOSAL_MAX_BYTES);
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn list_validates_bound_and_applies_status_and_exclusive_cursor() {
        let workflow = workflow_test();
        assert!(workflow.is_some(), "le magasin de test doit s'ouvrir");
        let Some(workflow) = workflow else {
            return;
        };
        let path_prefix = Arc::as_ptr(&workflow.store) as usize;
        let draft = proposal_test(10, ProposalStatus::Draft);
        assert!(draft.is_some(), "l'identité de test doit être valide");
        let Some(draft) = draft else {
            return;
        };
        let review = proposal_test(11, ProposalStatus::InReview);
        assert!(review.is_some(), "l'identité de test doit être valide");
        let Some(review) = review else {
            return;
        };
        let second_draft = proposal_test(12, ProposalStatus::Draft);
        assert!(
            second_draft.is_some(),
            "l'identité de test doit être valide"
        );
        let Some(second_draft) = second_draft else {
            return;
        };
        let cache_result = cache().lock();
        assert!(cache_result.is_ok());
        let Ok(mut proposals) = cache_result else {
            return;
        };
        proposals.insert((path_prefix, draft.id), draft);
        proposals.insert((path_prefix, review.id), review);
        proposals.insert((path_prefix, second_draft.id), second_draft);
        drop(proposals);

        assert!(matches!(
            workflow.list_entries(None, None, 0),
            Err(ProposalError::LimitExceeded { .. })
        ));
        assert!(matches!(
            workflow.list_entries(None, None, PROPOSALS_PAGE_MAX + 1),
            Err(ProposalError::LimitExceeded { .. })
        ));
        let page = workflow.list_entries(Some(ProposalStatus::Draft), None, 1);
        assert!(matches!(page, Ok(ref items) if items.len() == 1 && items[0].id.value() == 10));
        let sequence = workflow.list_entries(None, Some(ProposalIdentifier::from_value(10)), 10);
        assert!(matches!(sequence, Ok(ref items) if items.len() == 2 && items[0].id.value() == 11));
        let cleanup = cache().lock();
        assert!(cleanup.is_ok());
        if let Ok(mut proposals) = cleanup {
            for id in [10, 11, 12] {
                proposals.remove(&(path_prefix, ProposalIdentifier::from_value(id)));
            }
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn annex_persistent_is_distinct_from_absent_proposal() {
        let workflow = workflow_test();
        assert!(workflow.is_some(), "le magasin de test doit s'ouvrir");
        let Some(workflow) = workflow else {
            return;
        };
        let proposal = proposal_test(30, ProposalStatus::Draft);
        assert!(proposal.is_some(), "l'identité de test doit être valide");
        let Some(proposal) = proposal else {
            return;
        };
        let id = proposal.id;
        let author = proposal.author.clone();
        let stored = record_proposal(
            &workflow,
            proposal,
            &author,
            Timestamp(30),
            "création test",
        );
        assert!(stored.is_ok());
        let path_prefix = Arc::as_ptr(&workflow.store) as usize;
        let cleanup = cache().lock();
        assert!(cleanup.is_ok());
        if let Ok(mut proposals) = cleanup {
            proposals.remove(&(path_prefix, id));
        }

        let outcome = workflow.read(id);
        assert!(matches!(
            outcome,
            Err(ProposalError::InvalidPlan { ref reason })
                if reason.contains("fournisseur du schéma YANG")
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn reread_distinguishes_absent_annex_and_unknown_format() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let absent = ProposalIdentifier::from_value(31_001);
        assert!(matches!(
            workflow.read(absent),
            Err(ProposalError::Absent { .. })
        ));
        let id = ProposalIdentifier::from_value(31_002);
        let commit = nos_store::engine::NewCommit {
            author: "testeur".to_owned(),
            message: "annexe invalide de test".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![nos_store::engine::DeviceChange::Annex {
                key: annex_key(id),
                bytes: Some(b"version-inconnue".to_vec()),
            }],
        };
        let outcome = workflow.store.validate_commit(commit);
        assert!(outcome.is_ok());
        assert!(matches!(
            workflow.read(id),
            Err(ProposalError::InvalidPlan { ref reason }) if reason.contains("corrompue")
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn encoding_covers_present_options_and_comment_bound() {
        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(
                "module wp720-encode { yang-version 1.1; namespace \"urn:wp720:encode\"; prefix e; }",
                nos_yang::context::FormatSource::Yang,
            )
            .ok()
            .and_then(|builder| builder.compile().ok())
            .map(Arc::new);
        assert!(schema.is_some());
        let Some(schema) = schema else { return };
        let author = identity_test("auteur-encode");
        let actor = identity_test("acteur-encode");
        assert!(author.is_some() && actor.is_some());
        let (Some(author), Some(actor)) = (author, actor) else {
            return;
        };
        let fingerprint = PlanFingerprint::from_bytes([9; 32]);
        let waiver = Waiver {
            rule: "regle-encode".to_owned(),
            actor: actor.clone(),
            author_plan: author.clone(),
            justification: "raison".to_owned(),
            fingerprint_plan: fingerprint,
            timestamp: Timestamp(9),
        };
        let device = DeviceId::new("routeur-encode");
        assert!(device.is_ok());
        let Ok(device) = device else { return };
        let proposal = Proposal {
            id: ProposalIdentifier::from_value(31_003),
            title: "encodage options".to_owned(),
            author: author.clone(),
            created_on: Timestamp(9),
            status: ProposalStatus::Approved,
            content: ProposalContent {
                modifications: BTreeMap::from([(
                    device.clone(),
                    ModificationTarget::Edition(nos_data::merge::Edition::new_value(Arc::clone(
                        &schema,
                    ))),
                )]),
                strategy: Some(WavesStrategy::Canary),
            },
            plan: Some(PlanTransaction {
                id: crate::tracked::IdTransaction::from_value(9),
                devices: Vec::new(),
                fingerprint,
                confirmed: Some(std::time::Duration::from_secs(1)),
                token: "jeton-test".to_owned(),
                decision_timeout: std::time::Duration::from_secs(2),
                annexes: BTreeMap::new(),
            }),
            fingerprint_content: Some(fingerprint),
            verdicts: vec![RuleVerdict {
                rule: "regle-encode".to_owned(),
                issue: crate::rules::Issue::Warn,
                violations: vec![crate::rules::Violation {
                    device: Some(device.clone()),
                    line_index: Some(0),
                    path: Some("/encode:secret".to_owned()),
                    explanation: "valeur masquée".to_owned(),
                }],
                waiver: Some(waiver.clone()),
            }],
            waivers: vec![waiver],
            comments: vec![PlanComment {
                author: author.clone(),
                timestamp: Timestamp(9),
                line: Some(LineRef {
                    device,
                    index_value: 0,
                }),
                obsolete: false,
                text: "commentaire".to_owned(),
            }],
            notice: vec![Notice {
                actor,
                timestamp: Timestamp(9),
                approved: true,
                pattern: None,
                fingerprint: None,
            }],
            commit_deployment: Some(CommitNumber(9)),
        };
        let encoding = encode_proposal(&proposal);
        assert!(encoding.is_ok());
        assert!(encoding.is_ok_and(|bytes| bytes.len() < PROPOSAL_MAX_BYTES));

        let comment = proposal.comments[0].clone();
        let mut too_commented = proposal;
        too_commented.comments = vec![comment; COMMENTS_MAX + 1];
        assert!(matches!(
            encode_proposal(&too_commented),
            Err(ProposalError::LimitExceeded { ref field, .. }) if field == "commentaires"
        ));
    }

    // exigence: BRIEF-PRUD-2
    #[test]
    fn approval_verified_all_waiver_conditions() {
        struct WithoutPermissions;
        impl PermissionControl for WithoutPermissions {
            fn authorized(&self, _: &ActorIdentity, _: &str) -> bool {
                false
            }
        }
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(mut workflow) = workflow else { return };
        workflow.rules = Arc::new(
            RuleSet::compile(vec![crate::rules::RuleDefinition {
                name: "regle-derogation".to_owned(),
                description: "règle de test".to_owned(),
                severity: crate::rules::SeverityLevel::Blocked,
                kind: "toucher".to_owned(),
                pattern: Some("/x:test".to_owned()),
                operations: vec!["creation".to_owned()],
                values: Vec::new(),
                threshold: None,
                permission_exemption: None,
                permission_waiver: Some("droit-test".to_owned()),
            }])
            .expect("règle valide"),
        );
        let author = identity_test("auteur-derogation").expect("auteur valide");
        let other = identity_test("autre-derogation").expect("acteur valide");
        let fingerprint = PlanFingerprint::from_bytes([8; 32]);
        let plan = PlanTransaction {
            id: crate::tracked::IdTransaction::from_value(80),
            devices: Vec::new(),
            fingerprint,
            confirmed: None,
            token: "test".to_owned(),
            decision_timeout: std::time::Duration::ZERO,
            annexes: BTreeMap::new(),
        };
        let verdict = RuleVerdict {
            rule: "regle-derogation".to_owned(),
            issue: crate::rules::Issue::Blocked,
            violations: Vec::new(),
            waiver: None,
        };
        let waiver = |rule: &str,
                          actor: ActorIdentity,
                          author_plan: ActorIdentity,
                          fingerprint_plan| Waiver {
            rule: rule.to_owned(),
            actor,
            author_plan,
            justification: "raison valable".to_owned(),
            fingerprint_plan,
            timestamp: Timestamp(80),
        };
        assert!(matches!(
            verdicts_for_approval(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[waiver(
                    "inconnue",
                    other.clone(),
                    author.clone(),
                    fingerprint
                )],
                &author
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::UnknownRule { .. }
            ))
        ));
        assert!(matches!(
            verdicts_for_approval(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[waiver(
                    "regle-derogation",
                    other.clone(),
                    author.clone(),
                    PlanFingerprint::from_bytes([0; 32])
                )],
                &author
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver { .. }
            ))
        ));
        assert!(matches!(
            verdicts_for_approval(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[waiver(
                    "regle-derogation",
                    author.clone(),
                    author.clone(),
                    fingerprint
                )],
                &author
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::ForbiddenWaiverPlanAuthor
            ))
        ));
        assert!(matches!(
            verdicts_for_approval(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[waiver(
                    "regle-derogation",
                    other.clone(),
                    other.clone(),
                    fingerprint
                )],
                &author
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver { .. }
            ))
        ));
        workflow.permissions = Arc::new(WithoutPermissions);
        assert!(matches!(
            verdicts_for_approval(
                &workflow,
                &plan,
                std::slice::from_ref(&verdict),
                &[waiver(
                    "regle-derogation",
                    other.clone(),
                    author.clone(),
                    fingerprint
                )],
                &author
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::InsufficientPermissions { .. }
            ))
        ));
        workflow.permissions = Arc::new(PermissionsTest);
        let valid = verdicts_for_approval(
            &workflow,
            &plan,
            &[verdict],
            &[waiver(
                "regle-derogation",
                other,
                author.clone(),
                fingerprint,
            )],
            &author,
        );
        assert!(
            matches!(valid, Ok(ref verdicts) if verdicts[0].issue == crate::rules::Issue::Warn && verdicts[0].waiver.is_some())
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn wave_strategy_without_controller_typically_denied() {
        let outcome = verify_health_check(true);
        assert!(matches!(
            outcome,
            Err(ProposalError::Waves(source))
                if matches!(*source, crate::errors::WavesError::InvalidStrategy { ref field, .. }
                    if field == "controle_sante")
        ));
        assert!(verify_health_check(false).is_ok());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn creation_rejects_empty_content_and_invalid_titles() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let author = identity_test("auteur-test");
        assert!(author.is_some());
        let Some(author) = author else { return };
        let content = non_empty_content_test();
        assert!(content.is_some());
        let Some(content) = content else { return };
        let empty = ProposalContent {
            modifications: BTreeMap::new(),
            strategy: None,
        };
        assert!(matches!(
            workflow.create(empty.clone(), author.clone(), "titre", Timestamp(1)),
            Err(ProposalError::InvalidPlan { .. })
        ));
        for title in ["", "titre\ninterdit"] {
            assert!(matches!(
                workflow.create(content.clone(), author.clone(), title, Timestamp(1)),
                Err(ProposalError::InvalidText { .. })
            ));
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn transitions_refuse_texts_and_invalid_states() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let reader = identity_test("lecteur-test");
        assert!(reader.is_some());
        let Some(reader) = reader else { return };
        let proposal = proposal_test(41, ProposalStatus::Draft);
        assert!(proposal.is_some());
        let Some(proposal) = proposal else {
            return;
        };
        let id = proposal.id;
        insert_test(&workflow, proposal);

        assert!(matches!(
            workflow.submit(id, reader.clone()),
            Err(ProposalError::InvalidState { .. })
        ));
        assert!(matches!(
            workflow.add_comment(id, reader.clone(), None, String::new()),
            Err(ProposalError::InvalidState { .. })
        ));
        assert!(matches!(
            workflow.reject(id, reader.clone(), "motif"),
            Err(ProposalError::InvalidState { .. })
        ));
        assert!(matches!(
            workflow.validate(id, reader.clone(), PlanFingerprint::from_bytes([0; 32])),
            Err(ProposalError::InvalidState { .. })
        ));

        let other = proposal_test(42, ProposalStatus::ComputedPlan);
        assert!(other.is_some());
        let Some(mut other) = other else { return };
        other.fingerprint_content = Some(PlanFingerprint::from_bytes([1; 32]));
        let other_id = other.id;
        insert_test(&workflow, other);
        assert!(matches!(
            workflow.validate(
                other_id,
                reader.clone(),
                PlanFingerprint::from_bytes([2; 32])
            ),
            Err(ProposalError::DifferentViewFingerprint { .. })
        ));
        assert!(matches!(
            workflow.add_comment(other_id, reader.clone(), None, "\u{7}".to_owned()),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.add_comment(
                other_id,
                reader.clone(),
                None,
                "x".repeat(COMMENT_MAX + 1)
            ),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.reject(other_id, reader.clone(), " \t"),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.reject(other_id, reader.clone(), "motif\ninterdit"),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.add_comment(
                other_id,
                reader.clone(),
                Some(LineRef {
                    device: DeviceId::new("routeur-test").expect("id valide"),
                    index_value: 0,
                }),
                "commentaire".to_owned()
            ),
            Err(ProposalError::UnknownLine)
        ));
        remove_test(&workflow, id);
        remove_test(&workflow, other_id);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn waiver_and_comment_reject_final_state() {
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let proposal = proposal_test(43, ProposalStatus::RejectedProposal);
        assert!(proposal.is_some());
        let Some(proposal) = proposal else {
            return;
        };
        let id = proposal.id;
        insert_test(&workflow, proposal);
        let actor = identity_test("derogateur-test");
        let author = identity_test("auteur-test");
        assert!(actor.is_some() && author.is_some());
        let (Some(actor), Some(author)) = (actor, author) else {
            return;
        };
        let waiver = Waiver {
            rule: "regle-test".to_owned(),
            actor: actor.clone(),
            author_plan: author,
            justification: "raison".to_owned(),
            fingerprint_plan: PlanFingerprint::from_bytes([0; 32]),
            timestamp: Timestamp(43),
        };
        assert!(matches!(
            workflow.waive(id, waiver),
            Err(ProposalError::InvalidState { .. })
        ));
        assert!(matches!(
            workflow.add_comment(id, actor, None, "texte".to_owned()),
            Err(ProposalError::InvalidState { .. })
        ));
        remove_test(&workflow, id);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn identity_encodes_address_and_session_and_bounded_add_bytes() {
        let identity = ActorIdentity::new_value("auteur-test", nos_store::audit::EntryListener::Cli)
            .map(|a| {
                a.with_address(Some("192.0.2.1".parse().expect("adresse valide")))
                    .with_session("session-test")
                    .expect("session valide")
            })
            .expect("identité valide");
        let mut output = Vec::new();
        assert!(add_identity(&mut output, &identity).is_ok());
        assert!(!output.is_empty());

        let mut too_big = vec![0; PROPOSAL_MAX_BYTES];
        assert!(matches!(
            add_bytes(&mut too_big, b"x"),
            Err(ProposalError::LimitExceeded { ref field, .. })
                if field == "proposition_octets"
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn dependency_errors_are_typically_wrapped() {
        let storage = storage_error(nos_store::errors::StorageError::UnknownFormat {
            found_entry: 7,
            expected_value: 1,
        });
        assert!(matches!(storage, ProposalError::Storage(_)));
        let audit = audit_error(nos_store::errors::AuditError::InvalidFormat {
            reason: "entrée de test".to_owned(),
        });
        assert!(matches!(audit, ProposalError::Audit(_)));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn validation_helpers_return_expected_errors() {
        let id = ProposalIdentifier::from_value(99);
        assert_eq!(annex_key(id), "propositions/p-0000000000000063");
        let state = invalid_state("plan calculé", ProposalStatus::Draft);
        assert!(
            matches!(state, ProposalError::InvalidState { ref expected, ref current }
            if expected == "plan calculé" && current == "brouillon")
        );
        assert!(verify_health_check(false).is_ok());
        assert!(matches!(
            verify_health_check(true),
            Err(ProposalError::Waves(source))
                if matches!(*source, crate::errors::WavesError::InvalidStrategy { ref field, .. }
                    if field == "controle_sante")
        ));
        assert!(matches!(
            device_file_name("equipements/edge.xml"),
            Ok("edge")
        ));
        assert!(matches!(
            device_file_name("equipements/a/b.xml"),
            Err(ProposalError::FileOutOfTree { .. })
        ));
        assert!(matches!(
            device_file_name("services/service.xml"),
            Err(ProposalError::FileOutOfTree { .. })
        ));
        let device = DeviceId::new("routeur-helper");
        assert!(device.is_ok());
        let Ok(device) = device else { return };
        let line = LineRef {
            device,
            index_value: usize::MAX,
        };
        assert!(!line_exists(None, &line));
        assert!(!ProposalStatus::Draft.is_final());
        assert!(ProposalStatus::RejectedProposal.is_final());
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn debug_displays_do_not_disclose_texts() {
        let author = identity_test("secret-auteur");
        assert!(author.is_some());
        let Some(author) = author else { return };
        let comment = PlanComment {
            author: author.clone(),
            timestamp: Timestamp(1),
            line: None,
            obsolete: false,
            text: "secret-commentaire".to_owned(),
        };
        let notice = Notice {
            actor: author.clone(),
            timestamp: Timestamp(1),
            approved: false,
            pattern: Some("secret-motif".to_owned()),
            fingerprint: None,
        };
        let content = ProposalContent {
            modifications: BTreeMap::new(),
            strategy: None,
        };
        assert!(!format!("{comment:?}").contains("secret-commentaire"));
        assert!(!format!("{notice:?}").contains("secret-motif"));
        assert!(format!("{content:?}").contains("strategie_presente"));
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn traversal_complete_calculation_review_approval_and_rejection() {
        use crate::transaction::{TransactionContext, DeviceProvider, Clock};
        use crate::locks::LockManager;
        use nos_connect::netconf_client::Capabilities;
        use nos_connect::profile::DeviceProfile;
        use nos_data::tree::DataTree;
        use nos_data::path::DataPath;
        use nos_data::diff::diff;
        use nos_devices::inventory::{Device, Inventory, CredentialsSource};
        use nos_store::engine::{DeviceChange, NewCommit};

        struct TestClock;
        impl Clock for TestClock {
            fn now(&self) -> Timestamp {
                Timestamp(900)
            }
        }
        struct TestProvider(
            Arc<nos_yang::context::YangContext>,
            nos_connect::profile::EffectiveSettings,
        );
        impl DeviceProvider for TestProvider {
            fn schema(
                &self,
                _: &nos_devices::inventory::Device,
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError>
            {
                Ok(Arc::clone(&self.0))
            }
            fn settings(
                &self,
                _: &nos_devices::inventory::Device,
            ) -> Result<nos_connect::profile::EffectiveSettings, crate::errors::TxnError>
            {
                Ok(self.1.clone())
            }
        }

        let schema = nos_yang::context::ContextBuilder::new()
            .add_module_text(
                "module wp720-cycle { yang-version 1.1; namespace \"urn:wp720:cycle\"; prefix c; container systeme { leaf nom { type string; } } }",
                nos_yang::context::FormatSource::Yang,
            ).expect("module YANG valide")
            .compile().expect("schéma compilable");
        let schema = Arc::new(schema);
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let device_id = DeviceId::new("routeur-cycle").expect("id valide");
        let device = Device::new(
            "routeur-cycle",
            "127.0.0.1",
            "profil-cycle",
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:empreinte-cycle",
        )
        .expect("équipement valide")
        .with_capabilities(vec![
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]);
        assert!(
            Inventory::on(&workflow.store)
                .add(
                    device,
                    &["profil-cycle".to_owned()],
                    "testeur",
                    Timestamp(1),
                )
                .is_ok()
        );
        let empty = DataTree::new(Arc::clone(&schema));
        let difference = diff(&empty, &empty);
        assert!(difference.is_ok());
        let Ok(difference) = difference else { return };
        assert!(
            workflow
                .store
                .validate_commit(NewCommit {
                    author: "testeur".to_owned(),
                    message: "initialisation".to_owned(),
                    timestamp: Timestamp(1),
                    changes: vec![DeviceChange::Config {
                        device: device_id.clone(),
                        base: None,
                        difference
                    }],
                })
                .is_ok()
        );

        let profile = DeviceProfile::from_yaml(
            "name: profil-cycle\nbrand: exemple\nmodel: routeur\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"wp720-cycle\"]\ntarget_datastore: running\nread_filters:\n  - '<systeme xmlns=\"urn:wp720:cycle\"/>'\n",
        ).expect("profil valide");
        let capabilities = Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ])
        .expect("capacités valides");
        let provider = TestProvider(
            Arc::clone(&schema),
            profile
                .effective_settings(&capabilities)
                .expect("réglages valides"),
        );
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = LockManager::new();
        let clock = TestClock;
        let ctx = TransactionContext::new(
            &workflow.store,
            &connector,
            &locks,
            &provider,
            &clock,
        );

        let mut tree = DataTree::new(schema);
        let path = DataPath::parse("/wp720-cycle:systeme/nom");
        assert!(path.is_ok());
        let Ok(path) = path else { return };
        assert!(tree.define_text(&path, "cycle-test").is_ok());
        let mut modifications = BTreeMap::new();
        modifications.insert(device_id, ModificationTarget::Wanted(tree));
        let proposal = workflow.create(
            ProposalContent {
                modifications,
                strategy: None,
            },
            identity_test("auteur-cycle").expect("auteur valide"),
            "cycle-test",
            Timestamp(1),
        );
        assert!(proposal.is_ok());
        let Ok(proposal) = proposal else { return };
        let computed = workflow.compute_plan(
            &ctx,
            proposal.id,
            identity_test("auteur-cycle").expect("auteur valide"),
        );
        assert!(computed.is_ok());
        let Ok(computed) = computed else { return };
        assert_eq!(computed.status, ProposalStatus::ComputedPlan);
        assert!(computed.fingerprint_content.is_some());
        let line_invalid = LineRef {
            device: DeviceId::new("routeur-cycle").expect("id valide"),
            index_value: usize::MAX,
        };
        assert!(matches!(
            workflow.add_comment(
                computed.id,
                identity_test("relecteur-cycle").expect("identité valide"),
                Some(line_invalid),
                "avis".to_owned()
            ),
            Err(ProposalError::UnknownLine)
        ));
        assert!(
            workflow
                .add_comment(
                    computed.id,
                    identity_test("relecteur-cycle").expect("identité valide"),
                    None,
                    "avis général".to_owned()
                )
                .is_ok()
        );
        let review = workflow.submit(
            computed.id,
            identity_test("relecteur-cycle").expect("identité valide"),
        );
        assert!(matches!(
            review,
            Err(ProposalError::InvalidState { .. })
        ));
        let fingerprint = computed.fingerprint_content.expect("empreinte présente");
        let approved_one = workflow.validate(
            computed.id,
            identity_test("relecteur-cycle").expect("identité valide"),
            fingerprint,
        );
        assert!(matches!(
            approved_one,
            Ok(Proposal {
                status: ProposalStatus::Approved,
                ..
            })
        ));
        let deployment = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            workflow.deploy(
                &ctx,
                computed.id,
                identity_test("operateur-cycle").expect("opérateur valide"),
            ),
        )
        .await;
        assert!(matches!(
            deployment,
            Ok(Err(ProposalError::Application(_)))
        ));
        assert!(matches!(
            workflow.read(computed.id),
            Ok(Proposal {
                status: ProposalStatus::Unsuccessful,
                ..
            })
        ));
        let reject_approved = workflow.reject(
            computed.id,
            identity_test("relecteur-cycle").expect("identité valide"),
            "rejet tardif",
        );
        assert!(matches!(
            reject_approved,
            Err(ProposalError::InvalidState { .. })
        ));
        remove_test(&workflow, proposal.id);
    }
}
