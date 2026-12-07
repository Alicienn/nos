//! Plan proposals submitted for validation (J7; contract WP701 §6, body WP720).
//!
//! Path "proposal → commented plan → validation → deployment" (`BRIEF-SIG-3`):
//!
//! ```text
//! Draft --compute_plan--> ComputedPlan --comment/submit--> InReview
//! ComputedPlan|InReview --validate--> Approved --deploy--> InDeployment --> Deployed | Unsuccessful
//! ComputedPlan|InReview --reject--> RejectedProposal
//! Approved --deploy, plan changed--> Stale
//! ```
//!
//! `RejectedProposal`, `Deployed`, `Unsuccessful` and `Stale` are final. The author can never approve
//! their own proposal (four eyes). The approval covers the **content fingerprint** of the plan
//! ([`fingerprint_content`], without `version_base`) that the reviewer supplies from the plan shown; a
//! fingerprint different from the current one is refused. At deployment, the plan is recomputed under the
//! locks; if it differs, the proposal becomes `Stale` and nothing is sent
//! (`BRIEF-SIG-1`). Each transition is written with its audit entry in a single commit.
//!
//! ```
//! use nos_txn::proposals::ProposalStatus;
//!
//! assert!(ProposalStatus::Deployed.is_final());
//! assert!(!ProposalStatus::Approved.is_final());
//! assert_eq!(ProposalStatus::InReview.to_string(), "en-revue");
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};

use sha2::{Digest, Sha256};

use nos_connect::netconf_client::Connector;
use nos_store::audit::{ActorIdentity, AuditLog};
use nos_store::engine::{CommitNumber, DeviceId, Store, Timestamp};
use nos_store::git_export::ExportGit;

use crate::errors::ProposalError;
use crate::plan::{ModificationTarget, PlanFingerprint};
use crate::rules::{PermissionControl, RuleSet, RuleVerdict, Waiver};
use crate::transaction::{DeviceProvider, PlanTransaction, TransactionContext};
use crate::waves::{WavesReport, WavesStrategy};

struct StoreProposalCache {
    store: std::sync::Weak<Store>,
    proposals: BTreeMap<ProposalIdentifier, Proposal>,
}

static CACHE_PROPOSALS: OnceLock<Mutex<Vec<StoreProposalCache>>> = OnceLock::new();

fn cache() -> &'static Mutex<Vec<StoreProposalCache>> {
    CACHE_PROPOSALS.get_or_init(|| Mutex::new(Vec::new()))
}

fn cache_insert(store: &Arc<Store>, proposal: Proposal) -> Result<(), ProposalError> {
    let mut entries = cache().lock().map_err(|_| ProposalError::Concurrency)?;
    entries.retain(|entry| entry.store.strong_count() > 0);
    let weak = Arc::downgrade(store);
    if let Some(entry) = entries
        .iter_mut()
        .find(|entry| std::sync::Weak::ptr_eq(&entry.store, &weak))
    {
        entry.proposals.insert(proposal.id, proposal);
    } else {
        let mut proposals = BTreeMap::new();
        proposals.insert(proposal.id, proposal);
        entries.push(StoreProposalCache {
            store: weak,
            proposals,
        });
    }
    Ok(())
}

fn cache_get(
    store: &Arc<Store>,
    id: ProposalIdentifier,
) -> Result<Option<Proposal>, ProposalError> {
    let mut entries = cache().lock().map_err(|_| ProposalError::Concurrency)?;
    entries.retain(|entry| entry.store.strong_count() > 0);
    let weak = Arc::downgrade(store);
    Ok(entries
        .iter()
        .find(|entry| std::sync::Weak::ptr_eq(&entry.store, &weak))
        .and_then(|entry| entry.proposals.get(&id).cloned()))
}

#[cfg(test)]
fn cache_remove(store: &Arc<Store>, id: ProposalIdentifier) -> Result<(), ProposalError> {
    let mut entries = cache().lock().map_err(|_| ProposalError::Concurrency)?;
    entries.retain(|entry| entry.store.strong_count() > 0);
    let weak = Arc::downgrade(store);
    if let Some(entry) = entries
        .iter_mut()
        .find(|entry| std::sync::Weak::ptr_eq(&entry.store, &weak))
    {
        entry.proposals.remove(&id);
    }
    Ok(())
}

fn cache_ids(store: &Arc<Store>) -> Result<Vec<ProposalIdentifier>, ProposalError> {
    let mut entries = cache().lock().map_err(|_| ProposalError::Concurrency)?;
    entries.retain(|entry| entry.store.strong_count() > 0);
    let weak = Arc::downgrade(store);
    Ok(entries
        .iter()
        .find(|entry| std::sync::Weak::ptr_eq(&entry.store, &weak))
        .map(|entry| entry.proposals.keys().copied().collect())
        .unwrap_or_default())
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

fn add_identity(output: &mut Vec<u8>, identity: &ActorIdentity) -> Result<(), ProposalError> {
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
    let modification_count = u32::try_from(proposal.content.modifications.len()).map_err(|_| {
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
                add_text(&mut output, &encoder_xml(tree, &EncodingOptions::default()))?;
            }
            ModificationTarget::Edition(edition) => {
                output.push(1);
                let xml =
                    encoder_edition_xml(edition, &EncodingOptions::default()).map_err(|_| {
                        ProposalError::InvalidPlan {
                            reason: "edition not serializable".to_owned(),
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
            let device_count =
                u32::try_from(plan.devices.len()).map_err(|_| ProposalError::LimitExceeded {
                    field: "equipements_plan".to_owned(),
                    maximum: u32::MAX as usize,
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
    let verdict_count =
        u32::try_from(proposal.verdicts.len()).map_err(|_| ProposalError::LimitExceeded {
            field: "verdicts".to_owned(),
            maximum: u32::MAX as usize,
        })?;
    output.extend_from_slice(&verdict_count.to_le_bytes());
    for verdict in &proposal.verdicts {
        add_text(&mut output, &verdict.rule)?;
        output.push(verdict.issue as u8);
        let violation_count =
            u32::try_from(verdict.violations.len()).map_err(|_| ProposalError::LimitExceeded {
                field: "violations".to_owned(),
                maximum: u32::MAX as usize,
            })?;
        output.extend_from_slice(&violation_count.to_le_bytes());
        for violation in &verdict.violations {
            add_text(
                &mut output,
                violation.device.as_ref().map_or("", DeviceId::as_str),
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
    let comment_count =
        u32::try_from(proposal.comments.len()).map_err(|_| ProposalError::LimitExceeded {
            field: "commentaires".to_owned(),
            maximum: COMMENTS_MAX,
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
    let waiver_count =
        u32::try_from(proposal.waivers.len()).map_err(|_| ProposalError::LimitExceeded {
            field: "derogations".to_owned(),
            maximum: u32::MAX as usize,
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
    encode_proposal_extension(&mut output, proposal)?;
    if output.len() > PROPOSAL_MAX_BYTES {
        return Err(ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        });
    }
    Ok(output)
}

const PROPOSAL_EXT_MAGIC: &[u8] = b"NPEXT1\0";

fn push_u32_checked(output: &mut Vec<u8>, value: u32) -> Result<(), ProposalError> {
    if output.len().saturating_add(4) > PROPOSAL_MAX_BYTES {
        return Err(ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        });
    }
    output.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn push_u64_checked(output: &mut Vec<u8>, value: u64) -> Result<(), ProposalError> {
    if output.len().saturating_add(8) > PROPOSAL_MAX_BYTES {
        return Err(ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        });
    }
    output.extend_from_slice(&value.to_le_bytes());
    Ok(())
}

fn push_u8_checked(output: &mut Vec<u8>, value: u8) -> Result<(), ProposalError> {
    if output.len().saturating_add(1) > PROPOSAL_MAX_BYTES {
        return Err(ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        });
    }
    output.push(value);
    Ok(())
}

fn push_raw_checked(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ProposalError> {
    if output.len().saturating_add(bytes.len()) > PROPOSAL_MAX_BYTES {
        return Err(ProposalError::LimitExceeded {
            field: "proposition_octets".to_owned(),
            maximum: PROPOSAL_MAX_BYTES,
        });
    }
    output.extend_from_slice(bytes);
    Ok(())
}

fn encode_datastore_tag(ds: nos_data::tree::IdDatastore) -> u8 {
    match ds {
        nos_data::tree::IdDatastore::Running => 0,
        nos_data::tree::IdDatastore::Candidate => 1,
        nos_data::tree::IdDatastore::Startup => 2,
        nos_data::tree::IdDatastore::Intended => 3,
        nos_data::tree::IdDatastore::Operational => 4,
    }
}

fn decode_datastore_tag(tag: u8) -> Result<nos_data::tree::IdDatastore, ProposalError> {
    match tag {
        0 => Ok(nos_data::tree::IdDatastore::Running),
        1 => Ok(nos_data::tree::IdDatastore::Candidate),
        2 => Ok(nos_data::tree::IdDatastore::Startup),
        3 => Ok(nos_data::tree::IdDatastore::Intended),
        4 => Ok(nos_data::tree::IdDatastore::Operational),
        _ => Err(ProposalError::InvalidPlan {
            reason: "unknown datastore tag in proposal attachment".to_owned(),
        }),
    }
}

fn encode_txn_step(
    output: &mut Vec<u8>,
    step: &crate::transaction::TransactionStep,
) -> Result<(), ProposalError> {
    use crate::transaction::TransactionStep as TS;
    match *step {
        TS::LockAction(ds) => {
            push_u8_checked(output, 1)?;
            push_u8_checked(output, encode_datastore_tag(ds))?;
        }
        TS::CheckSync => push_u8_checked(output, 2)?,
        TS::Edit(ds) => {
            push_u8_checked(output, 3)?;
            push_u8_checked(output, encode_datastore_tag(ds))?;
        }
        TS::Validate(ds) => {
            push_u8_checked(output, 4)?;
            push_u8_checked(output, encode_datastore_tag(ds))?;
        }
        TS::CommitConfirmed {
            timeout,
            with_persist,
        } => {
            push_u8_checked(output, 5)?;
            let nanos = timeout.as_nanos().min(u128::from(u64::MAX)) as u64;
            push_u64_checked(output, nanos)?;
            push_u8_checked(output, u8::from(with_persist))?;
        }
        TS::CommitSimple => push_u8_checked(output, 6)?,
        TS::Confirm { with_persist } => {
            push_u8_checked(output, 7)?;
            push_u8_checked(output, u8::from(with_persist))?;
        }
        TS::Reread => push_u8_checked(output, 8)?,
        TS::Unlock(ds) => {
            push_u8_checked(output, 9)?;
            push_u8_checked(output, encode_datastore_tag(ds))?;
        }
        TS::Cancel { with_persist } => {
            push_u8_checked(output, 10)?;
            push_u8_checked(output, u8::from(with_persist))?;
        }
        TS::Abandon => push_u8_checked(output, 11)?,
        TS::Restore => push_u8_checked(output, 12)?,
    }
    Ok(())
}

fn decode_txn_step(
    r: &mut ProposalReader<'_>,
) -> Result<crate::transaction::TransactionStep, ProposalError> {
    use crate::transaction::TransactionStep as TS;
    match r.u8()? {
        1 => Ok(TS::LockAction(decode_datastore_tag(r.u8()?)?)),
        2 => Ok(TS::CheckSync),
        3 => Ok(TS::Edit(decode_datastore_tag(r.u8()?)?)),
        4 => Ok(TS::Validate(decode_datastore_tag(r.u8()?)?)),
        5 => {
            let nanos = r.u64()?;
            let with_persist = r.bool_flag()?;
            Ok(TS::CommitConfirmed {
                timeout: std::time::Duration::from_nanos(nanos),
                with_persist,
            })
        }
        6 => Ok(TS::CommitSimple),
        7 => Ok(TS::Confirm {
            with_persist: r.bool_flag()?,
        }),
        8 => Ok(TS::Reread),
        9 => Ok(TS::Unlock(decode_datastore_tag(r.u8()?)?)),
        10 => Ok(TS::Cancel {
            with_persist: r.bool_flag()?,
        }),
        11 => Ok(TS::Abandon),
        12 => Ok(TS::Restore),
        _ => Err(ProposalError::InvalidPlan {
            reason: "unknown transaction step in proposal attachment".to_owned(),
        }),
    }
}

fn encode_proposal_extension(
    output: &mut Vec<u8>,
    proposal: &Proposal,
) -> Result<(), ProposalError> {
    use nos_data::codec_xml::{EncodingOptions, encoder_edition_xml};
    use nos_store::format::{LogEntry, RecordedChange, RecordedCommit, encode_entry};
    use nos_yang::context::{SchemaFingerprint, YangContext};

    push_raw_checked(output, PROPOSAL_EXT_MAGIC)?;
    let mut schemas: BTreeMap<SchemaFingerprint, Arc<YangContext>> = BTreeMap::new();
    for target in proposal.content.modifications.values() {
        let schema = match target {
            ModificationTarget::Wanted(tree) => Arc::clone(tree.schema()),
            ModificationTarget::Edition(edition) => Arc::clone(&edition.schema),
        };
        schemas.entry(schema.fingerprint()).or_insert(schema);
    }
    if let Some(plan) = &proposal.plan {
        for pe in &plan.devices {
            let schema = Arc::clone(pe.plan.desired.schema());
            schemas.entry(schema.fingerprint()).or_insert(schema);
        }
    }
    let schema_count = u32::try_from(schemas.len()).map_err(|_| ProposalError::LimitExceeded {
        field: "schemas_proposition".to_owned(),
        maximum: u32::MAX as usize,
    })?;
    push_u32_checked(output, schema_count)?;
    for (fp, schema) in &schemas {
        push_raw_checked(output, &fp.bytes())?;
        let modules = schema.modules_ref();
        let mod_count = u32::try_from(modules.len()).map_err(|_| ProposalError::LimitExceeded {
            field: "modules_proposition".to_owned(),
            maximum: u32::MAX as usize,
        })?;
        push_u32_checked(output, mod_count)?;
        for m in modules {
            add_text(output, &m.name)?;
            match &m.revision {
                Some(rev) => {
                    push_u8_checked(output, 1)?;
                    add_text(output, rev)?;
                }
                None => push_u8_checked(output, 0)?,
            }
            push_u8_checked(output, u8::from(m.implemented))?;
            let feat_count = u32::try_from(m.active_features.len()).map_err(|_| {
                ProposalError::LimitExceeded {
                    field: "features_proposition".to_owned(),
                    maximum: u32::MAX as usize,
                }
            })?;
            push_u32_checked(output, feat_count)?;
            for feat in &m.active_features {
                add_text(output, feat)?;
            }
            let yang = schema
                .module_yang(&m.name)
                .map_err(|_| ProposalError::InvalidPlan {
                    reason: format!("cannot serialize YANG module {}", m.name),
                })?;
            add_text(output, &yang)?;
        }
    }

    for target in proposal.content.modifications.values() {
        let fp = match target {
            ModificationTarget::Wanted(tree) => tree.fingerprint_schema(),
            ModificationTarget::Edition(edition) => edition.schema.fingerprint(),
        };
        push_raw_checked(output, &fp.bytes())?;
    }

    match &proposal.content.strategy {
        None => push_u8_checked(output, 0)?,
        Some(WavesStrategy::Canary) => push_u8_checked(output, 1)?,
        Some(WavesStrategy::FixedSize(size)) => {
            push_u8_checked(output, 2)?;
            push_u64_checked(output, *size as u64)?;
        }
        Some(WavesStrategy::Percentage(pct)) => {
            push_u8_checked(output, 3)?;
            push_u8_checked(output, *pct)?;
        }
        Some(WavesStrategy::Groups(groups)) => {
            push_u8_checked(output, 4)?;
            let group_count =
                u32::try_from(groups.len()).map_err(|_| ProposalError::LimitExceeded {
                    field: "groupes_vagues".to_owned(),
                    maximum: u32::MAX as usize,
                })?;
            push_u32_checked(output, group_count)?;
            for g in groups {
                let dev_count =
                    u32::try_from(g.len()).map_err(|_| ProposalError::LimitExceeded {
                        field: "equipements_vague".to_owned(),
                        maximum: u32::MAX as usize,
                    })?;
                push_u32_checked(output, dev_count)?;
                for dev in g {
                    add_text(output, dev.as_str())?;
                }
            }
        }
    }

    if let Some(plan) = &proposal.plan {
        for pe in &plan.devices {
            let p = &pe.plan;
            push_raw_checked(output, &p.fingerprint_schema.bytes())?;
            push_u64_checked(output, p.id.value())?;
            push_u64_checked(output, p.version_base.0)?;
            push_u8_checked(output, encode_datastore_tag(p.target))?;
            let def_op = match p.default_operation {
                nos_data::merge::DefaultOperation::Merge => 0u8,
                nos_data::merge::DefaultOperation::Replacement => 1u8,
                nos_data::merge::DefaultOperation::NoneEntry => 2u8,
            };
            push_u8_checked(output, def_op)?;
            let def_mode = match p.defaults_mode {
                nos_data::defaults::DefaultMode::Reduce => 0u8,
                nos_data::defaults::DefaultMode::Explicit => 1u8,
                nos_data::defaults::DefaultMode::ReportAll => 2u8,
                nos_data::defaults::DefaultMode::ReportAllBrands => 3u8,
            };
            push_u8_checked(output, def_mode)?;
            push_raw_checked(output, p.fingerprint.bytes())?;
            let step_count =
                u32::try_from(p.steps.len()).map_err(|_| ProposalError::LimitExceeded {
                    field: "etapes_plan".to_owned(),
                    maximum: u32::MAX as usize,
                })?;
            push_u32_checked(output, step_count)?;
            for step in &p.steps {
                use crate::plan::PlanStep as PS;
                match *step {
                    PS::LockAction(ds) => {
                        push_u8_checked(output, 1)?;
                        push_u8_checked(output, encode_datastore_tag(ds))?;
                    }
                    PS::CheckSync => push_u8_checked(output, 2)?,
                    PS::Edit(ds) => {
                        push_u8_checked(output, 3)?;
                        push_u8_checked(output, encode_datastore_tag(ds))?;
                    }
                    PS::Validate(ds) => {
                        push_u8_checked(output, 4)?;
                        push_u8_checked(output, encode_datastore_tag(ds))?;
                    }
                    PS::ValidateCandidate => push_u8_checked(output, 5)?,
                    PS::Unlock(ds) => {
                        push_u8_checked(output, 6)?;
                        push_u8_checked(output, encode_datastore_tag(ds))?;
                    }
                }
            }
            let rev_xml = encoder_edition_xml(&p.revision_sent, &EncodingOptions::default())
                .map_err(|_| ProposalError::InvalidPlan {
                    reason: "plan revision edition not serializable".to_owned(),
                })?;
            add_text(output, &rev_xml)?;
            let diff_entry = LogEntry {
                index: 1,
                term: 0,
                commit: RecordedCommit {
                    author: "proposal".to_owned(),
                    message: String::new(),
                    timestamp: Timestamp(0),
                    changes: vec![RecordedChange::Config {
                        device: p.device.clone(),
                        base: Some(p.version_base),
                        fingerprint_schema: p.fingerprint_schema,
                        difference: p.difference.clone(),
                    }],
                },
            };
            let diff_bytes = encode_entry(&diff_entry).map_err(|_| ProposalError::InvalidPlan {
                reason: "plan difference not serializable".to_owned(),
            })?;
            add_bytes(output, &diff_bytes)?;
            let mode_tag = match pe.sequence.mode {
                crate::transaction::ModeProtection::ConfirmedCandidate { with_persist: true } => {
                    0u8
                }
                crate::transaction::ModeProtection::ConfirmedCandidate {
                    with_persist: false,
                } => 1u8,
                crate::transaction::ModeProtection::CandidateSimple => 2u8,
                crate::transaction::ModeProtection::RunningOnly => 3u8,
            };
            push_u8_checked(output, mode_tag)?;
            for list in [
                &pe.sequence.preparation,
                &pe.sequence.decision,
                &pe.sequence.end,
            ] {
                let count =
                    u32::try_from(list.len()).map_err(|_| ProposalError::LimitExceeded {
                        field: "sequence_equipement".to_owned(),
                        maximum: u32::MAX as usize,
                    })?;
                push_u32_checked(output, count)?;
                for s in list {
                    encode_txn_step(output, s)?;
                }
            }
        }
        let annex_count =
            u32::try_from(plan.annexes.len()).map_err(|_| ProposalError::LimitExceeded {
                field: "annexes_plan".to_owned(),
                maximum: u32::MAX as usize,
            })?;
        push_u32_checked(output, annex_count)?;
        for (k, v) in &plan.annexes {
            add_text(output, k)?;
            match v {
                Some(bytes) => {
                    push_u8_checked(output, 1)?;
                    add_bytes(output, bytes)?;
                }
                None => push_u8_checked(output, 0)?,
            }
        }
    }
    Ok(())
}

struct ProposalReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ProposalReader<'a> {
    fn invalid(reason: &str) -> ProposalError {
        ProposalError::InvalidPlan {
            reason: reason.to_owned(),
        }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn slice(&mut self, len: usize) -> Result<&'a [u8], ProposalError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| Self::invalid("corrupted proposal offset"))?;
        let s = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| Self::invalid("truncated proposal attachment"))?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, ProposalError> {
        Ok(self.slice(1)?[0])
    }

    fn bool_flag(&mut self) -> Result<bool, ProposalError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Self::invalid("corrupted boolean flag in proposal")),
        }
    }

    fn u32_usize(&mut self) -> Result<usize, ProposalError> {
        let s = self.slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
    }

    fn u64(&mut self) -> Result<u64, ProposalError> {
        let s = self.slice(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(s);
        Ok(u64::from_le_bytes(arr))
    }

    fn u128(&mut self) -> Result<u128, ProposalError> {
        let s = self.slice(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(s);
        Ok(u128::from_le_bytes(arr))
    }

    fn bytes_32(&mut self) -> Result<[u8; 32], ProposalError> {
        let s = self.slice(32)?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(s);
        Ok(arr)
    }

    fn field(&mut self) -> Result<&'a [u8], ProposalError> {
        let n = self.u32_usize()?;
        if n > self.remaining() || n > PROPOSAL_MAX_BYTES {
            return Err(Self::invalid("corrupted field length in proposal"));
        }
        self.slice(n)
    }

    fn text(&mut self) -> Result<String, ProposalError> {
        let raw = self.field()?;
        String::from_utf8(raw.to_vec())
            .map_err(|_| Self::invalid("invalid UTF-8 in proposal attachment"))
    }

    fn identity(&mut self) -> Result<ActorIdentity, ProposalError> {
        use nos_store::audit::EntryListener;
        let user = self.text()?;
        let listener_text = self.text()?;
        let listener = match listener_text.as_str() {
            "Netconf" => EntryListener::Netconf,
            "Restconf" => EntryListener::Restconf,
            "Cli" => EntryListener::Cli,
            "JsonRpc" => EntryListener::JsonRpc,
            "Python" => EntryListener::Python,
            "Internal" => EntryListener::Internal,
            _ => return Err(Self::invalid("unknown actor listener in proposal")),
        };
        let mut id = ActorIdentity::new_value(&user, listener)
            .map_err(|_| Self::invalid("invalid actor identity in proposal"))?;
        if self.bool_flag()? {
            let addr: std::net::IpAddr = self
                .text()?
                .parse()
                .map_err(|_| Self::invalid("invalid actor IP address in proposal"))?;
            id = id.with_address(Some(addr));
        }
        if self.bool_flag()? {
            let session = self.text()?;
            id = id
                .with_session(&session)
                .map_err(|_| Self::invalid("invalid actor session in proposal"))?;
        }
        Ok(id)
    }
}

struct MapSchemasProvider(
    BTreeMap<nos_yang::context::SchemaFingerprint, Arc<nos_yang::context::YangContext>>,
);

impl nos_store::format::SchemasProvider for MapSchemasProvider {
    fn schema(
        &self,
        fingerprint: nos_yang::context::SchemaFingerprint,
    ) -> Option<Arc<nos_yang::context::YangContext>> {
        self.0.get(&fingerprint).cloned()
    }
}

struct DecodedModuleSpec {
    name: String,
    revision: Option<String>,
    implemented: bool,
    features: Vec<String>,
    yang_text: String,
}

fn rebuild_yang_context(
    modules: &[DecodedModuleSpec],
) -> Result<Arc<nos_yang::context::YangContext>, ProposalError> {
    use nos_yang::context::{ContextBuilder, FormatSource};

    let build_base = || -> Result<ContextBuilder, ProposalError> {
        let mut builder = ContextBuilder::new();
        for m in modules {
            if m.implemented {
                builder = builder
                    .add_module_text(&m.yang_text, FormatSource::Yang)
                    .map_err(|_| {
                        ProposalReader::invalid("invalid YANG module in proposal attachment")
                    })?;
                if !m.features.is_empty() {
                    let refs: Vec<&str> = m.features.iter().map(String::as_str).collect();
                    builder = builder.activate_features(&m.name, &refs);
                }
            }
        }
        Ok(builder)
    };

    let has_non_implemented = modules.iter().any(|m| !m.implemented);
    if !has_non_implemented && let Ok(compiled) = build_base()?.compile() {
        return Ok(Arc::new(compiled));
    }
    if let Ok(compiled) = build_base()?.compile() {
        return Ok(Arc::new(compiled));
    }

    let temp_dir = std::env::temp_dir().join(format!(
        "nos-prop-yang-{}",
        crate::tracked::IdTransaction::new().value()
    ));
    std::fs::create_dir_all(&temp_dir).map_err(|_| {
        ProposalReader::invalid("cannot create temporary directory for YANG import")
    })?;
    let outcome = (|| -> Result<Arc<nos_yang::context::YangContext>, ProposalError> {
        for m in modules {
            if !m.implemented {
                let filename = match &m.revision {
                    Some(r) => format!("{}@{r}.yang", m.name),
                    None => format!("{}.yang", m.name),
                };
                std::fs::write(temp_dir.join(filename), m.yang_text.as_bytes()).map_err(|_| {
                    ProposalReader::invalid("cannot write imported YANG module for proposal")
                })?;
            }
        }
        let compiled = build_base()?
            .search_path(&temp_dir)
            .compile()
            .map_err(|_| ProposalReader::invalid("cannot compile YANG schema of proposal"))?;
        Ok(Arc::new(compiled))
    })();
    let _ = std::fs::remove_dir_all(&temp_dir);
    outcome
}

fn parse_status(text: &str) -> Result<ProposalStatus, ProposalError> {
    match text {
        "brouillon" => Ok(ProposalStatus::Draft),
        "plan-calcule" => Ok(ProposalStatus::ComputedPlan),
        "en-revue" => Ok(ProposalStatus::InReview),
        "approuvee" => Ok(ProposalStatus::Approved),
        "rejetee" => Ok(ProposalStatus::RejectedProposal),
        "en-deploiement" => Ok(ProposalStatus::InDeployment),
        "deployee" => Ok(ProposalStatus::Deployed),
        "echouee" => Ok(ProposalStatus::Unsuccessful),
        "perimee" => Ok(ProposalStatus::Stale),
        _ => Err(ProposalReader::invalid("unknown proposal status")),
    }
}

fn decode_proposal(bytes: &[u8]) -> Result<Proposal, ProposalError> {
    use nos_data::codec_xml::{DecodingOptions, decoder_edition_xml, decoder_xml};
    use nos_store::format::{RecordedChange, decode_entry};
    use nos_yang::context::SchemaFingerprint;

    if bytes.len() > PROPOSAL_MAX_BYTES || !bytes.starts_with(b"nos-proposition-v1\0") {
        return Err(ProposalError::InvalidPlan {
            reason: "unknown or corrupted proposal attachment".to_owned(),
        });
    }
    let mut r = ProposalReader {
        bytes,
        pos: b"nos-proposition-v1\0".len(),
    };
    let id: ProposalIdentifier = r.text()?.parse()?;
    let status = parse_status(&r.text()?)?;
    let title = r.text()?;
    let author = r.identity()?;
    let created_on = Timestamp(r.u64()?);

    let mod_count = r.u32_usize()?;
    if mod_count > r.remaining() / 5 {
        return Err(ProposalReader::invalid("invalid modification count"));
    }
    let mut raw_mods: Vec<(DeviceId, u8, String)> = Vec::with_capacity(mod_count);
    for _ in 0..mod_count {
        let dev = DeviceId::new(&r.text()?)
            .map_err(|_| ProposalReader::invalid("invalid device identifier in proposal"))?;
        let kind = r.u8()?;
        if kind != 0 && kind != 1 {
            return Err(ProposalReader::invalid("unknown modification kind"));
        }
        let xml = r.text()?;
        raw_mods.push((dev, kind, xml));
    }
    let _legacy_strategy_debug = r.text()?;

    struct RawPlanHeader {
        id: crate::tracked::IdTransaction,
        fingerprint: PlanFingerprint,
        confirmed: Option<std::time::Duration>,
        token: String,
        decision_timeout: std::time::Duration,
        devices: Vec<(DeviceId, Vec<u8>, String)>,
    }

    let raw_plan = if r.bool_flag()? {
        let plan_id = crate::tracked::IdTransaction::from_value(r.u64()?);
        let fp = PlanFingerprint::from_bytes(r.bytes_32()?);
        let confirmed = if r.bool_flag()? {
            let nanos = r.u128()?;
            Some(std::time::Duration::from_nanos(
                nanos.min(u128::from(u64::MAX)) as u64,
            ))
        } else {
            None
        };
        let token = r.text()?;
        let dec_nanos = r.u128()?;
        let decision_timeout =
            std::time::Duration::from_nanos(dec_nanos.min(u128::from(u64::MAX)) as u64);
        let dev_count = r.u32_usize()?;
        if dev_count > r.remaining() / 16 {
            return Err(ProposalReader::invalid("invalid plan device count"));
        }
        let mut devices = Vec::with_capacity(dev_count);
        for _ in 0..dev_count {
            let dev = DeviceId::new(&r.text()?)
                .map_err(|_| ProposalReader::invalid("invalid plan device id"))?;
            let load = r.field()?.to_vec();
            let _display = r.text()?;
            let desired_xml = r.text()?;
            devices.push((dev, load, desired_xml));
        }
        Some(RawPlanHeader {
            id: plan_id,
            fingerprint: fp,
            confirmed,
            token,
            decision_timeout,
            devices,
        })
    } else {
        None
    };

    let fingerprint_content = if r.bool_flag()? {
        Some(PlanFingerprint::from_bytes(r.bytes_32()?))
    } else {
        None
    };

    let verdict_count = r.u32_usize()?;
    if verdict_count > r.remaining() / 9 {
        return Err(ProposalReader::invalid("invalid verdict count"));
    }
    let mut verdicts = Vec::with_capacity(verdict_count);
    for _ in 0..verdict_count {
        let rule = r.text()?;
        let issue = match r.u8()? {
            0 => crate::rules::Issue::Authorized,
            1 => crate::rules::Issue::Warn,
            2 => crate::rules::Issue::Blocked,
            _ => return Err(ProposalReader::invalid("invalid verdict issue")),
        };
        let v_count = r.u32_usize()?;
        if v_count > r.remaining() / 20 {
            return Err(ProposalReader::invalid("invalid violation count"));
        }
        let mut violations = Vec::with_capacity(v_count);
        for _ in 0..v_count {
            let dev_text = r.text()?;
            let device = if dev_text.is_empty() {
                None
            } else {
                Some(
                    DeviceId::new(&dev_text)
                        .map_err(|_| ProposalReader::invalid("invalid violation device"))?,
                )
            };
            let path_text = r.text()?;
            let path = (!path_text.is_empty()).then_some(path_text);
            let explanation = r.text()?;
            let idx_raw = r.u64()?;
            let line_index = if idx_raw == u64::MAX {
                None
            } else {
                usize::try_from(idx_raw).ok()
            };
            violations.push(crate::rules::Violation {
                device,
                line_index,
                path,
                explanation,
            });
        }
        let waiver = if r.bool_flag()? {
            let w_rule = r.text()?;
            let w_actor = r.identity()?;
            let w_author = r.identity()?;
            let w_just = r.text()?;
            let w_fp = PlanFingerprint::from_bytes(r.bytes_32()?);
            let w_ts = Timestamp(r.u64()?);
            Some(Waiver {
                rule: w_rule,
                actor: w_actor,
                author_plan: w_author,
                justification: w_just,
                fingerprint_plan: w_fp,
                timestamp: w_ts,
            })
        } else {
            None
        };
        verdicts.push(RuleVerdict {
            rule,
            issue,
            violations,
            waiver,
        });
    }

    let comment_count = r.u32_usize()?;
    if comment_count > COMMENTS_MAX || comment_count > r.remaining() / 16 {
        return Err(ProposalReader::invalid("invalid comment count"));
    }
    let mut comments = Vec::with_capacity(comment_count);
    for _ in 0..comment_count {
        let c_author = r.identity()?;
        let c_ts = Timestamp(r.u64()?);
        let c_obsolete = r.bool_flag()?;
        let c_text = r.text()?;
        let c_line = if r.bool_flag()? {
            let dev = DeviceId::new(&r.text()?)
                .map_err(|_| ProposalReader::invalid("invalid comment device"))?;
            let idx = usize::try_from(r.u64()?)
                .map_err(|_| ProposalReader::invalid("invalid comment line index"))?;
            Some(LineRef {
                device: dev,
                index_value: idx,
            })
        } else {
            None
        };
        comments.push(PlanComment {
            author: c_author,
            timestamp: c_ts,
            line: c_line,
            obsolete: c_obsolete,
            text: c_text,
        });
    }

    let notice_count = r.u32_usize()?;
    if notice_count > r.remaining() / 16 {
        return Err(ProposalReader::invalid("invalid notice count"));
    }
    let mut notice = Vec::with_capacity(notice_count);
    for _ in 0..notice_count {
        let n_actor = r.identity()?;
        let n_ts = Timestamp(r.u64()?);
        let n_approved = r.bool_flag()?;
        let pat_text = r.text()?;
        let pattern = (!pat_text.is_empty()).then_some(pat_text);
        let fingerprint = if r.bool_flag()? {
            Some(PlanFingerprint::from_bytes(r.bytes_32()?))
        } else {
            None
        };
        notice.push(Notice {
            actor: n_actor,
            timestamp: n_ts,
            approved: n_approved,
            pattern,
            fingerprint,
        });
    }

    let waiver_count = r.u32_usize()?;
    if waiver_count > r.remaining() / 48 {
        return Err(ProposalReader::invalid("invalid waiver count"));
    }
    let mut waivers = Vec::with_capacity(waiver_count);
    for _ in 0..waiver_count {
        let w_rule = r.text()?;
        let w_actor = r.identity()?;
        let w_author = r.identity()?;
        let w_just = r.text()?;
        let w_fp = PlanFingerprint::from_bytes(r.bytes_32()?);
        let w_ts = Timestamp(r.u64()?);
        waivers.push(Waiver {
            rule: w_rule,
            actor: w_actor,
            author_plan: w_author,
            justification: w_just,
            fingerprint_plan: w_fp,
            timestamp: w_ts,
        });
    }

    let commit_raw = r.u64()?;
    let commit_deployment = (commit_raw != 0).then_some(CommitNumber(commit_raw));

    if r.remaining() == 0 {
        if raw_mods.is_empty() && raw_plan.is_none() {
            return Ok(Proposal {
                id,
                title,
                author,
                created_on,
                status,
                content: ProposalContent {
                    modifications: BTreeMap::new(),
                    strategy: None,
                },
                plan: None,
                fingerprint_content,
                verdicts,
                waivers,
                comments,
                notice,
                commit_deployment,
            });
        }
        return Err(ProposalReader::invalid(
            "legacy proposal attachment missing schema extension",
        ));
    }

    let ext_magic = r.slice(PROPOSAL_EXT_MAGIC.len())?;
    if ext_magic != PROPOSAL_EXT_MAGIC {
        return Err(ProposalReader::invalid(
            "unknown proposal attachment extension",
        ));
    }
    let schema_count = r.u32_usize()?;
    if schema_count > r.remaining() / 36 {
        return Err(ProposalReader::invalid("invalid schema count in proposal"));
    }
    let mut schemas: BTreeMap<SchemaFingerprint, Arc<nos_yang::context::YangContext>> =
        BTreeMap::new();
    for _ in 0..schema_count {
        let fp = SchemaFingerprint::from_bytes(r.bytes_32()?);
        let m_count = r.u32_usize()?;
        if m_count > r.remaining() / 10 {
            return Err(ProposalReader::invalid("invalid module count in proposal"));
        }
        let mut mods = Vec::with_capacity(m_count);
        for _ in 0..m_count {
            let name = r.text()?;
            let rev = if r.bool_flag()? {
                Some(r.text()?)
            } else {
                None
            };
            let implemented = r.bool_flag()?;
            let f_count = r.u32_usize()?;
            if f_count > r.remaining() / 4 {
                return Err(ProposalReader::invalid("invalid feature count in proposal"));
            }
            let mut feats = Vec::with_capacity(f_count);
            for _ in 0..f_count {
                feats.push(r.text()?);
            }
            let yang = r.text()?;
            mods.push(DecodedModuleSpec {
                name,
                revision: rev,
                implemented,
                features: feats,
                yang_text: yang,
            });
        }
        let compiled = rebuild_yang_context(&mods)?;
        schemas.insert(fp, compiled);
    }

    let mut modifications = BTreeMap::new();
    for (dev, kind, xml) in raw_mods {
        let fp = SchemaFingerprint::from_bytes(r.bytes_32()?);
        let schema = schemas
            .get(&fp)
            .cloned()
            .ok_or_else(|| ProposalReader::invalid("missing YANG schema for modification"))?;
        let target = if kind == 0 {
            let tree = decoder_xml(&schema, xml.as_bytes(), &DecodingOptions::default())
                .map_err(|_| ProposalReader::invalid("invalid Wanted XML in proposal"))?;
            ModificationTarget::Wanted(tree)
        } else {
            let edition = decoder_edition_xml(&schema, xml.as_bytes(), &DecodingOptions::default())
                .map_err(|_| ProposalReader::invalid("invalid Edition XML in proposal"))?;
            ModificationTarget::Edition(edition)
        };
        modifications.insert(dev, target);
    }

    let strategy = match r.u8()? {
        0 => None,
        1 => Some(WavesStrategy::Canary),
        2 => {
            let sz = usize::try_from(r.u64()?)
                .map_err(|_| ProposalReader::invalid("invalid wave size"))?;
            Some(WavesStrategy::FixedSize(sz))
        }
        3 => Some(WavesStrategy::Percentage(r.u8()?)),
        4 => {
            let g_count = r.u32_usize()?;
            if g_count > r.remaining() / 4 {
                return Err(ProposalReader::invalid("invalid wave group count"));
            }
            let mut groups = Vec::with_capacity(g_count);
            for _ in 0..g_count {
                let d_count = r.u32_usize()?;
                if d_count > r.remaining() / 4 {
                    return Err(ProposalReader::invalid("invalid wave group device count"));
                }
                let mut g = Vec::with_capacity(d_count);
                for _ in 0..d_count {
                    let dev = DeviceId::new(&r.text()?)
                        .map_err(|_| ProposalReader::invalid("invalid wave group device"))?;
                    g.push(dev);
                }
                groups.push(g);
            }
            Some(WavesStrategy::Groups(groups))
        }
        _ => return Err(ProposalReader::invalid("unknown wave strategy tag")),
    };

    let provider = MapSchemasProvider(schemas.clone());
    let plan = if let Some(header) = raw_plan {
        let mut devices = Vec::with_capacity(header.devices.len());
        for (dev, load, desired_xml) in header.devices {
            let fp_schema = SchemaFingerprint::from_bytes(r.bytes_32()?);
            let schema = schemas
                .get(&fp_schema)
                .cloned()
                .ok_or_else(|| ProposalReader::invalid("missing YANG schema for plan device"))?;
            let dev_plan_id = crate::tracked::IdTransaction::from_value(r.u64()?);
            let version_base = CommitNumber(r.u64()?);
            let target = decode_datastore_tag(r.u8()?)?;
            let default_operation = match r.u8()? {
                0 => nos_data::merge::DefaultOperation::Merge,
                1 => nos_data::merge::DefaultOperation::Replacement,
                2 => nos_data::merge::DefaultOperation::NoneEntry,
                _ => return Err(ProposalReader::invalid("unknown default operation")),
            };
            let defaults_mode = match r.u8()? {
                0 => nos_data::defaults::DefaultMode::Reduce,
                1 => nos_data::defaults::DefaultMode::Explicit,
                2 => nos_data::defaults::DefaultMode::ReportAll,
                3 => nos_data::defaults::DefaultMode::ReportAllBrands,
                _ => return Err(ProposalReader::invalid("unknown defaults mode")),
            };
            let dev_fp = PlanFingerprint::from_bytes(r.bytes_32()?);
            let step_count = r.u32_usize()?;
            if step_count > r.remaining() {
                return Err(ProposalReader::invalid("invalid plan step count"));
            }
            let mut steps = Vec::with_capacity(step_count);
            for _ in 0..step_count {
                use crate::plan::PlanStep as PS;
                let step = match r.u8()? {
                    1 => PS::LockAction(decode_datastore_tag(r.u8()?)?),
                    2 => PS::CheckSync,
                    3 => PS::Edit(decode_datastore_tag(r.u8()?)?),
                    4 => PS::Validate(decode_datastore_tag(r.u8()?)?),
                    5 => PS::ValidateCandidate,
                    6 => PS::Unlock(decode_datastore_tag(r.u8()?)?),
                    _ => return Err(ProposalReader::invalid("unknown plan step tag")),
                };
                steps.push(step);
            }
            let rev_xml = r.text()?;
            let revision_sent =
                decoder_edition_xml(&schema, rev_xml.as_bytes(), &DecodingOptions::default())
                    .map_err(|_| ProposalReader::invalid("invalid revision_sent XML"))?;
            let diff_bytes = r.field()?;
            let decoded_entry = decode_entry(diff_bytes, &provider)
                .map_err(|_| ProposalReader::invalid("corrupted plan difference"))?;
            let difference = match decoded_entry.commit.changes.into_iter().next() {
                Some(RecordedChange::Config { difference, .. }) => difference,
                _ => return Err(ProposalReader::invalid("missing plan difference change")),
            };
            let desired = decoder_xml(&schema, desired_xml.as_bytes(), &DecodingOptions::default())
                .map_err(|_| ProposalReader::invalid("invalid desired XML in plan"))?;
            let mode = match r.u8()? {
                0 => crate::transaction::ModeProtection::ConfirmedCandidate { with_persist: true },
                1 => crate::transaction::ModeProtection::ConfirmedCandidate {
                    with_persist: false,
                },
                2 => crate::transaction::ModeProtection::CandidateSimple,
                3 => crate::transaction::ModeProtection::RunningOnly,
                _ => return Err(ProposalReader::invalid("unknown protection mode")),
            };
            let mut seq_lists = [Vec::new(), Vec::new(), Vec::new()];
            for slot in &mut seq_lists {
                let cnt = r.u32_usize()?;
                if cnt > r.remaining() {
                    return Err(ProposalReader::invalid("invalid sequence step count"));
                }
                let mut list = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    list.push(decode_txn_step(&mut r)?);
                }
                *slot = list;
            }
            let [preparation, decision, end] = seq_lists;
            devices.push(crate::transaction::DevicePlan {
                plan: crate::plan::Plan {
                    id: dev_plan_id,
                    device: dev.clone(),
                    version_base,
                    target,
                    difference,
                    desired,
                    revision_sent,
                    load,
                    steps,
                    fingerprint: dev_fp,
                    default_operation,
                    fingerprint_schema: fp_schema,
                    defaults_mode,
                },
                sequence: crate::transaction::DeviceSequence {
                    device: dev,
                    mode,
                    preparation,
                    decision,
                    end,
                },
            });
        }
        let annex_count = r.u32_usize()?;
        if annex_count > r.remaining() / 5 {
            return Err(ProposalReader::invalid("invalid plan annex count"));
        }
        let mut annexes = BTreeMap::new();
        for _ in 0..annex_count {
            let k = r.text()?;
            let v = if r.bool_flag()? {
                Some(r.field()?.to_vec())
            } else {
                None
            };
            annexes.insert(k, v);
        }
        Some(PlanTransaction {
            id: header.id,
            devices,
            fingerprint: header.fingerprint,
            confirmed: header.confirmed,
            token: header.token,
            decision_timeout: header.decision_timeout,
            annexes,
        })
    } else {
        None
    };

    if r.remaining() != 0 {
        return Err(ProposalReader::invalid(
            "trailing bytes in proposal attachment",
        ));
    }

    Ok(Proposal {
        id,
        title,
        author,
        created_on,
        status,
        content: ProposalContent {
            modifications,
            strategy,
        },
        plan,
        fingerprint_content,
        verdicts,
        waivers,
        comments,
        notice,
        commit_deployment,
    })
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

    let mut event = AuditEvent::new(timestamp, actor.clone(), EventKind::Proposal);
    event.details.push(details.to_owned());
    let commit = NewCommit {
        author: actor.user.clone(),
        message: format!("proposal {}", proposal.id),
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
    cache_insert(&workflow.store, proposal.clone())?;
    Ok(proposal)
}

fn load_proposal(
    workflow: &WorkflowProposal,
    id: ProposalIdentifier,
) -> Result<Proposal, ProposalError> {
    if let Some(value) = cache_get(&workflow.store, id)? {
        return Ok(value);
    }
    let present = workflow
        .store
        .read_annex(&annex_key(id))
        .map_err(storage_error)?;
    let Some(bytes) = present else {
        return Err(ProposalError::Absent { id: id.to_string() });
    };
    let decoded = decode_proposal(&bytes)?;
    cache_insert(&workflow.store, decoded.clone())?;
    Ok(decoded)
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
                reason: "the context does not provide a health controller".to_owned(),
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
        (crate::rules::DeploymentMode::CommitDirect, BTreeMap::new())
    };
    for device in &plan.devices {
        devices.entry(device.plan.device.clone()).or_default();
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

fn pattern_has_unbound_variable(
    pattern_text: &str,
    variables: &BTreeMap<String, Vec<String>>,
) -> bool {
    let bytes = pattern_text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric()
                    || bytes[end] == b'_'
                    || bytes[end] == b'-'
                    || bytes[end] == b'.')
            {
                end += 1;
            }
            if end > start {
                let name = &pattern_text[start..end];
                if !variables.get(name).is_some_and(|vals| !vals.is_empty()) {
                    return true;
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

fn creation_contains_protected_path(
    plan: &PlanTransaction,
    violation: &crate::rules::Violation,
    pattern: &crate::rules::PathPattern,
    variables: &BTreeMap<String, Vec<String>>,
) -> bool {
    if pattern_has_unbound_variable(pattern.text(), variables) {
        return true;
    }
    let Some(pe) = violation.device.as_ref().and_then(|id| plan.plan_of(id)) else {
        return true;
    };
    let Some(change) = violation
        .line_index
        .and_then(|index_value| pe.plan.difference.changes().get(index_value))
    else {
        return true;
    };
    if !matches!(change.kind, nos_data::diff::ChangeKind::Created { .. }) {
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

fn waiver_matches_plan(
    waiver: &Waiver,
    plan: &PlanTransaction,
    accepted_plan_fp: Option<PlanFingerprint>,
    accepted_content_fp: Option<PlanFingerprint>,
) -> bool {
    let current_content = fingerprint_content(plan);
    if waiver.fingerprint_plan == plan.fingerprint || waiver.fingerprint_plan == current_content {
        return true;
    }
    if accepted_content_fp == Some(current_content)
        && accepted_plan_fp.is_some_and(|prev_fp| waiver.fingerprint_plan == prev_fp)
    {
        return true;
    }
    false
}

struct VerdictEvalParams<'a> {
    plan: &'a PlanTransaction,
    actor: &'a ActorIdentity,
    waivers: &'a [Waiver],
    wave_strategy: bool,
    accepted_plan_fp: Option<PlanFingerprint>,
    accepted_content_fp: Option<PlanFingerprint>,
}

fn evaluate_verdicts<C: Connector>(
    workflow: &WorkflowProposal,
    ctx: &TransactionContext<'_, C>,
    params: VerdictEvalParams<'_>,
) -> Result<Vec<RuleVerdict>, ProposalError> {
    let VerdictEvalParams {
        plan,
        actor,
        waivers,
        wave_strategy,
        accepted_plan_fp,
        accepted_content_fp,
    } = params;
    let context = rules_context(workflow, ctx, plan, actor, wave_strategy);
    let mut effective_vars_by_device = BTreeMap::new();
    for (id, dev_ctx) in &context.devices {
        effective_vars_by_device.insert(
            id.clone(),
            workflow
                .rules
                .effective_device_variables(dev_ctx)
                .map_err(ProposalError::Rules)?,
        );
    }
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
                    .and_then(|id| effective_vars_by_device.get(id))
                    .unwrap_or(&empty_variables);
                creation_contains_protected_path(plan, violation, pattern, variables)
            });
            if verdict.violations.is_empty() {
                verdict.issue = crate::rules::Issue::Authorized;
                verdict.waiver = None;
            }
        }
    }
    for waiver in waivers {
        let mut adapted_waiver = waiver.clone();
        if waiver_matches_plan(waiver, plan, accepted_plan_fp, accepted_content_fp) {
            adapted_waiver.fingerprint_plan = plan.fingerprint;
        }
        let waiver_context = rules_context(workflow, ctx, plan, &waiver.actor, wave_strategy);
        let checks = workflow
            .rules
            .evaluate_with_waivers(plan, &waiver_context, std::slice::from_ref(&adapted_waiver))
            .map_err(ProposalError::Rules)?;
        if let Some(mut verdict) = checks
            .into_iter()
            .find(|verdict| verdict.rule == waiver.rule)
            && let Some(target) = verdicts
                .iter_mut()
                .find(|verdict| verdict.rule == waiver.rule)
            && verdict.issue != crate::rules::Issue::Blocked
        {
            verdict.waiver = Some(waiver.clone());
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
    accepted_content_fp: Option<PlanFingerprint>,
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
        let matches_fp = waiver.fingerprint_plan == plan.fingerprint
            || accepted_content_fp.is_some_and(|fc| waiver.fingerprint_plan == fc);
        if !matches_fp {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver {
                    rule: waiver.rule.clone(),
                    reason: "plan fingerprint different".to_owned(),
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
                    reason: "plan author different".to_owned(),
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

/// NACM right required to approve a proposal.
pub const PERMISSION_VALIDATION: &str = "nos:valider-proposition";
/// Prefix of the proposal attachments.
pub const PROPOSAL_ANNEX_PREFIX: &str = "propositions/";
/// Domain label of the content fingerprint.
pub const CONTENT_LABEL: &str = "nos-proposition-v1";
/// Maximum size of a title (bytes).
pub const TITLE_MAX: usize = 256;
/// Maximum size of a comment (bytes).
pub const COMMENT_MAX: usize = 16 * 1024;
/// Maximum number of comments per proposal.
pub const COMMENTS_MAX: usize = 10_000;
/// Maximum number of proposals returned per page.
pub const PROPOSALS_PAGE_MAX: usize = 1000;
/// Maximum number of deployment attempts when the database changes between recomputation and locks.
pub const DEPLOYMENT_ATTEMPTS: usize = 3;

/// Identifier: `p-` followed by 16 lowercase hexadecimal digits.
///
/// ```
/// use nos_txn::proposals::ProposalIdentifier;
/// let id = ProposalIdentifier::from_value(255);
/// assert_eq!(id.to_string(), "p-00000000000000ff");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProposalIdentifier(u64);

impl ProposalIdentifier {
    /// Identifier from its value (review, tests).
    pub fn from_value(value: u64) -> ProposalIdentifier {
        ProposalIdentifier(value)
    }

    /// New identifier (same source as `IdTransaction::new`).
    pub fn new() -> ProposalIdentifier {
        ProposalIdentifier(crate::tracked::IdTransaction::new().value())
    }

    /// The value.
    pub fn value(&self) -> u64 {
        self.0
    }
}

impl Default for ProposalIdentifier {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for ProposalIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "p-{:016x}", self.0)
    }
}

impl FromStr for ProposalIdentifier {
    type Err = ProposalError;

    /// Strict: `p-` then exactly 16 lowercase hexadecimal digits.
    fn from_str(text: &str) -> Result<ProposalIdentifier, ProposalError> {
        let invalid = || ProposalError::InvalidPlan {
            reason: "invalid proposal identifier".to_owned(),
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

/// State of a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProposalStatus {
    /// Created, plan not yet computed.
    Draft,
    /// Plan computed.
    ComputedPlan,
    /// Under review (commented or submitted).
    InReview,
    /// Approved by an authorized validator other than the author.
    Approved,
    /// Rejected (final).
    RejectedProposal,
    /// Deployment in progress.
    InDeployment,
    /// Deployed (final).
    Deployed,
    /// Deployment failed (final).
    Unsuccessful,
    /// Plan changed since approval (final).
    Stale,
}

impl ProposalStatus {
    /// `true` for `RejectedProposal`, `Deployed`, `Unsuccessful`, `Stale`.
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

/// What the author proposes.
#[derive(Clone)]
pub struct ProposalContent {
    /// Changes per device (non-empty).
    pub modifications: BTreeMap<DeviceId, ModificationTarget>,
    /// Wave-based deployment (`None`: direct commit).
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

/// Line targeted by a comment.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LineRef {
    /// Device.
    pub device: DeviceId,
    /// Index of the plan line (change of the diff).
    pub index_value: usize,
}

/// A review comment.
#[derive(Clone, PartialEq, Eq)]
pub struct PlanComment {
    /// Author.
    pub author: ActorIdentity,
    /// When.
    pub timestamp: Timestamp,
    /// Targeted line (`None`: the whole proposal).
    pub line: Option<LineRef>,
    /// True if a recomputation changed the fingerprint of the plan this line referred to.
    /// General comments (`line == None`) do not become stale.
    pub obsolete: bool,
    /// Text masked with the same rules as the audit before persistence, audit or return.
    /// Plain text is never kept.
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

/// A decision (approval or rejection).
#[derive(Clone, PartialEq, Eq)]
pub struct Notice {
    /// Who.
    pub actor: ActorIdentity,
    /// When.
    pub timestamp: Timestamp,
    /// `true`: approval; `false`: rejection.
    pub approved: bool,
    /// Reason (mandatory for a rejection).
    pub pattern: Option<String>,
    /// Approved content fingerprint.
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

/// A proposal. `Debug`: sizes and identifiers only.
#[derive(Clone)]
pub struct Proposal {
    /// Identifier.
    pub id: ProposalIdentifier,
    /// Title.
    pub title: String,
    /// Author.
    pub author: ActorIdentity,
    /// Creation.
    pub created_on: Timestamp,
    /// State.
    pub status: ProposalStatus,
    /// Content.
    pub content: ProposalContent,
    /// Computed plan (absent in `Draft`).
    pub plan: Option<PlanTransaction>,
    /// Content fingerprint of the computed plan.
    pub fingerprint_content: Option<PlanFingerprint>,
    /// Rule verdicts on the computed plan.
    pub verdicts: Vec<RuleVerdict>,
    /// Attached waivers.
    pub waivers: Vec<Waiver>,
    /// Comments, in order.
    pub comments: Vec<PlanComment>,
    /// Notices, in order.
    pub notice: Vec<Notice>,
    /// Commit of the deployment store, if one took place.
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

/// Report of a proposal deployment.
#[derive(Debug, Clone)]
pub enum DeploymentReport {
    /// Direct commit: number of the final store commit (`None`: nothing to do).
    Direct {
        /// Commit final.
        commit: Option<CommitNumber>,
    },
    /// By waves.
    Waves(WavesReport),
}

/// Content fingerprint: SHA-256 of [`CONTENT_LABEL`] then, per device sorted, `lp(nom)
/// | lp(charge) | lp(cible) | lp(operation_defaut) | empreinte_schema |
/// lp(mode_defauts)`. Does not cover `version_base` nor identifiers. Pure.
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

/// The proposal manager. Proposals are `proposals/<id>` attachments of the
/// store; each transition is audited in the same commit.
pub struct WorkflowProposal {
    /// Store.
    pub store: Arc<Store>,
    /// Audit log (mandatory: fail closed).
    pub audit: Arc<AuditLog>,
    /// Rules.
    pub rules: Arc<RuleSet>,
    /// Permissions.
    pub permissions: Arc<dyn PermissionControl>,
}

impl fmt::Debug for WorkflowProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkflowProposition")
            .finish_non_exhaustive()
    }
}

impl WorkflowProposal {
    /// Creates a draft.
    ///
    /// # Errors
    ///
    /// `InvalidPlan` (empty content), `InvalidText` (title), `Audit`, `Storage`.
    pub fn create(
        &self,
        content: ProposalContent,
        author: ActorIdentity,
        title: &str,
        now: Timestamp,
    ) -> Result<Proposal, ProposalError> {
        if content.modifications.is_empty() {
            return Err(ProposalError::InvalidPlan {
                reason: "no device change".to_owned(),
            });
        }
        if title.is_empty() || title.len() > TITLE_MAX || title.chars().any(char::is_control) {
            return Err(ProposalError::InvalidText {
                field: "titre".to_owned(),
                reason: "1 to 256 bytes without a control character expected".to_owned(),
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
        record_proposal(self, proposal, &author, now, "creation")
    }

    /// Creates a draft from a local branch of the export repository. `.nos-export` is
    /// validated then ignored. Device files are decoded with their schema;
    /// service files are rejected with `ServiceNotTakenOver`, because `ProposalContent` does not represent them.
    ///
    /// # Errors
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
        let files = export.read_branch(branch).map_err(ProposalError::Git)?;
        for path in files.files.keys().chain(files.deleted_items.iter()) {
            if path.starts_with("services/") {
                return Err(ProposalError::ServiceNotTakenOver { path: path.clone() });
            }
            if !path.starts_with("equipements/") {
                return Err(ProposalError::FileOutOfTree { path: path.clone() });
            }
        }
        let mut modifications = BTreeMap::new();
        for (path, bytes) in &files.files {
            let name = device_file_name(path)?;
            let device = DeviceId::new(name)
                .map_err(|_| ProposalError::FileOutOfTree { path: path.clone() })?;
            let record = nos_devices::inventory::Inventory::on(&self.store)
                .obtain(&device)
                .map_err(|error| {
                    ProposalError::Application(Box::new(crate::errors::TxnError::Device(Box::new(
                        error,
                    ))))
                })?
                .ok_or_else(|| ProposalError::InvalidPlan {
                    reason: format!("device {name} missing from the inventory"),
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
                reason: format!("invalid XML configuration for {name}"),
            })?;
            modifications.insert(device, ModificationTarget::Wanted(tree));
        }
        for path in &files.deleted_items {
            let name = device_file_name(path)?;
            let device = DeviceId::new(name)
                .map_err(|_| ProposalError::FileOutOfTree { path: path.clone() })?;
            let record = nos_devices::inventory::Inventory::on(&self.store)
                .obtain(&device)
                .map_err(|error| {
                    ProposalError::Application(Box::new(crate::errors::TxnError::Device(Box::new(
                        error,
                    ))))
                })?
                .ok_or_else(|| ProposalError::InvalidPlan {
                    reason: format!("device {name} missing from the inventory"),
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
                reason: "no decodable device change".to_owned(),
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

    /// Reads a proposal.
    ///
    /// # Errors
    ///
    /// `Absent`, `Storage`.
    pub fn read(&self, id: ProposalIdentifier) -> Result<Proposal, ProposalError> {
        load_proposal(self, id)
    }

    /// Page of proposals sorted by identifier, filtered by state. `after`
    /// is an exclusive cursor; `limit` is between 1 and [`PROPOSALS_PAGE_MAX`]. The cap is
    /// checked before reservation or construction of the result.
    ///
    /// # Errors
    ///
    /// `Storage`, `LimitExceeded` if the limit is out of bounds.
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
        let mut ids = std::collections::BTreeSet::new();
        for id in cache_ids(&self.store)? {
            if after.is_none_or(|cursor| id > cursor) {
                ids.insert(id);
            }
        }
        let annex_keys = self
            .store
            .annex_keys(PROPOSAL_ANNEX_PREFIX)
            .map_err(storage_error)?;
        for key in annex_keys {
            if let Some(suffix) = key.strip_prefix(PROPOSAL_ANNEX_PREFIX)
                && let Ok(id) = suffix.parse::<ProposalIdentifier>()
                && after.is_none_or(|cursor| id > cursor)
            {
                ids.insert(id);
            }
        }
        let mut page = Vec::with_capacity(limit.min(ids.len()));
        for id in ids {
            if page.len() == limit {
                break;
            }
            let proposal = load_proposal(self, id)?;
            if proposal.status == status.unwrap_or(proposal.status) {
                page.push(proposal);
            }
        }
        Ok(page)
    }

    /// Computes (or recomputes) the plan without connection, its content fingerprint and the verdicts.
    ///
    /// # Errors
    ///
    /// `InvalidState`, `Application` (planning refused), `Rules`, `Audit`, `Storage`.
    pub fn compute_plan<C: Connector>(
        &self,
        ctx: &TransactionContext<'_, C>,
        id: ProposalIdentifier,
        actor: ActorIdentity,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if !matches!(
            p.status,
            ProposalStatus::Draft | ProposalStatus::ComputedPlan | ProposalStatus::InReview
        ) {
            return Err(invalid_state("draft, computed-plan or in-review", p.status));
        }
        let mut transaction = crate::transaction::Transaction::new_value();
        for (eq, target) in &p.content.modifications {
            transaction
                .modify(eq.clone(), target.clone())
                .map_err(|e| ProposalError::Application(Box::new(e)))?;
        }
        let options = crate::transaction::OptionsTransaction::new_items(&actor.user, &p.title);
        let plan = transaction
            .schedule(ctx, &options)
            .map_err(|e| ProposalError::Application(Box::new(e)))?;
        let fingerprint = fingerprint_content(&plan);
        let previous_plan_fp = p.plan.as_ref().map(|prev| prev.fingerprint);
        let verdicts = evaluate_verdicts(
            self,
            ctx,
            VerdictEvalParams {
                plan: &plan,
                actor: &p.author,
                waivers: &p.waivers,
                wave_strategy: p.content.strategy.is_some(),
                accepted_plan_fp: previous_plan_fp,
                accepted_content_fp: p.fingerprint_content,
            },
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
        record_proposal(self, p, &actor, ctx.clock.now(), "computed-plan")
    }

    /// Reviews (`ComputedPlan` → `InReview`).
    ///
    /// # Errors
    ///
    /// `Absent`, `InvalidState`, `Audit`, `Storage`.
    pub fn submit(
        &self,
        id: ProposalIdentifier,
        actor: ActorIdentity,
    ) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if p.status != ProposalStatus::ComputedPlan {
            return Err(invalid_state("computed-plan", p.status));
        }
        p.status = ProposalStatus::InReview;
        let timestamp = p.created_on;
        record_proposal(self, p, &actor, timestamp, "soumission")
    }

    /// Adds a comment (on the proposal or on a plan line);
    /// `ComputedPlan` → `InReview`. After bounds validation, first masks the
    /// text with [`nos_store::audit::mask_text`] and the rules of `self.audit.config().masking`. Only the masked
    /// text is persisted, audited and returned.
    ///
    /// # Errors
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
            return Err(invalid_state("computed-plan or in-review", p.status));
        }
        if text.is_empty()
            || text.len() > COMMENT_MAX
            || text.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(ProposalError::InvalidText {
                field: "commentaire".to_owned(),
                reason: "empty text, too long or control character".to_owned(),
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
                reason: "the masked text exceeds the limit".to_owned(),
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

    /// Attaches a waiver (verified by the rules engine).
    ///
    /// # Errors
    ///
    /// `Absent`, `InvalidState`, `Rules`, `Audit`, `Storage`.
    pub fn waive(&self, id: ProposalIdentifier, waiver: Waiver) -> Result<Proposal, ProposalError> {
        let mut p = self.read(id)?;
        if !matches!(
            p.status,
            ProposalStatus::ComputedPlan | ProposalStatus::InReview
        ) {
            return Err(invalid_state("computed-plan or in-review", p.status));
        }
        if waiver.actor.user == p.author.user || waiver.actor.user == waiver.author_plan.user {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::ForbiddenWaiverPlanAuthor,
            ));
        }
        if waiver.author_plan.user != p.author.user {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver {
                    rule: waiver.rule,
                    reason: "plan author different".to_owned(),
                },
            ));
        }
        if !self.rules.rules.iter().any(|r| r.name == waiver.rule) {
            return Err(ProposalError::Rules(
                crate::errors::RuleError::UnknownRule { rule: waiver.rule },
            ));
        }
        if let Some(plan) = &p.plan {
            let content_fp = p
                .fingerprint_content
                .unwrap_or_else(|| fingerprint_content(plan));
            if waiver.fingerprint_plan != plan.fingerprint && waiver.fingerprint_plan != content_fp
            {
                return Err(ProposalError::Rules(
                    crate::errors::RuleError::InvalidWaiver {
                        rule: waiver.rule,
                        reason: "plan fingerprint different".to_owned(),
                    },
                ));
            }
        }
        p.waivers.push(waiver.clone());
        record_proposal(self, p.clone(), &waiver.actor, waiver.timestamp, "waiver")
    }

    /// Approves the plan whose reviewer saw `fingerprint_view`: state `ComputedPlan` or `InReview`,
    /// fingerprint equal to the current fingerprint (`DifferentViewFingerprint` otherwise), validator ≠ author,
    /// permission [`PERMISSION_VALIDATION`], no un-waived `Blocked`.
    ///
    /// # Errors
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
            .ok_or_else(|| invalid_state("computed plan", p.status))?;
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
            return Err(invalid_state("computed-plan or in-review", p.status));
        }
        if validator.user == p.author.user {
            return Err(ProposalError::SelfApprovalForbidden);
        }
        if !self
            .permissions
            .authorized(&validator, PERMISSION_VALIDATION)
        {
            return Err(ProposalError::InsufficientPermissions {
                user: validator.user.clone(),
                permission: PERMISSION_VALIDATION.to_owned(),
            });
        }
        let plan = p
            .plan
            .as_ref()
            .ok_or_else(|| invalid_state("computed plan", p.status))?;
        let verdicts = verdicts_for_approval(
            self,
            plan,
            &p.verdicts,
            &p.waivers,
            &p.author,
            p.fingerprint_content,
        )?;
        let blocked_ones = crate::rules::blocking_rules(&verdicts);
        if !blocked_ones.is_empty() {
            return Err(ProposalError::BlockedByRule {
                rules: blocked_ones,
            });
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

    /// Rejects with a non-empty reason.
    ///
    /// # Errors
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
            return Err(invalid_state("computed-plan or in-review", p.status));
        }
        if pattern.trim().is_empty()
            || pattern.len() > COMMENT_MAX
            || pattern.chars().any(char::is_control)
        {
            return Err(ProposalError::InvalidText {
                field: "motif".to_owned(),
                reason: "non-empty reason without control character expected".to_owned(),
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

    /// Deploys an approved proposal: recomputation under locks, content
    /// fingerprint comparison (different: `Stale`, `PlanChange`, nothing is sent), then
    /// application of the recomputed plan, direct or by waves.
    ///
    /// # Errors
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
            .ok_or_else(|| invalid_state("approved plan fingerprint", p.status))?;
        verify_health_check(p.content.strategy.is_some())?;
        let approved_plan_fp = p.plan.as_ref().map(|prev| prev.fingerprint);
        let lock_ids: std::collections::BTreeSet<DeviceId> =
            p.content.modifications.keys().cloned().collect();
        let mut outcome_opt = None;
        for attempt in 0..DEPLOYMENT_ATTEMPTS {
            let mut transaction = crate::transaction::Transaction::new_value();
            for (device, target) in &p.content.modifications {
                transaction
                    .modify(device.clone(), target.clone())
                    .map_err(|error| ProposalError::Application(Box::new(error)))?;
            }
            let schedule_options =
                crate::transaction::OptionsTransaction::new_items(&actor.user, &p.title);
            let plan = {
                let _lock_guard = ctx
                    .locks
                    .acquire(
                        &lock_ids,
                        crate::tracked::IdTransaction::new(),
                        ctx.settings.lock_timeout,
                    )
                    .await
                    .map_err(|error| ProposalError::Application(Box::new(error)))?;
                transaction
                    .schedule(ctx, &schedule_options)
                    .map_err(|error| ProposalError::Application(Box::new(error)))?
            };
            let recalculated = fingerprint_content(&plan);
            if recalculated != approved_one {
                p.status = ProposalStatus::Stale;
                record_proposal(self, p, &actor, ctx.clock.now(), "staleness")?;
                return Err(ProposalError::PlanChange {
                    approved_one,
                    recalculated,
                });
            }
            p.verdicts = evaluate_verdicts(
                self,
                ctx,
                VerdictEvalParams {
                    plan: &plan,
                    actor: &actor,
                    waivers: &p.waivers,
                    wave_strategy: p.content.strategy.is_some(),
                    accepted_plan_fp: approved_plan_fp,
                    accepted_content_fp: Some(approved_one),
                },
            )?;
            let blocked_ones = crate::rules::blocking_rules(&p.verdicts);
            if !blocked_ones.is_empty() {
                if p.status != ProposalStatus::Approved {
                    p.status = ProposalStatus::Approved;
                    let _ = record_proposal(self, p, &actor, ctx.clock.now(), "deployment blocked");
                }
                return Err(ProposalError::BlockedByRule {
                    rules: blocked_ones,
                });
            }
            if p.status != ProposalStatus::InDeployment {
                p.status = ProposalStatus::InDeployment;
                p = record_proposal(self, p, &actor, ctx.clock.now(), "deployment start")?;
            }
            let apply_options = crate::transaction::OptionsTransaction {
                fingerprint_expected: Some(plan.fingerprint),
                ..crate::transaction::OptionsTransaction::new_items(&actor.user, &p.title)
            };
            match transaction.apply(ctx, &plan, &apply_options).await {
                Ok(r) => {
                    outcome_opt = Some(r);
                    break;
                }
                Err(
                    crate::errors::TxnError::TransactionConflict { .. }
                    | crate::errors::TxnError::ExpiredPlan { .. },
                ) => {
                    if attempt + 1 >= DEPLOYMENT_ATTEMPTS {
                        p.status = ProposalStatus::Approved;
                        record_proposal(
                            self,
                            p,
                            &actor,
                            ctx.clock.now(),
                            "deployment concurrency retry limit reached",
                        )?;
                        return Err(ProposalError::Concurrency);
                    }
                }
                Err(error) => {
                    p.status = ProposalStatus::Unsuccessful;
                    record_proposal(self, p, &actor, ctx.clock.now(), "deployment failure")?;
                    return Err(ProposalError::Application(Box::new(error)));
                }
            }
        }
        let Some(outcome) = outcome_opt else {
            p.status = ProposalStatus::Approved;
            record_proposal(
                self,
                p,
                &actor,
                ctx.clock.now(),
                "deployment concurrency retry limit reached",
            )?;
            return Err(ProposalError::Concurrency);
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
                    "deferred confirmation not supported",
                )?;
                return Err(ProposalError::Application(Box::new(
                    crate::errors::TxnError::EmptyTransaction,
                )));
            }
        };
        p.status = ProposalStatus::Deployed;
        p.commit_deployment = commit;
        record_proposal(self, p, &actor, ctx.clock.now(), "deployment completed")?;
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
            author: identity_test("author-test")?,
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
        assert!(cache_insert(&workflow.store, proposal).is_ok());
    }

    fn remove_test(workflow: &WorkflowProposal, id: ProposalIdentifier) {
        assert!(cache_remove(&workflow.store, id).is_ok());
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
        assert!("P-000000000000002a".parse::<ProposalIdentifier>().is_err());
        assert!("p-000000000000002A".parse::<ProposalIdentifier>().is_err());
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
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError> {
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
        assert!(workflow.is_some(), "the test store must open");
        let Some(workflow) = workflow else { return };
        let outcome = workflow.create_from_branch(
            &export,
            "branch-missing",
            &AbsentProvider,
            identity_test("author-git").expect("valid identity"),
            "import missing",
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
        let author = ActorIdentity::new_value("author-test", nos_store::audit::EntryListener::Cli);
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
            title: "persistent title".to_owned(),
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
                    explanation: "reason without value".to_owned(),
                }],
                waiver: None,
            }],
            waivers: vec![Waiver {
                rule: "regle-test".to_owned(),
                actor: waiver_grantor,
                author_plan: author.clone(),
                justification: "test reason".to_owned(),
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
                pattern: Some("rejection reason".to_owned()),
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
            "persistent title",
            "regle-test",
            "reason without value",
            "test reason",
            "secret: ***",
            "rejection reason",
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
        assert!(workflow.is_some(), "the test store must open");
        let Some(workflow) = workflow else {
            return;
        };
        let draft = proposal_test(10, ProposalStatus::Draft);
        assert!(draft.is_some(), "the test identity must be valid");
        let Some(draft) = draft else {
            return;
        };
        let review = proposal_test(11, ProposalStatus::InReview);
        assert!(review.is_some(), "the test identity must be valid");
        let Some(review) = review else {
            return;
        };
        let second_draft = proposal_test(12, ProposalStatus::Draft);
        assert!(second_draft.is_some(), "the test identity must be valid");
        let Some(second_draft) = second_draft else {
            return;
        };
        insert_test(&workflow, draft);
        insert_test(&workflow, review);
        insert_test(&workflow, second_draft);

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
        for id in [10, 11, 12] {
            remove_test(&workflow, ProposalIdentifier::from_value(id));
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn annex_persistent_is_distinct_from_absent_proposal() {
        let workflow = workflow_test();
        assert!(workflow.is_some(), "the test store must open");
        let Some(workflow) = workflow else {
            return;
        };
        let proposal = proposal_test(30, ProposalStatus::Draft);
        assert!(proposal.is_some(), "the test identity must be valid");
        let Some(proposal) = proposal else {
            return;
        };
        let id = proposal.id;
        let author = proposal.author.clone();
        let stored = record_proposal(&workflow, proposal, &author, Timestamp(30), "test creation");
        assert!(stored.is_ok());
        remove_test(&workflow, id);

        let outcome = workflow.read(id);
        assert!(matches!(
            outcome,
            Ok(ref reread) if reread.id == id && reread.title == "proposition-30"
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
            message: "invalid test attachment".to_owned(),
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
            Err(ProposalError::InvalidPlan { ref reason }) if reason.contains("corrupted")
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
            justification: "reason".to_owned(),
            fingerprint_plan: fingerprint,
            timestamp: Timestamp(9),
        };
        let device = DeviceId::new("routeur-encode");
        assert!(device.is_ok());
        let Ok(device) = device else { return };
        let proposal = Proposal {
            id: ProposalIdentifier::from_value(31_003),
            title: "encoding options".to_owned(),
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
                    explanation: "masked value".to_owned(),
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
                text: "comment".to_owned(),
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
                description: "test rule".to_owned(),
                severity: crate::rules::SeverityLevel::Blocked,
                kind: "touch".to_owned(),
                pattern: Some("/x:test".to_owned()),
                operations: vec!["create".to_owned()],
                values: Vec::new(),
                threshold: None,
                permission_exemption: None,
                permission_waiver: Some("droit-test".to_owned()),
            }])
            .expect("valid rule"),
        );
        let author = identity_test("auteur-derogation").expect("valid author");
        let other = identity_test("autre-derogation").expect("valid actor");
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
            justification: "valid reason".to_owned(),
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
                &author,
                None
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
                &author,
                None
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
                &author,
                None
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
                &author,
                None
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
                &author,
                None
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
            None,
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
        let author = identity_test("author-test");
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
            workflow.create(empty.clone(), author.clone(), "title", Timestamp(1)),
            Err(ProposalError::InvalidPlan { .. })
        ));
        for title in ["", "title\nforbidden"] {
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
            workflow.reject(id, reader.clone(), "reason"),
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
            workflow.add_comment(other_id, reader.clone(), None, "x".repeat(COMMENT_MAX + 1)),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.reject(other_id, reader.clone(), " \t"),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.reject(other_id, reader.clone(), "reason\nforbidden"),
            Err(ProposalError::InvalidText { .. })
        ));
        assert!(matches!(
            workflow.add_comment(
                other_id,
                reader.clone(),
                Some(LineRef {
                    device: DeviceId::new("routeur-test").expect("valid id"),
                    index_value: 0,
                }),
                "comment".to_owned()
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
        let author = identity_test("author-test");
        assert!(actor.is_some() && author.is_some());
        let (Some(actor), Some(author)) = (actor, author) else {
            return;
        };
        let waiver = Waiver {
            rule: "regle-test".to_owned(),
            actor: actor.clone(),
            author_plan: author,
            justification: "reason".to_owned(),
            fingerprint_plan: PlanFingerprint::from_bytes([0; 32]),
            timestamp: Timestamp(43),
        };
        assert!(matches!(
            workflow.waive(id, waiver),
            Err(ProposalError::InvalidState { .. })
        ));
        assert!(matches!(
            workflow.add_comment(id, actor, None, "text".to_owned()),
            Err(ProposalError::InvalidState { .. })
        ));
        remove_test(&workflow, id);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn identity_encodes_address_and_session_and_bounded_add_bytes() {
        let identity =
            ActorIdentity::new_value("author-test", nos_store::audit::EntryListener::Cli)
                .map(|a| {
                    a.with_address(Some("192.0.2.1".parse().expect("valid address")))
                        .with_session("session-test")
                        .expect("valid session")
                })
                .expect("valid identity");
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
            reason: "test entry".to_owned(),
        });
        assert!(matches!(audit, ProposalError::Audit(_)));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn validation_helpers_return_expected_errors() {
        let id = ProposalIdentifier::from_value(99);
        assert_eq!(annex_key(id), "propositions/p-0000000000000063");
        let state = invalid_state("computed plan", ProposalStatus::Draft);
        assert!(
            matches!(state, ProposalError::InvalidState { ref expected, ref current }
            if expected == "computed plan" && current == "brouillon")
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
        use crate::locks::LockManager;
        use crate::transaction::{Clock, DeviceProvider, TransactionContext};
        use nos_connect::netconf_client::Capabilities;
        use nos_connect::profile::DeviceProfile;
        use nos_data::diff::diff;
        use nos_data::path::DataPath;
        use nos_data::tree::DataTree;
        use nos_devices::inventory::{CredentialsSource, Device, Inventory};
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
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError> {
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
            ).expect("valid YANG module")
            .compile().expect("compilable schema");
        let schema = Arc::new(schema);
        let workflow = workflow_test();
        assert!(workflow.is_some());
        let Some(workflow) = workflow else { return };
        let device_id = DeviceId::new("routeur-cycle").expect("valid id");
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
        .expect("valid device")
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
                    message: "initialization".to_owned(),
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
        ).expect("valid profile");
        let capabilities = Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ])
        .expect("valid capabilities");
        let provider = TestProvider(
            Arc::clone(&schema),
            profile
                .effective_settings(&capabilities)
                .expect("valid settings"),
        );
        let connector = nos_connect::netconf_client::NetconfConnector::new();
        let locks = LockManager::new();
        let clock = TestClock;
        let ctx = TransactionContext::new(&workflow.store, &connector, &locks, &provider, &clock);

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
            identity_test("auteur-cycle").expect("valid author"),
            "cycle-test",
            Timestamp(1),
        );
        assert!(proposal.is_ok());
        let Ok(proposal) = proposal else { return };
        let computed = workflow.compute_plan(
            &ctx,
            proposal.id,
            identity_test("auteur-cycle").expect("valid author"),
        );
        assert!(computed.is_ok());
        let Ok(computed) = computed else { return };
        assert_eq!(computed.status, ProposalStatus::ComputedPlan);
        assert!(computed.fingerprint_content.is_some());
        let line_invalid = LineRef {
            device: DeviceId::new("routeur-cycle").expect("valid id"),
            index_value: usize::MAX,
        };
        assert!(matches!(
            workflow.add_comment(
                computed.id,
                identity_test("reviewer-cycle").expect("valid identity"),
                Some(line_invalid),
                "review".to_owned()
            ),
            Err(ProposalError::UnknownLine)
        ));
        assert!(
            workflow
                .add_comment(
                    computed.id,
                    identity_test("reviewer-cycle").expect("valid identity"),
                    None,
                    "general notice".to_owned()
                )
                .is_ok()
        );
        let review = workflow.submit(
            computed.id,
            identity_test("reviewer-cycle").expect("valid identity"),
        );
        assert!(matches!(review, Err(ProposalError::InvalidState { .. })));
        let fingerprint = computed.fingerprint_content.expect("fingerprint present");
        let approved_one = workflow.validate(
            computed.id,
            identity_test("reviewer-cycle").expect("valid identity"),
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
                identity_test("operator-cycle").expect("valid operator"),
            ),
        )
        .await;
        assert!(matches!(deployment, Ok(Err(ProposalError::Application(_)))));
        assert!(matches!(
            workflow.read(computed.id),
            Ok(Proposal {
                status: ProposalStatus::Unsuccessful,
                ..
            })
        ));
        let reject_approved = workflow.reject(
            computed.id,
            identity_test("reviewer-cycle").expect("valid identity"),
            "late rejection",
        );
        assert!(matches!(
            reject_approved,
            Err(ProposalError::InvalidState { .. })
        ));
        remove_test(&workflow, proposal.id);
    }

    #[test]
    fn evaluate_verdicts_preserves_management_violation_when_other_variables_exist() {
        use crate::locks::LockManager;
        use crate::rules::{
            DeploymentMode, DeviceContext, Issue, RuleContext, RuleDefinition, RuleRegistry,
            SeverityLevel,
        };
        use crate::transaction::{Clock, DeviceProvider, TransactionContext};
        use nos_connect::netconf_client::{Capabilities, NetconfConnector};
        use nos_connect::profile::DeviceProfile;
        use nos_data::diff::diff;
        use nos_data::path::DataPath;
        use nos_data::tree::DataTree;
        use nos_devices::inventory::{CredentialsSource, Device, Inventory};
        use nos_store::engine::{DeviceChange, NewCommit};

        struct TestClock;
        impl Clock for TestClock {
            fn now(&self) -> Timestamp {
                Timestamp(1_000)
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
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError> {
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

        let Ok(builder) = nos_yang::context::ContextBuilder::new().add_module_text(
            "module txn05 { yang-version 1.1; namespace \"urn:txn05\"; prefix t5; container system { list interface { key \"name\"; leaf name { type string; } leaf shutdown { type boolean; } } } }",
            nos_yang::context::FormatSource::Yang,
        ) else {
            panic!("valid YANG module");
        };
        let Ok(schema) = builder.compile() else {
            panic!("schema compiles");
        };
        let schema = Arc::new(schema);
        let Some(mut workflow) = workflow_test() else {
            panic!("workflow opens");
        };
        let Ok(rules) = RuleSet::compile(vec![RuleDefinition {
            name: "mgmt-protected".to_owned(),
            description: "protect management".to_owned(),
            severity: SeverityLevel::Blocked,
            kind: "touch".to_owned(),
            pattern: Some("/txn05:system/interface[name=$management]/**".to_owned()),
            operations: vec![
                "create".to_owned(),
                "modify".to_owned(),
                "delete".to_owned(),
            ],
            values: Vec::new(),
            threshold: None,
            permission_exemption: None,
            permission_waiver: None,
        }]) else {
            panic!("rule compiles");
        };
        workflow.rules = Arc::new(rules);

        let Ok(dev_id) = DeviceId::new("r-mgmt") else {
            panic!("valid device id");
        };
        let Ok(device) = Device::new(
            "r-mgmt",
            "127.0.0.1",
            "profil-t5",
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:t5",
        ) else {
            panic!("valid device");
        };
        let device = device.with_capabilities(vec![
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]);
        assert!(
            Inventory::on(&workflow.store)
                .add(device, &["profil-t5".to_owned()], "tester", Timestamp(1))
                .is_ok()
        );
        let empty = DataTree::new(Arc::clone(&schema));
        let Ok(empty_diff) = diff(&empty, &empty) else {
            panic!("empty diff");
        };
        assert!(
            workflow
                .store
                .validate_commit(NewCommit {
                    author: "tester".to_owned(),
                    message: "init".to_owned(),
                    timestamp: Timestamp(1),
                    changes: vec![DeviceChange::Config {
                        device: dev_id.clone(),
                        base: None,
                        difference: empty_diff,
                    }],
                })
                .is_ok()
        );
        let Ok(profile) = DeviceProfile::from_yaml(
            "name: profil-t5\nbrand: ex\nmodel: r\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"txn05\"]\ntarget_datastore: running\nread_filters:\n  - '<system xmlns=\"urn:test:txn05\"/>'\n",
        ) else {
            panic!("valid profile");
        };
        let Ok(caps) = Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]) else {
            panic!("valid caps");
        };
        let Ok(settings) = profile.effective_settings(&caps) else {
            panic!("valid settings");
        };
        let provider = TestProvider(Arc::clone(&schema), settings);
        let connector = NetconfConnector::new();
        let locks = LockManager::new();
        let clock = TestClock;
        let dev_ctx = DeviceContext {
            interfaces_management: vec!["mgmt0".to_owned()],
            variables: BTreeMap::from([("orchestrateur".to_owned(), vec!["nos".to_owned()])]),
            ..DeviceContext::default()
        };
        let rule_ctx = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(dev_id.clone(), dev_ctx)]),
        };
        let ctx = TransactionContext::new(&workflow.store, &connector, &locks, &provider, &clock)
            .with_audit(&workflow.audit)
            .with_rules(
                Arc::new(RuleRegistry::new((*workflow.rules).clone())),
                rule_ctx,
            );

        let mut desired = DataTree::new(Arc::clone(&schema));
        let Ok(p) = DataPath::parse("/txn05:system/interface[name='mgmt0']/shutdown") else {
            panic!("valid path");
        };
        assert!(desired.define_text(&p, "true").is_ok());
        let Some(author) = identity_test("author-t5") else {
            panic!("valid author");
        };
        let Ok(prop) = workflow.create(
            ProposalContent {
                modifications: BTreeMap::from([(dev_id, ModificationTarget::Wanted(desired))]),
                strategy: None,
            },
            author.clone(),
            "touch mgmt",
            Timestamp(2),
        ) else {
            panic!("proposal created");
        };
        let Ok(computed) = workflow.compute_plan(&ctx, prop.id, author) else {
            panic!("compute_plan succeeds");
        };
        assert_eq!(computed.verdicts.len(), 1);
        assert_eq!(computed.verdicts[0].issue, Issue::Blocked);

        //Also verify full disk persistence round-trip after cache clear (`TXN-12`):
        remove_test(&workflow, computed.id);
        let Ok(reloaded) = workflow.read(computed.id) else {
            panic!("computed proposal reloads from store annex");
        };
        assert_eq!(reloaded.status, ProposalStatus::ComputedPlan);
        assert_eq!(reloaded.fingerprint_content, computed.fingerprint_content);
        assert!(reloaded.plan.is_some());
        remove_test(&workflow, computed.id);
        let Ok(listed) = workflow.list_entries(Some(ProposalStatus::ComputedPlan), None, 10) else {
            panic!("list_entries reads persisted proposals");
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, computed.id);
    }

    // exigence: BRIEF-SIG-3, BRIEF-PRUD-2
    #[tokio::test]
    async fn full_lifecycle_submit_waive_validate_reject_stale_and_deploy_succeeds() {
        use crate::locks::LockManager;
        use crate::rules::{
            DeploymentMode, DeviceContext, RuleContext, RuleDefinition, RuleRegistry, SeverityLevel,
        };
        use crate::transaction::{Clock, DeviceProvider, TransactionContext};
        use nos_connect::netconf_client::{Capabilities, NetconfConnector};
        use nos_connect::profile::DeviceProfile;
        use nos_data::diff::diff;
        use nos_data::path::DataPath;
        use nos_data::tree::DataTree;
        use nos_devices::inventory::{CredentialsSource, Device, Inventory};
        use nos_store::engine::{DeviceChange, NewCommit};

        struct PropClock;
        impl Clock for PropClock {
            fn now(&self) -> Timestamp {
                Timestamp(2_000)
            }
        }
        struct PropProvider(
            Arc<nos_yang::context::YangContext>,
            nos_connect::profile::EffectiveSettings,
        );
        impl DeviceProvider for PropProvider {
            fn schema(
                &self,
                _: &nos_devices::inventory::Device,
            ) -> Result<Arc<nos_yang::context::YangContext>, crate::errors::TxnError> {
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
        struct DenyValidator;
        impl PermissionControl for DenyValidator {
            fn authorized(&self, _actor: &ActorIdentity, _permission: &str) -> bool {
                false
            }
        }
        struct PropParticipant(DeviceId);
        impl crate::participant::ExternalParticipant for PropParticipant {
            fn device(&self) -> &DeviceId {
                &self.0
            }
            fn guarantee(&self) -> crate::participant::Guarantee {
                crate::participant::Guarantee::TwoPhase
            }
            fn check_in_sync(
                &self,
            ) -> crate::participant::ParticipantFuture<
                '_,
                Result<bool, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(true) })
            }
            fn prepare<'a>(
                &'a self,
                _tx_id: crate::tracked::IdTransaction,
                _desired: &'a DataTree,
                _diff: &'a nos_data::diff::Difference,
                _dry_run: bool,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::PreparedExternal, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::PreparedExternal {
                        device: self.0.clone(),
                        token: "p".to_owned(),
                        native_plan: vec![crate::participant::NativeStep {
                            text: "set".to_owned(),
                            sensitive: false,
                        }],
                        nothing_to_do: false,
                        warnings: Vec::new(),
                    })
                })
            }
            fn commit<'a>(
                &'a self,
                _tx_id: crate::tracked::IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<crate::participant::CommitExternal, crate::errors::ExternalTxnError>,
            > {
                Box::pin(async move {
                    Ok(crate::participant::CommitExternal {
                        device: self.0.clone(),
                        revert_token: "r".to_owned(),
                        steps_applied: 1,
                        fingerprint: None,
                    })
                })
            }
            fn abort<'a>(
                &'a self,
                _tx_id: crate::tracked::IdTransaction,
                _prepared: &'a crate::participant::PreparedExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<(), crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(()) })
            }
            fn revert<'a>(
                &'a self,
                _tx_id: crate::tracked::IdTransaction,
                _committed: &'a crate::participant::CommitExternal,
            ) -> crate::participant::ParticipantFuture<
                'a,
                Result<(), crate::errors::ExternalTxnError>,
            > {
                Box::pin(async { Ok(()) })
            }
        }
        struct PropRegistry(DeviceId, Arc<dyn crate::participant::ExternalParticipant>);
        impl crate::participant::ParticipantRegistry for PropRegistry {
            fn participant_for(
                &self,
                device: &DeviceId,
            ) -> Option<Arc<dyn crate::participant::ExternalParticipant>> {
                (&self.0 == device).then(|| Arc::clone(&self.1))
            }
        }

        let Ok(builder) = nos_yang::context::ContextBuilder::new().add_module_text(
            "module prop-cov { yang-version 1.1; namespace \"urn:prop-cov\"; prefix pc; container sys { leaf hostname { type string; } } }",
            nos_yang::context::FormatSource::Yang,
        ) else {
            panic!("valid yang");
        };
        let Ok(schema) = builder.compile() else {
            panic!("compiled yang");
        };
        let schema = Arc::new(schema);
        let Some(mut workflow) = workflow_test() else {
            panic!("workflow opens");
        };
        let Ok(rules) = RuleSet::compile(vec![RuleDefinition {
            name: "block-host".to_owned(),
            description: "require waiver for hostname".to_owned(),
            severity: SeverityLevel::Blocked,
            kind: "touch".to_owned(),
            pattern: Some("/prop-cov:sys/hostname".to_owned()),
            operations: vec!["create".to_owned(), "modify".to_owned()],
            values: Vec::new(),
            threshold: None,
            permission_exemption: None,
            permission_waiver: Some("waive-host".to_owned()),
        }]) else {
            panic!("rules compile");
        };
        workflow.rules = Arc::new(rules);
        assert!(format!("{workflow:?}").contains("WorkflowProposition"));

        let Ok(dev_id) = DeviceId::new("r-prop") else {
            panic!("valid device id");
        };
        let Ok(device) = Device::new(
            "r-prop",
            "127.0.0.1",
            "profil-pc",
            CredentialsSource::Environment {
                user: "NOS_TEST_USER".to_owned(),
                password: "NOS_TEST_PASSWORD".to_owned(),
            },
            "SHA256:pc",
        ) else {
            panic!("valid device");
        };
        let device = device.with_capabilities(vec![
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]);
        assert!(
            Inventory::on(&workflow.store)
                .add(device, &["profil-pc".to_owned()], "tester", Timestamp(1))
                .is_ok()
        );
        let Ok(p_host) = DataPath::parse("/prop-cov:sys/hostname") else {
            panic!("valid path");
        };
        let empty = DataTree::new(Arc::clone(&schema));
        let mut init_tree = DataTree::new(Arc::clone(&schema));
        assert!(init_tree.define_text(&p_host, "init").is_ok());
        let Ok(init_diff) = diff(&empty, &init_tree) else {
            panic!("init diff");
        };
        assert!(
            workflow
                .store
                .validate_commit(NewCommit {
                    author: "tester".to_owned(),
                    message: "init".to_owned(),
                    timestamp: Timestamp(1),
                    changes: vec![DeviceChange::Config {
                        device: dev_id.clone(),
                        base: None,
                        difference: init_diff,
                    }],
                })
                .is_ok()
        );

        let Ok(profile) = DeviceProfile::from_yaml(
            "name: profil-pc\nbrand: ex\nmodel: r\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [\"prop-cov\"]\ntarget_datastore: running\nread_filters:\n  - '<sys xmlns=\"urn:prop-cov\"/>'\n",
        ) else {
            panic!("profile");
        };
        let Ok(caps) = Capabilities::from_uris(&[
            "urn:ietf:params:netconf:base:1.0".to_owned(),
            "urn:ietf:params:netconf:capability:writable-running:1.0".to_owned(),
        ]) else {
            panic!("caps");
        };
        let Ok(settings) = profile.effective_settings(&caps) else {
            panic!("settings");
        };
        let provider = PropProvider(Arc::clone(&schema), settings);
        let connector = NetconfConnector::new();
        let locks = LockManager::new();
        let clock = PropClock;
        let registry: Arc<dyn crate::participant::ParticipantRegistry> = Arc::new(PropRegistry(
            dev_id.clone(),
            Arc::new(PropParticipant(dev_id.clone())),
        ));
        let rule_ctx = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(dev_id.clone(), DeviceContext::default())]),
        };
        let ctx = TransactionContext::new(&workflow.store, &connector, &locks, &provider, &clock)
            .with_participants(registry)
            .with_audit(&workflow.audit)
            .with_rules(Arc::new(RuleRegistry::new(RuleSet::empty())), rule_ctx);

        let Some(author) = identity_test("prop-author") else {
            panic!("author");
        };
        let Some(reviewer) = identity_test("prop-reviewer") else {
            panic!("reviewer");
        };

        let make_content = |host: &str| {
            let mut t = DataTree::new(Arc::clone(&schema));
            assert!(t.define_text(&p_host, host).is_ok());
            ProposalContent {
                modifications: BTreeMap::from([(dev_id.clone(), ModificationTarget::Wanted(t))]),
                strategy: None,
            }
        };

        // 1. Create -> compute_plan -> submit -> reject
        let Ok(p1) = workflow.create(make_content("edge-1"), author.clone(), "p1", Timestamp(10))
        else {
            panic!("p1 created");
        };
        assert!(format!("{p1:?}").contains("Proposition"));
        assert!(matches!(
            workflow.deploy(&ctx, p1.id, reviewer.clone()).await,
            Err(ProposalError::NotApproved { .. })
        ));
        let Ok(p1_comp) = workflow.compute_plan(&ctx, p1.id, author.clone()) else {
            panic!("p1 computed");
        };
        let Ok(p1_rev) = workflow.submit(p1_comp.id, author.clone()) else {
            panic!("p1 submitted");
        };
        assert_eq!(p1_rev.status, ProposalStatus::InReview);
        let Ok(p1_rej) = workflow.reject(p1_rev.id, reviewer.clone(), "bad password=secret") else {
            panic!("p1 rejected");
        };
        assert_eq!(p1_rej.status, ProposalStatus::RejectedProposal);
        assert!(
            p1_rej.notice[0]
                .pattern
                .as_deref()
                .is_some_and(|s| !s.contains("secret"))
        );

        // 2. Create -> compute_plan -> waive error branches -> valid waive -> validate errors -> approve -> deploy!
        let Ok(p2) = workflow.create(make_content("edge-2"), author.clone(), "p2", Timestamp(20))
        else {
            panic!("p2 created");
        };
        let Ok(p2_comp) = workflow.compute_plan(&ctx, p2.id, author.clone()) else {
            panic!("p2 computed");
        };
        let Some(fp2) = p2_comp.fingerprint_content else {
            panic!("fp2");
        };
        // Line comment obsolescence when recomputed with modified content
        let line_ref = LineRef {
            device: dev_id.clone(),
            index_value: 0,
        };
        assert!(
            workflow
                .add_comment(
                    p2_comp.id,
                    reviewer.clone(),
                    Some(line_ref),
                    "looks good".to_owned()
                )
                .is_ok()
        );

        // Self-approval forbidden
        assert!(matches!(
            workflow.validate(p2_comp.id, author.clone(), fp2),
            Err(ProposalError::SelfApprovalForbidden)
        ));
        // Blocked by rule before waiver
        assert!(matches!(
            workflow.validate(p2_comp.id, reviewer.clone(), fp2),
            Err(ProposalError::BlockedByRule { .. })
        ));
        // Insufficient permissions
        workflow.permissions = Arc::new(DenyValidator);
        assert!(matches!(
            workflow.validate(p2_comp.id, reviewer.clone(), fp2),
            Err(ProposalError::InsufficientPermissions { .. })
        ));
        workflow.permissions = Arc::new(PermissionsTest);

        // Waiver validation errors
        assert!(matches!(
            workflow.waive(
                p2_comp.id,
                Waiver {
                    rule: "block-host".to_owned(),
                    actor: author.clone(),
                    author_plan: author.clone(),
                    justification: "self".to_owned(),
                    fingerprint_plan: fp2,
                    timestamp: Timestamp(21),
                }
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::ForbiddenWaiverPlanAuthor
            ))
        ));
        assert!(matches!(
            workflow.waive(
                p2_comp.id,
                Waiver {
                    rule: "block-host".to_owned(),
                    actor: reviewer.clone(),
                    author_plan: reviewer.clone(),
                    justification: "wrong author".to_owned(),
                    fingerprint_plan: fp2,
                    timestamp: Timestamp(21),
                }
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::ForbiddenWaiverPlanAuthor
            ))
        ));
        let Some(third) = identity_test("prop-third") else {
            panic!("third");
        };
        assert!(matches!(
            workflow.waive(
                p2_comp.id,
                Waiver {
                    rule: "block-host".to_owned(),
                    actor: reviewer.clone(),
                    author_plan: third,
                    justification: "wrong plan author".to_owned(),
                    fingerprint_plan: fp2,
                    timestamp: Timestamp(21),
                }
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver { .. }
            ))
        ));
        assert!(matches!(
            workflow.waive(
                p2_comp.id,
                Waiver {
                    rule: "unknown-rule".to_owned(),
                    actor: reviewer.clone(),
                    author_plan: author.clone(),
                    justification: "unknown".to_owned(),
                    fingerprint_plan: fp2,
                    timestamp: Timestamp(21),
                }
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::UnknownRule { .. }
            ))
        ));
        assert!(matches!(
            workflow.waive(
                p2_comp.id,
                Waiver {
                    rule: "block-host".to_owned(),
                    actor: reviewer.clone(),
                    author_plan: author.clone(),
                    justification: "wrong fp".to_owned(),
                    fingerprint_plan: PlanFingerprint::from_bytes([0x55; 32]),
                    timestamp: Timestamp(21),
                }
            ),
            Err(ProposalError::Rules(
                crate::errors::RuleError::InvalidWaiver { .. }
            ))
        ));

        // Valid waiver -> approve -> deploy succeeds!
        assert!(
            workflow
                .waive(
                    p2_comp.id,
                    Waiver {
                        rule: "block-host".to_owned(),
                        actor: reviewer.clone(),
                        author_plan: author.clone(),
                        justification: "approved maintenance window".to_owned(),
                        fingerprint_plan: fp2,
                        timestamp: Timestamp(22),
                    }
                )
                .is_ok()
        );
        let Ok(p2_app) = workflow.validate(p2_comp.id, reviewer.clone(), fp2) else {
            panic!("p2 approved");
        };
        assert_eq!(p2_app.status, ProposalStatus::Approved);
        let Ok(dep_rep) = workflow.deploy(&ctx, p2_app.id, reviewer.clone()).await else {
            panic!("p2 deployed");
        };
        assert!(matches!(
            dep_rep,
            DeploymentReport::Direct { commit: Some(_) }
        ));
        let Ok(p2_done) = workflow.read(p2_app.id) else {
            panic!("p2 read");
        };
        assert_eq!(p2_done.status, ProposalStatus::Deployed);

        // 3. NothingToDo deploy (propose same value "edge-2" -> no diff -> Direct { commit: None })
        let Ok(p3) = workflow.create(make_content("edge-2"), author.clone(), "p3", Timestamp(30))
        else {
            panic!("p3 created");
        };
        let Ok(p3_comp) = workflow.compute_plan(&ctx, p3.id, author.clone()) else {
            panic!("p3 computed");
        };
        let Some(fp3) = p3_comp.fingerprint_content else {
            panic!("fp3");
        };
        assert!(workflow.validate(p3_comp.id, reviewer.clone(), fp3).is_ok());
        let Ok(noop_rep) = workflow.deploy(&ctx, p3_comp.id, reviewer.clone()).await else {
            panic!("p3 noop deploy");
        };
        assert!(matches!(
            noop_rep,
            DeploymentReport::Direct { commit: None }
        ));

        // 4. Stale proposal detection when base config changes before deploy (`Edition` diff changes)
        let mut ed = nos_data::merge::Edition::new_value(Arc::clone(&schema));
        assert!(
            ed.add(
                &p_host,
                Some(nos_data::merge::OperationKind::Removal),
                None,
                None
            )
            .is_ok()
        );
        let Ok(p4) = workflow.create(
            ProposalContent {
                modifications: BTreeMap::from([(dev_id.clone(), ModificationTarget::Edition(ed))]),
                strategy: None,
            },
            author.clone(),
            "p4",
            Timestamp(40),
        ) else {
            panic!("p4 created");
        };
        let Ok(p4_comp) = workflow.compute_plan(&ctx, p4.id, author) else {
            panic!("p4 computed");
        };
        let Some(fp4) = p4_comp.fingerprint_content else {
            panic!("fp4");
        };
        assert!(
            workflow
                .waive(
                    p4_comp.id,
                    Waiver {
                        rule: "block-host".to_owned(),
                        actor: reviewer.clone(),
                        author_plan: identity_test("prop-author").unwrap(),
                        justification: "delete host".to_owned(),
                        fingerprint_plan: fp4,
                        timestamp: Timestamp(41),
                    }
                )
                .is_ok()
        );
        assert!(workflow.validate(p4_comp.id, reviewer.clone(), fp4).is_ok());
        // Now delete hostname directly in store so recomputed plan becomes empty (different content fingerprint!)
        let Ok(Some(cur)) = workflow.store.read_config(&dev_id, &schema) else {
            panic!("cur");
        };
        let Ok(del_diff) = diff(&cur.tree, &empty) else {
            panic!("del_diff");
        };
        assert!(
            workflow
                .store
                .validate_commit(NewCommit {
                    author: "tester".to_owned(),
                    message: "concurrent delete".to_owned(),
                    timestamp: Timestamp(42),
                    changes: vec![DeviceChange::Config {
                        device: dev_id,
                        base: Some(cur.version),
                        difference: del_diff,
                    }],
                })
                .is_ok()
        );
        assert!(matches!(
            workflow.deploy(&ctx, p4_comp.id, reviewer).await,
            Err(ProposalError::PlanChange { .. })
        ));
        let Ok(p4_stale) = workflow.read(p4_comp.id) else {
            panic!("p4 read");
        };
        assert_eq!(p4_stale.status, ProposalStatus::Stale);

        // 5. Full encode_proposal -> decode_proposal round-trip for NETCONF PlanTransaction + all strategies + annexes
        for strat in [
            None,
            Some(WavesStrategy::Canary),
            Some(WavesStrategy::FixedSize(3)),
            Some(WavesStrategy::Percentage(50)),
            Some(WavesStrategy::Groups(vec![vec![
                DeviceId::new("r-prop").unwrap(),
            ]])),
        ] {
            let Ok(dev_rt) = DeviceId::new("r-prop") else {
                panic!("dev_rt");
            };
            let mut desired_rt = DataTree::new(Arc::clone(&schema));
            assert!(desired_rt.define_text(&p_host, "rt-host").is_ok());
            let Ok(diff_rt) = diff(&empty, &desired_rt) else {
                panic!("diff_rt");
            };
            let rev_sent = diff_rt.in_revision(nos_data::merge::Deletion::Delete);
            let dev_plan = crate::transaction::DevicePlan {
                plan: crate::plan::Plan {
                    id: crate::tracked::IdTransaction::from_value(101),
                    device: dev_rt.clone(),
                    version_base: CommitNumber(2),
                    target: nos_data::tree::IdDatastore::Candidate,
                    difference: diff_rt,
                    desired: desired_rt,
                    revision_sent: rev_sent,
                    load: b"<edit/>".to_vec(),
                    steps: vec![
                        crate::plan::PlanStep::LockAction(nos_data::tree::IdDatastore::Candidate),
                        crate::plan::PlanStep::CheckSync,
                        crate::plan::PlanStep::Edit(nos_data::tree::IdDatastore::Candidate),
                        crate::plan::PlanStep::Validate(nos_data::tree::IdDatastore::Candidate),
                        crate::plan::PlanStep::ValidateCandidate,
                        crate::plan::PlanStep::Unlock(nos_data::tree::IdDatastore::Candidate),
                    ],
                    fingerprint: PlanFingerprint::from_bytes([3; 32]),
                    default_operation: nos_data::merge::DefaultOperation::Replacement,
                    fingerprint_schema: schema.fingerprint(),
                    defaults_mode: nos_data::defaults::DefaultMode::ReportAll,
                },
                sequence: crate::transaction::DeviceSequence {
                    device: dev_rt.clone(),
                    mode: crate::transaction::ModeProtection::CandidateSimple,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            };
            let mut ed_rt = nos_data::merge::Edition::new_value(Arc::clone(&schema));
            assert!(
                ed_rt
                    .add(
                        &p_host,
                        Some(nos_data::merge::OperationKind::Removal),
                        None,
                        None
                    )
                    .is_ok()
            );
            let rich = Proposal {
                id: ProposalIdentifier::from_value(700),
                title: "roundtrip".to_owned(),
                author: identity_test("rt-author").unwrap(),
                created_on: Timestamp(100),
                status: ProposalStatus::Approved,
                content: ProposalContent {
                    modifications: BTreeMap::from([(
                        dev_rt.clone(),
                        ModificationTarget::Edition(ed_rt),
                    )]),
                    strategy: strat.clone(),
                },
                plan: Some(PlanTransaction {
                    id: crate::tracked::IdTransaction::from_value(101),
                    devices: vec![dev_plan],
                    fingerprint: PlanFingerprint::from_bytes([4; 32]),
                    confirmed: Some(std::time::Duration::from_secs(30)),
                    token: "rt-tok".to_owned(),
                    decision_timeout: std::time::Duration::from_secs(10),
                    annexes: BTreeMap::from([
                        ("svc/a".to_owned(), Some(b"bytes".to_vec())),
                        ("svc/del".to_owned(), None),
                    ]),
                }),
                fingerprint_content: Some(PlanFingerprint::from_bytes([5; 32])),
                verdicts: vec![RuleVerdict {
                    rule: "block-host".to_owned(),
                    issue: crate::rules::Issue::Warn,
                    violations: vec![crate::rules::Violation {
                        device: Some(dev_rt.clone()),
                        line_index: Some(0),
                        path: Some("/prop-cov:sys/hostname".to_owned()),
                        explanation: "checked".to_owned(),
                    }],
                    waiver: Some(Waiver {
                        rule: "block-host".to_owned(),
                        actor: identity_test("rt-reviewer").unwrap(),
                        author_plan: identity_test("rt-author").unwrap(),
                        justification: "ok".to_owned(),
                        fingerprint_plan: PlanFingerprint::from_bytes([4; 32]),
                        timestamp: Timestamp(101),
                    }),
                }],
                waivers: vec![Waiver {
                    rule: "block-host".to_owned(),
                    actor: identity_test("rt-reviewer").unwrap(),
                    author_plan: identity_test("rt-author").unwrap(),
                    justification: "ok".to_owned(),
                    fingerprint_plan: PlanFingerprint::from_bytes([4; 32]),
                    timestamp: Timestamp(101),
                }],
                comments: vec![
                    PlanComment {
                        author: identity_test("rt-reviewer").unwrap(),
                        timestamp: Timestamp(102),
                        line: Some(LineRef {
                            device: dev_rt,
                            index_value: 0,
                        }),
                        obsolete: false,
                        text: "line note".to_owned(),
                    },
                    PlanComment {
                        author: identity_test("rt-reviewer").unwrap(),
                        timestamp: Timestamp(103),
                        line: None,
                        obsolete: false,
                        text: "global note".to_owned(),
                    },
                ],
                notice: vec![
                    Notice {
                        actor: identity_test("rt-reviewer").unwrap(),
                        timestamp: Timestamp(104),
                        approved: true,
                        pattern: None,
                        fingerprint: Some(PlanFingerprint::from_bytes([5; 32])),
                    },
                    Notice {
                        actor: identity_test("rt-reviewer").unwrap(),
                        timestamp: Timestamp(105),
                        approved: false,
                        pattern: Some("note".to_owned()),
                        fingerprint: None,
                    },
                ],
                commit_deployment: Some(CommitNumber(77)),
            };
            let Ok(encoded_bytes) = encode_proposal(&rich) else {
                panic!("rich proposal encodes");
            };
            let Ok(decoded_prop) = decode_proposal(&encoded_bytes) else {
                panic!("rich proposal decodes");
            };
            assert_eq!(decoded_prop.id, rich.id);
            assert_eq!(decoded_prop.content.strategy, strat);
            assert_eq!(decoded_prop.comments.len(), 2);
            assert_eq!(decoded_prop.notice.len(), 2);
            assert_eq!(decoded_prop.waivers.len(), 1);
            assert_eq!(decoded_prop.plan.as_ref().map(|p| p.annexes.len()), Some(2));
            let mut trailing = encoded_bytes;
            trailing.push(0x99);
            assert!(decode_proposal(&trailing).is_err());
        }
    }
}
