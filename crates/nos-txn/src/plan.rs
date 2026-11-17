//! Announced plan of a transaction (contract of WP106, implementation WP123).
//!
//! The plan plays the role of NSO's `commit dry-run outformat native` (`NSO-TXN-DRYRUN-01` to
//! `NSO-TXN-DRYRUN-04`): it states what will be sent to **one** device, without sending anything. It is
//! also the proof of the first "signature" contribution: the bytes of [`Plan::load`] are **produced
//! once**, at computation, and [`crate::application::apply_plan`] places them
//! as they are in `<config>` (`BRIEF-SIG-1`).
//!
//! # Computation ([`compute_plan`], pure function)
//!
//! 1. `validate(desired, Scope::Config)`: refusal → [`TxnError::ValidationDenied`], no plan;
//! 2. normalization of both trees **as `nos_devices::drifts::compare`**
//!    according to `settings.defaults_mode`: `reduced_form` for `Reduce`, `ReportAll` and `ReportAllBrands`;
//!    `explicit_form` for `Explicit` (otherwise a leaf explicitly set to
//!    its default value would never be sent);
//! 3. `difference = diff(norm(A), norm(B))` (schema error: [`TxnError::Data`]);
//! 4. `revision_sent = difference.in_revision(settings.deletion)`;
//! 5. `load = encoder_edition_xml(&revision_sent, &EncodingOptions::default())` in bytes (compact,
//!    without envelope: exactly the content of `<config>`); the encoding error is propagated
//!    ([`TxnError::Data`]);
//! 6. `steps` according to the settings (table below);
//! 7. `fingerprint` ([`PlanFingerprint`]).
//!
//! **Empty plan**: `difference.is_empty()`, that is to say `norm(A) == norm(B)`. Then `steps` and
//! `load` are empty, `revision_sent` is an empty edit, `fingerprint` is still computed
//! (over empty steps and an empty payload). The validation of B (step 1) also takes place for an empty plan.
//! Permitted shortcut, with identical output: if `base.tree == desired` (comparison `O(n)`, which ignores
//! the marks), the plan is empty without normalizing (the validation is still performed).
//!
//! # Steps according to the effective settings
//!
//! `CheckSync` is the `get-config` of `running` (profile roots) done **before** the send,
//! just after the `lock` when there is one; `apply_plan` compares it to copy A as
//! `compare` (WP105) and refuses on drift (`OutOfSync`, `NSO-TXN-HORSBANDE-01`). "Out of
//! sync" holds **only within the scope of the profile roots** (`read_filters`): a
//! change made outside these roots is not seen.
//!
//! | `settings.target` | `acquire_lock` | `validate` | Steps, in order |
//! |---|---|---|---|
//! | `Candidate` | yes | yes | `LockAction(C)`, `CheckSync`, `Edit(C)`, `Validate(C)`, `ValidateCandidate`, `Unlock(C)` |
//! | `Candidate` | yes | no | `LockAction(C)`, `CheckSync`, `Edit(C)`, `ValidateCandidate`, `Unlock(C)` |
//! | `Candidate` | no | (all) | **refused in J1** (see below) |
//! | `Running` | yes | (ignored) | `LockAction(R)`, `CheckSync`, `Edit(R)`, `Unlock(R)` |
//! | `Running` | no | (ignored) | `CheckSync`, `Edit(R)` |
//!
//! `validate` is "the profile wants it **and** `:validate` is announced" (computed by
//! `EffectiveSettings`). No `Validate` step on target `Running` in J1. Only one `Edit` step per
//! plan. Target `Candidate` **without lock**: refused (without the lock, a dropped session leaves
//! `candidate` modified, because only the release of a lock discards the changes, RFC 6241
//! §8.3.5.2): [`TxnError::Device`] (`IncompatibleProfile`). A target other than `Running` or
//! `Candidate` is refused in the same way. A profile incompatible with the capabilities is refused earlier,
//! by `effective_settings` (WP104).
//!
//! The final **re-read** is not a step of the plan: `apply_plan` performs it right after the effect
//! point (`ValidateCandidate`, or `Edit` on `running`), **before** any `Unlock`.
//!
//! # Fingerprint ([`PlanFingerprint`])
//!
//! SHA-256 (FIPS 180-4, crate `sha2` of the workspace) of the byte sequence:
//! `"nos-txn-plan-v2"` (15 ASCII bytes), then `lp(équipement)`, `version_base` (`u64`
//! little-endian), `lp(target.name())`, `lp(default_operation.xml_name())`, `lp(schema fingerprint, 32
//! bytes)`, `lp(mode_defauts.parametre())`, count d'étapes (`u32` little-endian), for each step one
//! kind byte (1 `LockAction`, 2 `Edit`, 3 `Validate`, 4 `ValidateCandidate`, 5 `Unlock`,
//! 6 `CheckSync`) followed by `lp(datastore.name())` except for kinds 4 and 6, then `lp(load)`,
//! where `lp(x)` is the length of `x` in `u32` little-endian followed by its bytes. The transaction
//! identifier is not part of it. Same inputs, same fingerprint, on all machines and from one
//! process to another (no random hashing of `std`).

use std::fmt;
use std::str::FromStr;

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::tree::{Position, NodeView};
use nos_data::codec_xml::{EncodingOptions, encoder_edition_xml};
use nos_data::defaults::{DefaultMode, explicit_form, reduced_form};
use nos_data::diff::{Difference, ChangeKind, diff};
use nos_data::merge::{Edition, DefaultOperation, apply_edition};
use nos_data::validation::{OptionsValidation, Scope, validate};
use nos_devices::inventory::Inventory;
use nos_store::engine::{ConfigStored, DeviceId, Store, CommitNumber};
use nos_yang::context::{YangContext, SchemaFingerprint};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use nos_connect::profile::EffectiveSettings;

use crate::errors::TxnError;
use crate::tracked::{
    COMMIT_SCOPE, SYNC_CONTROL_SCOPE, UNLOCK_SCOPE, SEND_SCOPE,
    VALIDATION_SCOPE, LOCK_SCOPE, IdTransaction,
};

/// What we want to obtain on the device.
///
/// ```no_run
/// use nos_data::tree::DataTree;
/// use nos_data::merge::Edition;
/// use nos_txn::plan::ModificationTarget;
///
/// # fn exemple(b: DataTree, e: Edition) {
/// let _par_arbre = ModificationTarget::Wanted(b);
/// let _par_edition = ModificationTarget::Edition(e);
/// # }
/// ```
#[derive(Clone)]
pub enum ModificationTarget {
    /// The wanted configuration B, complete (scope `Config`).
    Wanted(DataTree),
    /// An edit to apply to the kept copy: B = copy A then
    /// `apply_edition(.., DefaultOperation::Merge)`. An inapplicable edit gives
    /// [`TxnError::Data`] and no plan.
    Edition(Edition),
}

impl fmt::Debug for ModificationTarget {
    /// A **size** only (number of nodes of B, number of roots of the edit): never the
    /// configuration values.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModificationTarget::Wanted(b) => f
                .debug_struct("Voulue")
                .field("noeuds", &b.size())
                .finish(),
            ModificationTarget::Edition(e) => f
                .debug_struct("Edition")
                .field("racines", &e.roots.len())
                .finish(),
        }
    }
}

/// A step of the plan, in execution order. Only one `Edit` step per plan in J1.
///
/// `Display`: the NETCONF operation then the datastore (`lock candidate`, `get-config running`,
/// `edit-config candidate`, `validate candidate`, `commit`, `unlock candidate`); this is the text of the
/// `étapes` line of [`Plan::display`].
///
/// ```
/// use nos_data::tree::IdDatastore;
/// use nos_txn::plan::PlanStep;
///
/// let e = PlanStep::Edit(IdDatastore::Candidate);
/// assert_eq!(e.to_string(), "edit-config candidate");
/// assert_eq!(e.operation_netconf(), "edit-config");
/// assert_eq!(e.scope(), "envoi");
/// assert_eq!(PlanStep::ValidateCandidate.to_string(), "commit");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanStep {
    /// `lock` of the datastore.
    LockAction(IdDatastore),
    /// `get-config` of `running` (profile roots) compared to copy A: drift → `OutOfSync`.
    CheckSync,
    /// `edit-config` of the datastore with [`Plan::load`]; `default-operation` comes from
    /// [`Plan::default_operation`]; `test-option` and `error-option` are absent in J1.
    Edit(IdDatastore),
    /// `validate` of the datastore (source).
    Validate(IdDatastore),
    /// `commit` of `candidate` to `running`.
    ValidateCandidate,
    /// `unlock` of the datastore.
    Unlock(IdDatastore),
}

impl PlanStep {
    /// Name of the NETCONF operation: `lock`, `get-config`, `edit-config`, `validate`, `commit`, `unlock`. Used to
    /// compare the steps of the plan with the messages actually sent (invariant P2).
    ///
    /// ```
    /// use nos_txn::plan::PlanStep;
    ///
    /// assert_eq!(PlanStep::ValidateCandidate.operation_netconf(), "commit");
    /// ```
    pub fn operation_netconf(&self) -> &'static str {
        match self {
            PlanStep::LockAction(_) => "lock",
            PlanStep::CheckSync => "get-config",
            PlanStep::Edit(_) => "edit-config",
            PlanStep::Validate(_) => "validate",
            PlanStep::ValidateCandidate => "commit",
            PlanStep::Unlock(_) => "unlock",
        }
    }

    /// Name of the tracking scope of the step (`lock`, `sync_control`, `send`, `validation`,
    /// `commit`, `deverrouillage`).
    ///
    /// ```
    /// use nos_data::tree::IdDatastore;
    /// use nos_txn::plan::PlanStep;
    ///
    /// assert_eq!(PlanStep::LockAction(IdDatastore::Running).scope(), "verrou");
    /// ```
    pub fn scope(&self) -> &'static str {
        match self {
            PlanStep::LockAction(_) => LOCK_SCOPE,
            PlanStep::CheckSync => SYNC_CONTROL_SCOPE,
            PlanStep::Edit(_) => SEND_SCOPE,
            PlanStep::Validate(_) => VALIDATION_SCOPE,
            PlanStep::ValidateCandidate => COMMIT_SCOPE,
            PlanStep::Unlock(_) => UNLOCK_SCOPE,
        }
    }
}

impl fmt::Display for PlanStep {
    /// `<opération> <datastore>`, or `commit` alone.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanStep::LockAction(d)
            | PlanStep::Edit(d)
            | PlanStep::Validate(d)
            | PlanStep::Unlock(d) => write!(f, "{} {}", self.operation_netconf(), d.name()),
            PlanStep::ValidateCandidate => f.write_str("commit"),
            PlanStep::CheckSync => f.write_str("get-config running"),
        }
    }
}

/// Index of the **effect point** in `steps`: the first `ValidateCandidate` step, otherwise the first
/// `Edit(Running)`; `None` if there is none (empty plan). It is the sending of this step that can
/// change `running`: before it, a failure leaves `running` intact.
///
/// ```
/// use nos_data::tree::IdDatastore::{Candidate, Running};
/// use nos_txn::plan::{effect_point_index, PlanStep::*};
///
/// assert_eq!(effect_point_index(&[LockAction(Candidate), CheckSync, Edit(Candidate), ValidateCandidate]), Some(3));
/// assert_eq!(effect_point_index(&[CheckSync, Edit(Running)]), Some(1));
/// assert_eq!(effect_point_index(&[]), None);
/// ```
pub fn effect_point_index(steps: &[PlanStep]) -> Option<usize> {
    steps
        .iter()
        .position(|e| matches!(e, PlanStep::ValidateCandidate))
        .or_else(|| {
            steps
                .iter()
                .position(|e| matches!(e, PlanStep::Edit(IdDatastore::Running)))
        })
}

/// Fingerprint of a plan: 32 bytes (SHA-256, see the module documentation).
///
/// `Display`: 64 lowercase hexadecimal digits. `FromStr`: exactly 64 hexadecimal digits
/// (lowercase or uppercase), round trip with `Display`.
///
/// ```
/// use nos_txn::plan::PlanFingerprint;
///
/// let e = PlanFingerprint::from_bytes([0xab; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.bytes()[0], 0xab);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlanFingerprint([u8; 32]);

impl PlanFingerprint {
    /// Builds a fingerprint from its bytes (tests, review).
    ///
    /// ```
    /// use nos_txn::plan::PlanFingerprint;
    ///
    /// assert_eq!(PlanFingerprint::from_bytes([0; 32]).bytes(), &[0u8; 32]);
    /// ```
    pub fn from_bytes(bytes: [u8; 32]) -> PlanFingerprint {
        PlanFingerprint(bytes)
    }

    /// The 32 bytes.
    ///
    /// ```
    /// use nos_txn::plan::PlanFingerprint;
    ///
    /// assert_eq!(PlanFingerprint::from_bytes([1; 32]).bytes().len(), 32);
    /// ```
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PlanFingerprint {
    /// 64 lowercase hexadecimal digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for PlanFingerprint {
    type Err = TxnError;

    /// # Errors
    ///
    /// [`TxnError::InvalidFingerprint`]: length other than 64 or non-hexadecimal character.
    fn from_str(text: &str) -> Result<PlanFingerprint, TxnError> {
        let invalid = |reason: &str| TxnError::InvalidFingerprint {
            text: text.to_owned(),
            reason: reason.to_owned(),
        };
        if text.len() != 64 {
            return Err(invalid("64 chiffres hexadécimaux sont attendus"));
        }
        let mut bytes = [0u8; 32];
        for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or_else(|| invalid("caractère non hexadécimal"))?;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or_else(|| invalid("caractère non hexadécimal"))?;
            bytes[i] = ((high << 4) | low) as u8;
        }
        Ok(PlanFingerprint(bytes))
    }
}

/// The plan of a transaction on **one** device: everything that will be sent, nothing else.
///
/// The plan contains only data (no closing, no connection): it can be displayed,
/// compared and presented later to [`crate::application::apply_plan`]. The bytes
/// of `load` are never regenerated.
///
/// ```no_run
/// # fn exemple(plan: nos_txn::plan::Plan) {
/// if plan.is_empty() {
///     println!("{}", plan.summary());
/// } else {
///     println!("{}", plan.display());
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct Plan {
    /// Identifier of the transaction (new at each computation, see `IdTransaction::new`).
    pub id: IdTransaction,
    /// Targeted device.
    pub device: DeviceId,
    /// Version of the kept copy A on which the plan is computed.
    pub version_base: CommitNumber,
    /// Datastore written (`settings.target`).
    pub target: IdDatastore,
    /// Difference `norm(A)` → `norm(B)` (used for the summary and the edit; **not** for the commit of the
    /// store, see `apply_plan` step 9).
    pub difference: Difference,
    /// Wanted configuration B as given or built (not normalized, validated).
    pub desired: DataTree,
    /// Edit of which `load` is the encoding.
    pub revision_sent: Edition,
    /// Exact bytes of the content of `<config>` (compact, without envelope). Empty if the plan is empty.
    pub load: Vec<u8>,
    /// Steps in execution order. Empty if the plan is empty.
    pub steps: Vec<PlanStep>,
    /// Fingerprint of the plan.
    pub fingerprint: PlanFingerprint,
    /// `default-operation` written into the `edit-config`: `settings.default_operation` at computation (addition of the WP106
    /// contract: the plan is self-contained, what is sent does not depend
    /// on the settings present later). Part of the fingerprint.
    pub default_operation: DefaultOperation,
    /// Fingerprint of the schema of the copy and of the wanted configuration (addition of the WP106 contract). Part
    /// of the fingerprint; `apply_plan` refuses a schema with different options.
    pub fingerprint_schema: SchemaFingerprint,
    /// Mode `with-defaults` used to normalize at computation (addition of the WP106
    /// contract); the verification (`CheckSync`, re-read) uses **this one**,
    /// not the one from the options. Part of the fingerprint.
    pub defaults_mode: DefaultMode,
}

impl fmt::Debug for Plan {
    /// Identifiers, version, steps, fingerprint and **sizes** only (number of changes,
    /// number of bytes of the payload): never the content of the configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("id", &self.id)
            .field("equipement", &self.device)
            .field("version_base", &self.version_base)
            .field("cible", &self.target)
            .field("changements", &self.difference.changes().len())
            .field("octets_charge", &self.load.len())
            .field("etapes", &self.steps)
            .field("empreinte", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// `true` if nothing will be sent (`steps` empty).
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// assert_eq!(plan.is_empty(), plan.steps.is_empty());
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// The "native": exactly [`Plan::load`], without any reformatting (`NSO-TXN-DRYRUN-03`).
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// assert_eq!(plan.native(), plan.load.as_slice());
    /// # }
    /// ```
    pub fn native(&self) -> &[u8] {
        &self.load
    }

    /// Readable summary, one line per change, same rules and same text as
    /// `nos_devices::drifts::DriftReport::text` (WP105 §4.2) applied to `difference` (the
    /// difference goes here from the copy to the wanted configuration: `+` = will be created on the device,
    /// `-` = will be deleted):
    ///
    /// - modified value: `- <path> = <former>` then `+ <path> = <new_value>`;
    /// - created: one line `+ <path> = <value>` per leaf and per
    ///   leaf-list entry of the subtree, in tree order; a
    ///   node without leaf (container with `presence`): `+ <path>`;
    /// - deleted: same rule with `-`;
    /// - moved: `> <path> : <prior> -> <after>` (`first`, `last`, `prior <entrée>`,
    ///   `after <entrée>`).
    ///
    /// The changes are sorted by `DataPath::cmp` (stable order). Each line ends with
    /// `\n`. Empty plan: `none change\n`. No colour, no header. Deterministic.
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// // - /example-conf:conf/interface[name='eth0']/description = former
    /// // + /example-conf:conf/interface[name='eth0']/description = new_value
    /// print!("{}", plan.summary());
    /// # }
    /// ```
    pub fn summary(&self) -> String {
        if self.difference.is_empty() {
            return "aucun changement\n".to_owned();
        }
        let mut changes: Vec<_> = self.difference.changes().iter().collect();
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        let mut text = String::new();
        for change in changes {
            match &change.kind {
                ChangeKind::ModifiedValue { prior, after } => {
                    text.push_str(&format!(
                        "- {} = {}\n+ {} = {}\n",
                        change.path,
                        prior.canonical_form(),
                        change.path,
                        after.canonical_form()
                    ));
                }
                ChangeKind::Created { content, .. } => {
                    write_sub_tree_summary(&mut text, content.view(), "+");
                }
                ChangeKind::Deleted { old, .. } => {
                    write_sub_tree_summary(&mut text, old.view(), "-");
                }
                ChangeKind::Moved { prior, after } => {
                    text.push_str(&format!(
                        "> {} : {} -> {}\n",
                        change.path,
                        position_text(prior),
                        position_text(after)
                    ));
                }
            }
        }
        text
    }

    /// Full text of the plan (style `commit dry-run outformat native`, `NSO-TXN-DRYRUN-02`,
    /// `NSO-TXN-DRYRUN-04`), deterministic (neither transaction identifier nor date):
    ///
    /// ```text
    /// équipement : r1
    /// version de base : 12
    /// empreinte : <64 chiffres hexadécimaux>
    /// étapes : lock candidate, edit-config candidate, validate candidate, commit, unlock candidate
    ///
    /// changements :
    /// <résumé, voir resume()>
    ///
    /// natif :
    /// <charge>
    /// ```
    ///
    /// Details: a blank line separates the header, `changes :` and `native :`; the steps are
    /// separated by `, ` (`étapes : none_one` for an empty plan); the native is the payload decoded in
    /// UTF-8 (it is valid by construction) followed by **one** `\n`; for an empty plan the section
    /// `native :` is omitted. The native text is therefore equal, byte for byte, to [`Plan::load`].
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// let texte = plan.afficher();
    /// assert!(texte.starts_with("équipement : "));
    /// # }
    /// ```
    pub fn display(&self) -> String {
        let steps = if self.steps.is_empty() {
            "aucune".to_owned()
        } else {
            self.steps
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut text = format!(
            "équipement : {}\nversion de base : {}\nempreinte : {}\nétapes : {}\n\nchangements :\n{}",
            self.device,
            self.version_base,
            self.fingerprint,
            steps,
            self.summary()
        );
        if !self.load.is_empty() {
            text.push('\n');
            text.push_str("natif :\n");
            // The codec always produces valid UTF-8.
            text.push_str(&String::from_utf8_lossy(&self.load));
            text.push('\n');
        }
        text
    }
}

/// Computes the plan that transforms the copy `base` (A, with its version) into `desired` (B), **without
/// any I/O or connection** (pure, except the counter of `IdTransaction::new`).
///
/// The seven computation steps, the normalization, the empty plan, the steps according to the settings and
/// the fingerprint are described in the module documentation. `base.tree` and `desired` must have
/// the same schema fingerprint.
///
/// # Determinism (invariant P5)
///
/// Same `(device, base, desired, settings)`: same `load`, `steps`, `fingerprint`,
/// `difference` and `revision_sent`. Only `id` changes from one call to another. The order in which B was built
/// has no influence (the order of the children of a tree is canonical, I5 of `nos-data`).
///
/// # Errors
///
/// [`TxnError::ValidationDenied`] (with all the faulty paths); [`TxnError::Data`]
/// (`SchemaDifferent`, encoding); [`TxnError::Device`] (`IncompatibleProfile`: target `Candidate`
/// without lock, or target other than `Candidate` and `Running`).
///
/// ```no_run
/// use nos_connect::profile::EffectiveSettings;
/// use nos_data::tree::DataTree;
/// use nos_store::engine::{ConfigStored, DeviceId};
/// use nos_txn::plan::compute_plan;
///
/// # fn exemple(a: &ConfigStored, b: &DataTree, settings: &EffectiveSettings)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let plan = compute_plan(&DeviceId::new("r1")?, a, b, settings)?;
/// println!("{}", plan.display());
/// # Ok(()) }
/// ```
pub fn compute_plan(
    device: &DeviceId,
    base: &ConfigStored,
    desired: &DataTree,
    settings: &EffectiveSettings,
) -> Result<Plan, TxnError> {
    validate(
        desired,
        &OptionsValidation {
            scope: Scope::Config,
        },
    )
    .map_err(TxnError::ValidationDenied)?;
    if base.fingerprint_schema != desired.fingerprint_schema() {
        return Err(TxnError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: base.fingerprint_schema,
                found: desired.fingerprint_schema(),
            },
        ));
    }
    if base.fingerprint_schema != base.tree.fingerprint_schema() {
        return Err(TxnError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: base.fingerprint_schema,
                found: base.tree.fingerprint_schema(),
            },
        ));
    }
    if settings.target != IdDatastore::Candidate && settings.target != IdDatastore::Running {
        return Err(profile_incompatible(
            device,
            format!("cible {} interdite en J1", settings.target.name()),
        ));
    }
    if settings.target == IdDatastore::Candidate && !settings.acquire_lock {
        return Err(profile_incompatible(
            device,
            "candidate exige un verrou en J1".to_owned(),
        ));
    }
    let mode = settings.defaults_mode;
    let (a, b) = if mode == DefaultMode::Explicit {
        (explicit_form(&base.tree), explicit_form(desired))
    } else {
        (reduced_form(&base.tree), reduced_form(desired))
    };
    let difference = diff(&a, &b).map_err(TxnError::Data)?;
    let revision_sent = difference.in_revision(settings.deletion);
    let load = encoder_edition_xml(&revision_sent, &EncodingOptions::default())
        .map_err(TxnError::Data)?
        .into_bytes();
    let steps = if difference.is_empty() {
        Vec::new()
    } else {
        let d = settings.target;
        let mut v = Vec::with_capacity(6);
        if settings.acquire_lock {
            v.push(PlanStep::LockAction(d));
        }
        v.push(PlanStep::CheckSync);
        v.push(PlanStep::Edit(d));
        if d == IdDatastore::Candidate {
            if settings.validate {
                v.push(PlanStep::Validate(d));
            }
            v.push(PlanStep::ValidateCandidate);
        }
        if settings.acquire_lock {
            v.push(PlanStep::Unlock(d));
        }
        v
    };
    let fingerprint = fingerprint_plan(device, base, settings, &steps, &load);
    Ok(Plan {
        id: IdTransaction::new(),
        device: device.clone(),
        version_base: base.version,
        target: settings.target,
        difference,
        desired: desired.clone(),
        revision_sent,
        load,
        steps,
        fingerprint,
        default_operation: settings.default_operation,
        fingerprint_schema: base.fingerprint_schema,
        defaults_mode: mode,
    })
}

/// Prepares a plan for device `device`: does not connect.
///
/// 1. `inventory.obtain(device)`: absent → [`TxnError::UnknownDevice`]; unreadable record →
///    [`TxnError::Device`];
/// 2. `store.read_config(device, schema)`: `None` → [`TxnError::DeviceNotSynchronized`];
///    other error (including `SchemaIncompatible`) → [`TxnError::Storage`];
/// 3. B: `Wanted(b)` → `b`; `Edition(e)` → copy of A then
///    `apply_edition(.., DefaultOperation::Merge)` (error → [`TxnError::Data`]);
/// 4. [`compute_plan`] with the version of the copy as `version_base`.
///
/// Errors of `nos-devices` and of the store are placed **explicitly** in `Device` and
/// `Storage` (no `From`).
///
/// The `settings` come from the caller, who computes them
/// without connection by `Device::offline_settings(&profile)` (WP105; `UnknownCapabilities` as long as no
/// `<hello>` has been stored: the caller places this error in
/// [`TxnError::Device`]) or, with an open session, by `session.settings()`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::profile::EffectiveSettings;
/// use nos_data::tree::DataTree;
/// use nos_devices::inventory::Inventory;
/// use nos_store::engine::{DeviceId, Store};
/// use nos_txn::plan::{prepare_plan, ModificationTarget};
/// use nos_yang::context::YangContext;
///
/// # fn exemple(b: DataTree, store: &Store, schema: &Arc<YangContext>, settings: &EffectiveSettings)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let inventory = Inventory::on(store);
/// let plan = prepare_plan(
///     &DeviceId::new("r1")?,
///     ModificationTarget::Wanted(b),
///     &inventory,
///     store,
///     schema,
///     settings,
/// )?;
/// println!("{}", plan.summary());
/// # Ok(()) }
/// ```
pub fn prepare_plan(
    device: &DeviceId,
    target: ModificationTarget,
    inventory: &Inventory<'_>,
    store: &Store,
    schema: &Arc<YangContext>,
    settings: &EffectiveSettings,
) -> Result<Plan, TxnError> {
    if inventory
        .obtain(device)
        .map_err(|e| TxnError::Device(Box::new(e)))?
        .is_none()
    {
        return Err(TxnError::UnknownDevice {
            device: device.clone(),
        });
    }
    let base = store
        .read_config(device, schema)
        .map_err(TxnError::Storage)?
        .ok_or_else(|| TxnError::DeviceNotSynchronized {
            device: device.clone(),
        })?;
    let desired = match target {
        ModificationTarget::Wanted(tree) => tree,
        ModificationTarget::Edition(edition) => {
            let mut tree = base.tree.clone();
            apply_edition(&mut tree, &edition, DefaultOperation::Merge)
                .map_err(TxnError::Data)?;
            tree
        }
    };
    compute_plan(device, &base, &desired, settings)
}

fn profile_incompatible(device: &DeviceId, reason: String) -> TxnError {
    TxnError::Device(Box::new(
        nos_devices::errors::DeviceError::IncompatibleProfile {
            device: device.clone(),
            reason,
        },
    ))
}

fn add_length(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn fingerprint_plan(
    device: &DeviceId,
    base: &ConfigStored,
    settings: &EffectiveSettings,
    steps: &[PlanStep],
    load: &[u8],
) -> PlanFingerprint {
    let mut h = Sha256::new();
    h.update(b"nos-txn-plan-v2");
    add_length(&mut h, device.as_str().as_bytes());
    h.update(base.version.0.to_le_bytes());
    add_length(&mut h, settings.target.name().as_bytes());
    add_length(&mut h, settings.default_operation.xml_name().as_bytes());
    add_length(&mut h, &base.fingerprint_schema.bytes());
    add_length(&mut h, settings.defaults_mode.parameter().as_bytes());
    h.update((steps.len() as u32).to_le_bytes());
    for step in steps {
        match step {
            PlanStep::LockAction(d) => {
                h.update([1]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::Edit(d) => {
                h.update([2]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::Validate(d) => {
                h.update([3]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::ValidateCandidate => h.update([4]),
            PlanStep::Unlock(d) => {
                h.update([5]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::CheckSync => h.update([6]),
        }
    }
    add_length(&mut h, load);
    PlanFingerprint::from_bytes(h.finalize().into())
}

fn write_sub_tree_summary(out: &mut String, node: NodeView<'_>, signed: &str) {
    if let Some(value) = node.value() {
        out.push_str(&format!(
            "{signed} {} = {}\n",
            node.path(),
            value.canonical_form()
        ));
    }
    let children = node.children();
    if children.is_empty() && node.value().is_none() {
        out.push_str(&format!("{signed} {}\n", node.path()));
    }
    for child in children {
        write_sub_tree_summary(out, child, signed);
    }
}

fn position_text(position: &Position) -> String {
    match position {
        Position::First => "premier".to_owned(),
        Position::Last => "dernier".to_owned(),
        Position::Before(predicate) => format!("avant {}", predicate_path(predicate)),
        Position::After(predicate) => format!("apres {}", predicate_path(predicate)),
    }
}

fn predicate_path(predicate: &nos_data::path::Predicate) -> String {
    use nos_data::path::Step;
    let path = nos_data::path::DataPath::root().join(Step {
        module: None,
        name: "x".to_owned(),
        predicate: predicate.clone(),
    });
    path.to_string().trim_start_matches("/x").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_accepts_uppercase_and_refuses_invalid_formats() {
        let text = "AB".repeat(32);
        let fingerprint: PlanFingerprint = text.parse().expect("empreinte hexadécimale valide");
        assert_eq!(fingerprint.to_string(), "ab".repeat(32));
        assert!(matches!(
            "abc".parse::<PlanFingerprint>(),
            Err(TxnError::InvalidFingerprint { .. })
        ));
        assert!(matches!(
            "zz".repeat(32).parse::<PlanFingerprint>(),
            Err(TxnError::InvalidFingerprint { .. })
        ));
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn summary_position_displays_list_predicates() {
        use nos_data::path::Predicate;

        let prior = Position::Before(Predicate::Keys(vec![("id".to_owned(), "a'b".to_owned())]));
        assert_eq!(position_text(&prior), "avant [id=\"a'b\"]");
        assert_eq!(position_text(&Position::First), "premier");
        assert_eq!(position_text(&Position::Last), "dernier");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn insertion_list_encodes_key_with_apostrophe() {
        let yang = r#"module quote-key { yang-version 1.1; namespace "urn:test:quote-key"; prefix qk;
            list entree {
                key "k1 k2"; ordered-by user;
                leaf k1 { type string; }
                leaf k2 { type string; }
                leaf valeur { type string; }
            }
        }"#;
        let schema = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .expect("module YANG valide")
            .compile()
            .expect("schéma YANG valide");
        let schema = Arc::new(schema);
        let schema = Arc::clone(&schema);
        let mut base = DataTree::new(Arc::clone(&schema));
        for (k1, k2, value) in [("a'b", "second", "stable")] {
            for (leaf, content) in [("k1", k1), ("k2", k2), ("valeur", value)] {
                let path = nos_data::path::DataPath::parse(&format!(
                    "/quote-key:entree[k1=\"{k1}\"][k2='{k2}']/{leaf}"
                ))
                .expect("chemin de base valide");
                base.define_text(&path, content)
                    .expect("valeur de base valide");
            }
        }
        let mut target = DataTree::new(Arc::clone(&schema));
        for (k1, k2, value) in [("nouvelle", "cle", "nouveau"), ("a'b", "second", "stable")] {
            for (leaf, content) in [("k1", k1), ("k2", k2), ("valeur", value)] {
                let path = nos_data::path::DataPath::parse(&format!(
                    "/quote-key:entree[k1=\"{k1}\"][k2='{k2}']/{leaf}"
                ))
                .expect("chemin de cible valide");
                target
                    .define_text(&path, content)
                    .expect("valeur de cible valide");
            }
        }
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let stored = ConfigStored {
            fingerprint_schema: schema.fingerprint(),
            tree: base,
            version: CommitNumber(1),
        };
        let id = DeviceId::new("quote").expect("identifiant valide");
        let plan = compute_plan(&id, &stored, &target, &settings)
            .expect("le plan encode les clés contenant une apostrophe");
        let xml = std::str::from_utf8(&plan.load).expect("XML UTF-8 valide");
        assert!(
            xml.contains("yang:key=\"[k1=&quot;a'b&quot;][k2='second']\""),
            "{xml}"
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn public_plan_representations_cover_their_variants() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module affichage { yang-version 1.1; namespace \"urn:test:affichage\"; prefix a; leaf nom { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compile()
                .expect("schéma YANG valide"),
        );
        let desired = DataTree::new(Arc::clone(&schema));
        let edition = Edition::new_value(Arc::clone(&schema));
        let debug_wanted = format!("{:?}", ModificationTarget::Wanted(desired));
        let debug_edition = format!("{:?}", ModificationTarget::Edition(edition));
        assert!(debug_wanted.contains("Voulue"));
        assert!(debug_edition.contains("Edition"));

        let steps = [
            (
                PlanStep::LockAction(IdDatastore::Candidate),
                "lock",
                LOCK_SCOPE,
            ),
            (
                PlanStep::CheckSync,
                "get-config",
                SYNC_CONTROL_SCOPE,
            ),
            (
                PlanStep::Edit(IdDatastore::Running),
                "edit-config",
                SEND_SCOPE,
            ),
            (
                PlanStep::Validate(IdDatastore::Candidate),
                "validate",
                VALIDATION_SCOPE,
            ),
            (PlanStep::ValidateCandidate, "commit", COMMIT_SCOPE),
            (
                PlanStep::Unlock(IdDatastore::Running),
                "unlock",
                UNLOCK_SCOPE,
            ),
        ];
        for (step, operation, scope) in steps {
            assert_eq!(step.operation_netconf(), operation);
            assert_eq!(step.scope(), scope);
            assert!(!step.to_string().is_empty());
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn effect_point_index_chooses_commit_or_edit_running() {
        assert_eq!(
            effect_point_index(&[
                PlanStep::Edit(IdDatastore::Running),
                PlanStep::ValidateCandidate,
            ]),
            Some(1)
        );
        assert_eq!(
            effect_point_index(&[PlanStep::Edit(IdDatastore::Candidate)]),
            None
        );
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn positions_after_and_empty_subtree_are_readable() {
        use nos_data::path::Predicate;

        assert_eq!(
            position_text(&Position::After(Predicate::Keys(vec![(
                "id".to_owned(),
                "7".to_owned(),
            )]))),
            "apres [id='7']"
        );
        let schema = ContextBuilder::new()
            .add_module_text(
                "module presence { yang-version 1.1; namespace \"urn:test:presence\"; prefix p; container marque { presence \"active\"; } }",
                FormatSource::Yang,
            )
            .expect("module YANG valide")
            .compile()
            .expect("schéma YANG valide");
        let mut tree = DataTree::new(Arc::new(schema));
        let path = nos_data::path::DataPath::parse("/presence:marque")
            .expect("chemin de conteneur valide");
        tree.create(&path).expect("conteneur presence créé");
        let mut summary = String::new();
        write_sub_tree_summary(&mut summary, tree.roots()[0], "+");
        assert_eq!(summary, "+ /presence:marque\n");
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_exposes_bytes_and_plan_summarizes_deletion() {
        let fingerprint = PlanFingerprint::from_bytes([0x5a; 32]);
        assert_eq!(fingerprint.bytes(), &[0x5a; 32]);

        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module resume-suppression { yang-version 1.1; namespace \"urn:test:resume-suppression\"; prefix rs; leaf nom { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compile()
                .expect("schéma YANG valide"),
        );
        let path = nos_data::path::DataPath::parse("/resume-suppression:nom")
            .expect("chemin de feuille valide");
        let mut base = DataTree::new(Arc::clone(&schema));
        base.define_text(&path, "ancien")
            .expect("valeur de base valide");
        let desired = DataTree::new(Arc::clone(&schema));
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let stored = ConfigStored {
            fingerprint_schema: schema.fingerprint(),
            tree: base,
            version: CommitNumber(2),
        };
        let plan = compute_plan(
            &DeviceId::new("resume").expect("identifiant valide"),
            &stored,
            &desired,
            &settings,
        )
        .expect("calcul du plan valide");
        assert_eq!(plan.summary(), "- /resume-suppression:nom = ancien\n");
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn computation_refuses_both_forms_of_inconsistent_schema() {
        let schema_a = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module schema-a { yang-version 1.1; namespace \"urn:test:schema-a\"; prefix a; leaf valeur { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG A valide")
                .compile()
                .expect("schéma A valide"),
        );
        let schema_b = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module schema-b { yang-version 1.1; namespace \"urn:test:schema-b\"; prefix b; leaf valeur { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG B valide")
                .compile()
                .expect("schéma B valide"),
        );
        let base_a = DataTree::new(Arc::clone(&schema_a));
        let desired_a = DataTree::new(Arc::clone(&schema_a));
        let desired_b = DataTree::new(Arc::clone(&schema_b));
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let id = DeviceId::new("schema").expect("identifiant valide");
        let base_stored = ConfigStored {
            fingerprint_schema: schema_a.fingerprint(),
            tree: base_a.clone(),
            version: CommitNumber(1),
        };
        assert!(matches!(
            compute_plan(&id, &base_stored, &desired_b, &settings),
            Err(TxnError::Data(
                nos_data::errors::DataError::SchemaDifferent { .. }
            ))
        ));

        let tree_b = DataTree::new(Arc::clone(&schema_b));
        let fingerprint_incoherent = ConfigStored {
            fingerprint_schema: schema_a.fingerprint(),
            tree: tree_b,
            version: CommitNumber(1),
        };
        assert!(matches!(
            compute_plan(&id, &fingerprint_incoherent, &desired_a, &settings),
            Err(TxnError::Data(
                nos_data::errors::DataError::SchemaDifferent { .. }
            ))
        ));
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn summary_signals_move_of_user_ordered_entry() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module resume-ordre { yang-version 1.1; namespace \"urn:test:resume-ordre\"; prefix ro; list regle { key id; ordered-by user; leaf id { type uint32; } leaf action { type string; } } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compile()
                .expect("schéma YANG valide"),
        );
        let mut base = DataTree::new(Arc::clone(&schema));
        let mut desired = DataTree::new(Arc::clone(&schema));
        for id in [1, 2, 3] {
            for tree in [&mut base, &mut desired] {
                for (leaf, value) in [("id", id.to_string()), ("action", "ok".to_owned())] {
                    let path = nos_data::path::DataPath::parse(&format!(
                        "/resume-ordre:regle[id='{id}']/{leaf}"
                    ))
                    .expect("chemin de donnée valide");
                    tree
                        .define_text(&path, &value)
                        .expect("valeur valide");
                }
            }
        }
        let entry = nos_data::path::DataPath::parse("/resume-ordre:regle[id='3']")
            .expect("chemin de liste valide");
        desired
            .place(&entry, Position::First)
            .expect("déplacement en tête valide");
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let stored = ConfigStored {
            fingerprint_schema: schema.fingerprint(),
            tree: base,
            version: CommitNumber(3),
        };
        let plan = compute_plan(
            &DeviceId::new("ordre").expect("identifiant valide"),
            &stored,
            &desired,
            &settings,
        )
        .expect("calcul du plan valide");
        assert!(plan.summary().contains("> /resume-ordre:regle[id='3'] :"));
    }
}
