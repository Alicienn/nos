//! Simulator settings: latency, faults, quirks, configuration generator.
//!
//! Contract of WP016 and J2 extensions of WP223. No vendor-specific quirk is hardcoded:
//! they come from behavior files (YAML).

use std::time::Duration;

use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::sim_netconf::{ConfigSimulator, VersionBase};
use crate::sim_store::{
    LightPath, LightSchema, ListDefinition, NS_NETCONF_BASE, NodeXml, TagError,
};

/// Deterministic pseudo-random generator, with no external dependency.
///
/// Same seed, same sequence of values.
#[derive(Debug, Clone)]
pub struct Random {
    state: u64,
}

impl Random {
    /// Creates a generator from a seed.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Random;
    /// let _a = Random::new(42);
    /// ```
    pub fn new(seed: u64) -> Random {
        Random { state: seed }
    }

    /// Next value of the sequence.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Random;
    /// let mut a = Random::new(42);
    /// let mut b = Random::new(42);
    /// assert_eq!(a.next(), b.next());
    /// ```
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> u64 {
        // SplitMix64: accepts any seed (including 0) and gives a varied sequence.
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Next value brought back into the closed interval `[min, max]`.
    ///
    /// If `min > max`, the bounds are swapped.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Random;
    /// let mut a = Random::new(1);
    /// let v = a.between(5, 10);
    /// assert!((5..=10).contains(&v));
    /// ```
    pub fn between(&mut self, min: u64, max: u64) -> u64 {
        let (min, max) = if min > max { (max, min) } else { (min, max) };
        let drift = u128::from(max - min) + 1;
        let offset = u128::from(self.next()) % drift;
        // `offset < drift <= 2^64`: the conversion cannot fail.
        min.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX))
    }
}

/// Latency added before each response. `Default` (derived): no latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Latency {
    /// Fixed delay.
    pub fixed: Duration,
    /// Jitter: a delay drawn between 0 and this value is added.
    pub jitter: Duration,
    /// Delay added per KiB of response.
    pub by_kio: Duration,
}

impl Latency {
    /// Computes the delay for a response of `bytes_size` bytes.
    ///
    /// Result: `fixed` + jitter drawn with `random` + `by_kio` for each started KiB. The
    /// jitter is drawn in `[0, jitter]` (in nanoseconds); without jitter, `random` is not
    /// consumed. The computation **saturates** at `Duration::MAX` instead of overflowing.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::{Random, Latency};
    /// let mut random = Random::new(7);
    /// let d = Latency::default().compute(2048, &mut random);
    /// assert!(d.is_zero());
    /// ```
    pub fn compute(&self, bytes_size: usize, random: &mut Random) -> Duration {
        let jitter = if self.jitter.is_zero() {
            Duration::ZERO
        } else {
            let nanos = u64::try_from(self.jitter.as_nanos()).unwrap_or(u64::MAX);
            Duration::from_nanos(random.between(0, nanos))
        };
        let kio = u32::try_from(bytes_size.div_ceil(1024)).unwrap_or(u32::MAX);
        self.fixed
            .saturating_add(jitter)
            .saturating_add(self.by_kio.saturating_mul(kio))
    }
}

/// When a fault triggers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// On every occasion: on each RPC received, unless the effect is `RefuseConnection`
    /// (then on each connection).
    Always,
    /// After `n` normal RPCs: the `n+1`-th triggers. The counter is **per simulator**
    /// (all sessions combined), not per connection.
    AfterMessages(u64),
    /// On a chosen operation, designated by its local name (`commit`, `edit-config`...).
    ///
    /// This is error injection on an operation, with the effect `RpcError`. The precise steps
    /// of an operation ("after receipt of `commit`, before the response") come
    /// in J2 (WP203, WP223).
    Operation(String),
    /// On a chosen operation whose received message contains a given text
    /// (for example an `edit-config` that writes a given value). Evaluated by
    /// [`FailuresState::on_message_content`]; never true for [`FailuresState::on_message`].
    Content {
        /// Local name of the operation.
        operation: String,
        /// Text that the XML of the message must contain (non-empty).
        contains: String,
    },
    /// After `n` accepted connections (per-simulator counter): the `n+1`-th triggers,
    /// at the moment of the connection.
    AfterConnections(u64),
    /// **J2 (WP203)**: at a precise step of processing an operation (`commit`, `edit-config`...):
    /// `FailuresState::on_step`. The effect is applied at that moment, once the store has (or has not yet)
    /// changed according to the step. YAML: `declencheur: {etape: {operation: commit, etape:
    /// applique}}`.
    Step {
        /// Local name of the operation.
        operation: String,
        /// Targeted step.
        step: OperationStep,
    },
}

/// What a fault does when it triggers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Cuts the TCP connection without a clean close.
    CutConnection,
    /// Does not respond, but keeps the connection open.
    Silent,
    /// Replies with an `<rpc-error>` of `error-type` `protocol`, with severity `error`, with
    /// this `tag` and this `message`, instead of normal processing (the store is not modified).
    RpcError {
        /// Returned code `error-tag`.
        tag: TagError,
        /// Text of `error-message`.
        message: String,
    },
    /// Waits before replying.
    Timeout(Duration),
    /// Refuses the connection (when the session opens).
    RefuseConnection,
    /// Replies normally, then closes the connection.
    CloseAfterResponse,
}

/// Number of triggers of a fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repetition {
    /// Only once, then the fault is exhausted.
    Once,
    /// Every time the trigger is true.
    Always,
}

/// A fault: a trigger, an effect, a repetition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// When the fault triggers.
    pub trigger: Trigger,
    /// What happens.
    pub effect: Effect,
    /// How many times.
    pub repetition: Repetition,
}

/// Tracking of the fault state of a simulator (message and connection counters).
#[derive(Debug, Clone)]
pub struct FailuresState {
    outages: Vec<FailureTracking>,
    messages: u64,
    connections: u64,
}

/// A fault and its exhaustion state.
#[derive(Debug, Clone)]
struct FailureTracking {
    failure: Failure,
    exhausted: bool,
}

impl FailuresState {
    /// Creates the tracking for a list of faults.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let _e = FailuresState::new(&[]);
    /// ```
    pub fn new(outages: &[Failure]) -> FailuresState {
        FailuresState {
            outages: outages
                .iter()
                .map(|p| FailureTracking {
                    failure: p.clone(),
                    exhausted: false,
                })
                .collect(),
            messages: 0,
            connections: 0,
        }
    }

    /// To call on each connection: returns the effect to apply, if any. The faults
    /// concerned are those with trigger `AfterConnections` and those with trigger
    /// `Always` and effect `RefuseConnection`. Counts the connection.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_connection().is_none());
    /// ```
    pub fn on_connection(&mut self) -> Option<Effect> {
        let prior = self.connections;
        self.connections = self.connections.saturating_add(1);
        self.first_one(|d, e| match d {
            Trigger::AfterConnections(n) => prior >= *n,
            Trigger::Always => *e == Effect::RefuseConnection,
            _ => false,
        })
    }

    /// To call on each RPC received, with the local name of the operation: returns the effect to
    /// apply, if any. The faults concerned are those with trigger
    /// `AfterMessages`, `Operation` and `Always` (excluding `RefuseConnection`). Counts the
    /// message. If several faults trigger, the first in the list wins; a
    /// `Once` fault is exhausted as soon as it is returned.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_message("commit").is_none());
    /// ```
    pub fn on_message(&mut self, operation: &str) -> Option<Effect> {
        self.on_message_content(operation, "")
    }

    /// Like [`FailuresState::on_message`], with the XML of the message so that a
    /// `Trigger::Content` fault can match its text.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_message_content("edit-config", "<rpc/>").is_none());
    /// ```
    pub fn on_message_content(&mut self, operation: &str, xml: &str) -> Option<Effect> {
        let prior = self.messages;
        self.messages = self.messages.saturating_add(1);
        self.first_one(|d, e| match d {
            Trigger::Always => *e != Effect::RefuseConnection,
            Trigger::AfterMessages(n) => prior >= *n,
            Trigger::Operation(name) => name == operation,
            Trigger::Content {
                operation: name,
                contains,
            } => name == operation && !contains.is_empty() && xml.contains(contains.as_str()),
            Trigger::AfterConnections(_) | Trigger::Step { .. } => false,
        })
    }

    /// **J2 (WP203)**: to call at each step of each operation; returns the effect of a matching, non-exhausted
    /// `Trigger::Step { operation, step }` fault (`Once` is exhausted here).
    /// Counts no message (the `AfterMessages` counter does not move) and never triggers the
    /// other triggers.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::{OperationStep, FailuresState};
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_step("commit", OperationStep::Applied).is_none());
    /// ```
    pub fn on_step(&mut self, operation: &str, step: OperationStep) -> Option<Effect> {
        self.first_one(|trigger, _| matches!(trigger, Trigger::Step { operation: name, step: target } if name == operation && *target == step))
    }
}

impl FailuresState {
    /// First non-exhausted fault whose trigger is true; a `Once` fault is
    /// exhausted as soon as it is returned.
    fn first_one(&mut self, triggers: impl Fn(&Trigger, &Effect) -> bool) -> Option<Effect> {
        let tracked = self
            .outages
            .iter_mut()
            .find(|s| !s.exhausted && triggers(&s.failure.trigger, &s.failure.effect))?;
        if tracked.failure.repetition == Repetition::Once {
            tracked.exhausted = true;
        }
        Some(tracked.failure.effect.clone())
    }
}

/// Device quirks imitated by the simulator. `Default` (derived): none.
///
/// Each `Some`/non-empty field replaces the value in the simulator configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quirks {
    /// Replaces the additional capabilities announced.
    pub capabilities: Option<Vec<String>>,
    /// Replaces the announced base versions.
    pub versions_base: Option<Vec<VersionBase>>,
    /// Replaces `with_candidate`.
    pub with_candidate: Option<bool>,
    /// Replaces `running_modifiable`.
    pub running_modifiable: Option<bool>,
    /// Namespace prefix used in responses (`<nc:rpc-reply>`).
    pub prefix_response: Option<String>,
    /// Attributes added to each `<rpc-reply>` (name, value pairs).
    pub attributes_response: Vec<(String, String)>,
}

impl Quirks {
    /// Applies the quirks to a simulator configuration.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Quirks;
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// let mut config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// );
    /// Quirks::default().apply(&mut config);
    /// ```
    pub fn apply(&self, config: &mut ConfigSimulator) {
        if let Some(capabilities) = &self.capabilities {
            config.capabilities_additional.clone_from(capabilities);
        }
        if let Some(versions) = &self.versions_base {
            config.versions_base.clone_from(versions);
        }
        if let Some(value) = self.with_candidate {
            config.with_candidate = value;
        }
        if let Some(value) = self.running_modifiable {
            config.running_modifiable = value;
        }
    }
}

/// Precise step of an operation's processing by the simulator (J2, WP203): allows a fault
/// **between** two moments of the same operation (for example a cut after applying a `commit`
/// and before its response). YAML: `received`, `applied`, `avant_reponse`.
///
/// | Step | Moment | Effect of the fault on the store |
/// |---|---|---|
/// | `Received` | message received, **nothing applied** | unchanged |
/// | `Applied` | operation **applied** to the store, response not yet built | modified |
/// | `BeforeResponse` | response built, **not yet sent** | modified |
///
/// ```
/// use nos_testkit::sim_behaviors::OperationStep;
///
/// assert_ne!(OperationStep::Received, OperationStep::Applied);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationStep {
    /// After receipt, before any processing.
    Received,
    /// After applying to the store, before the response.
    Applied,
    /// Response ready, before sending.
    BeforeResponse,
}

/// J2 simulator settings that do not fit in [`Quirks`] (including the J1 test literals
/// that must not break). `None`: configuration value (see `ConfigSimulator`).
/// YAML, under `quirks`: `with_confirmed_commit`, `with_validate`, `ignore_timer`.
///
/// ```
/// use nos_testkit::sim_behaviors::QuirksJ2;
///
/// assert_eq!(QuirksJ2::default().with_validate, None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuirksJ2 {
    /// Announces and manages `:confirmed-commit:1.1` (`persist`, `persist-id`, `cancel-commit`).
    pub with_confirmed_commit: Option<bool>,
    /// Announces and manages `:validate:1.1`.
    pub with_validate: Option<bool>,
    /// The timer of a confirmed commit **never comes back** (device that does not roll back
    /// on its own: used for recovery tests).
    pub ignore_timer: Option<bool>,
}

impl QuirksJ2 {
    /// Applies these settings to a simulator configuration (the `None` change nothing).
    ///
    /// ```no_run
    /// # fn example(p: &nos_testkit::sim_behaviors::QuirksJ2, c: &mut nos_testkit::sim_netconf::ConfigSimulator) {
    /// p.apply(c);
    /// # }
    /// ```
    pub fn apply(&self, config: &mut ConfigSimulator) {
        if let Some(active) = self.with_confirmed_commit {
            config.confirmed_commit_version = if active {
                crate::sim_netconf::ConfirmedCommitVersion::V1_1
            } else {
                crate::sim_netconf::ConfirmedCommitVersion::NoneEntry
            };
            config.with_confirmed_commit = active;
        }
        if let Some(active) = self.with_validate {
            config.with_validate = active;
        }
        if let Some(ignore) = self.ignore_timer {
            config.ignore_timer = ignore;
        }
    }
}

/// All the settings of a simulator. `Default` (derived): neutral.
///
/// Neutral = no latency, no fault, no quirk, seed 0.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Behaviors {
    /// Response latency.
    pub latency: Latency,
    /// Faults to inject.
    pub outages: Vec<Failure>,
    /// Quirks imitated.
    pub quirks: Quirks,
    /// Random seed (jitter).
    pub seed: u64,
}

impl Behaviors {
    /// Reads behaviors **and** the J2 settings (`QuirksJ2`) of the same YAML. Same keys
    /// as [`Behaviors::from_yaml`] plus, under `quirks`, `with_confirmed_commit`,
    /// `with_validate`, `ignore_timer` (booleans).
    ///
    /// `from_yaml` from J1 keeps its signature; **from WP223 it also accepts** the trigger
    /// `trigger: {step: {operation: commit, step: applied}}` (value of `Trigger::Step`);
    /// it still always refuses the J2 keys of `quirks` (J1 intact).
    ///
    /// # Errors
    ///
    /// [`BehaviorsError::Yaml`] or [`BehaviorsError::DataValue`] (`step: middle`, empty
    /// operation, malformed boolean: the faulty field is named).
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Behaviors;
    ///
    /// let r = Behaviors::from_yaml_j2("quirks:\n  avec_confirmed_commit: false\n");
    /// assert!(r.is_ok());
    /// ```
    pub fn from_yaml_j2(text: &str) -> Result<(Behaviors, QuirksJ2), BehaviorsError> {
        let value: Value = yaml_serde::from_str(text).map_err(|e| BehaviorsError::Yaml {
            message: e.to_string(),
        })?;
        if value.is_null() {
            return Ok((Behaviors::default(), QuirksJ2::default()));
        }
        let root = table(&value, "(racine)")?;
        verify_keys(root, "(racine)", &["graine", "latence", "pannes", "quirks"])?;
        let mut behaviors = Behaviors::default();
        if let Some(v) = root.get("graine") {
            behaviors.seed = integer(v, "graine")?;
        }
        if let Some(v) = root.get("latence") {
            behaviors.latency = read_latency(v)?;
        }
        if let Some(v) = root.get("pannes") {
            behaviors.outages = read_failures(v)?;
        }
        let mut j2 = QuirksJ2::default();
        if let Some(v) = root.get("quirks") {
            if v.is_null() {
                return Ok((behaviors, j2));
            }
            let t = table(v, "quirks")?;
            verify_keys(
                t,
                "quirks",
                &[
                    "capacites",
                    "versions_base",
                    "avec_candidate",
                    "running_modifiable",
                    "prefixe_reponse",
                    "attributs_reponse",
                    "avec_confirmed_commit",
                    "avec_validate",
                    "ignorer_minuteur",
                ],
            )?;
            let mut standard = Mapping::new();
            for (k, value) in t {
                if !matches!(
                    k.as_str(),
                    Some("avec_confirmed_commit" | "avec_validate" | "ignorer_minuteur")
                ) {
                    standard.insert(k.clone(), value.clone());
                }
            }
            behaviors.quirks = read_quirks(&Value::Mapping(standard))?;
            if let Some(v) = t.get("avec_confirmed_commit") {
                j2.with_confirmed_commit =
                    Some(boolean(v, "particularites.avec_confirmed_commit")?);
            }
            if let Some(v) = t.get("avec_validate") {
                j2.with_validate = Some(boolean(v, "particularites.avec_validate")?);
            }
            if let Some(v) = t.get("ignorer_minuteur") {
                j2.ignore_timer = Some(boolean(v, "particularites.ignorer_minuteur")?);
            }
        }
        Ok((behaviors, j2))
    }

    /// Reads behaviors from YAML format.
    ///
    /// Fixed keys: `seed`, `latency` (`fixe_ms`, `gigue_ms`, `par_kio_ms`), `outages`
    /// (`trigger`, `effect`, `repetition`), `quirks` (`capabilities`,
    /// `versions_base`, `with_candidate`, `running_modifiable`, `prefix_response`,
    /// `attributes_response`). Any absent key takes the neutral value. The `tag` of an
    /// RPC error uses the texts of RFC 6241 Appendix A. Details in the contract.
    ///
    /// # Errors
    ///
    /// [`BehaviorsError::Yaml`] (invalid YAML) or [`BehaviorsError::DataValue`]
    /// (unknown value: tag, base version, trigger...).
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Behaviors;
    /// let c = Behaviors::from_yaml("graine: 7\nlatence:\n  fixe_ms: 20\n");
    /// assert!(c.is_ok());
    /// ```
    pub fn from_yaml(text: &str) -> Result<Behaviors, BehaviorsError> {
        let value: Value = yaml_serde::from_str(text).map_err(|e| BehaviorsError::Yaml {
            message: e.to_string(),
        })?;
        if value.is_null() {
            return Ok(Behaviors::default());
        }
        let root = table(&value, "(racine)")?;
        verify_keys(root, "(racine)", &["graine", "latence", "pannes", "quirks"])?;
        let mut outcome = Behaviors::default();
        if let Some(v) = root.get("graine") {
            outcome.seed = integer(v, "graine")?;
        }
        if let Some(v) = root.get("latence") {
            outcome.latency = read_latency(v)?;
        }
        if let Some(v) = root.get("pannes") {
            outcome.outages = read_failures(v)?;
        }
        if let Some(v) = root.get("quirks") {
            outcome.quirks = read_quirks(v)?;
        }
        Ok(outcome)
    }
}

/// Error reading a behavior file.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BehaviorsError {
    /// The YAML is invalid.
    #[error("comportements : YAML invalide : {message}")]
    Yaml {
        /// YAML parser message.
        message: String,
    },
    /// A value is not allowed.
    #[error("comportements : champ « {field} » : {reason}")]
    DataValue {
        /// The faulty field.
        field: String,
        /// Why the value is refused.
        reason: String,
    },
}

/// Synthetic configuration generator, with adjustable size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigGenerator {
    /// Target number of lines (lines of `NodeXml::serialize_indented`).
    pub target_lines: usize,
    /// Seed: same seed, same output.
    pub seed: u64,
}

impl ConfigGenerator {
    /// Generates a configuration and its lightweight schema.
    ///
    /// The configuration is an `<data>` element (NETCONF base namespace) ready for
    /// `ConfigSimulator.config_initial` (after `Arc::new`).
    ///
    /// Namespace: `urn:nosopensource:testkit:synthetique`. The number of lines of
    /// `serialize_indented` is between `target_lines` and `target_lines + 9`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::ConfigGenerator;
    /// let (config, _schema) = ConfigGenerator { target_lines: 1000, seed: 1 }.generate();
    /// assert!(config.serialize_indented().lines().count() >= 1000);
    /// ```
    pub fn generate(&self) -> (NodeXml, LightSchema) {
        let config = NodeXml::element(Some(NS_NETCONF_BASE), "data");
        let schema = LightSchema {
            lists: vec![ListDefinition {
                path: LightPath {
                    segments: vec![
                        (Some(NS_SYNTHETIC.to_string()), "interfaces".to_string()),
                        (Some(NS_SYNTHETIC.to_string()), "interface".to_string()),
                    ],
                },
                keys: vec!["name".to_string()],
            }],
            leaf_lists: Vec::new(),
        };
        // 0 and 1: empty configuration (one line).
        if self.target_lines <= 1 {
            return (config, schema);
        }
        // `<data>` + `<interfaces>` = 4 lines; an entry of `f` leaves takes `2 + f`.
        // A minimal entry (one leaf, 3 lines) is always present: for 2 to 7 lines
        // requested, the result has 7 (overshoot of at most 5).
        let remains = self.target_lines.saturating_sub(4);
        let full_entries = remains / LINES_FULL_ENTRY;
        let residue = remains % LINES_FULL_ENTRY;
        let mut leaves = vec![FULL_ENTRY_LEAVES; full_entries];
        match residue {
            0 if full_entries > 0 => {}
            // An entry of `residue - 2` leaves lands exactly.
            3..=5 => leaves.push(residue - 2),
            // 1 or 2 missing lines (or none at all): minimal entry.
            _ => leaves.push(1),
        }
        let mut random = Random::new(self.seed);
        let mut list = NodeXml::element(Some(NS_SYNTHETIC), "interfaces");
        for (rank, count) in leaves.into_iter().enumerate() {
            list = list.with_child(entry(rank + 1, count, &mut random));
        }
        (config.with_child(list), schema)
    }
}

/// Namespace of the synthetic configuration.
const NS_SYNTHETIC: &str = "urn:nosopensource:testkit:synthetique";
/// Leaves of a complete entry: `name`, `mtu`, `description`, `active`.
const FULL_ENTRY_LEAVES: usize = 4;
/// Lines of a complete entry (opening, closing, leaves).
const LINES_FULL_ENTRY: usize = FULL_ENTRY_LEAVES + 2;

/// Entry of the list `interface` having `leaves` leaves (at least the key `name`).
fn entry(number_value: usize, leaves: usize, random: &mut Random) -> NodeXml {
    let ns = Some(NS_SYNTHETIC);
    let mut node = NodeXml::element(ns, "interface")
        .with_child(NodeXml::element(ns, "name").with_text(&format!("if-{number_value:06}")));
    if leaves > 1 {
        let mtu = random.between(576, 9216);
        node = node.with_child(NodeXml::element(ns, "mtu").with_text(&mtu.to_string()));
    }
    if leaves > 2 {
        let description = format!("liaison-{:08x}", random.between(0, u64::from(u32::MAX)));
        node = node.with_child(NodeXml::element(ns, "description").with_text(&description));
    }
    if leaves > 3 {
        let active = if random.between(0, 1) == 0 {
            "false"
        } else {
            "true"
        };
        node = node.with_child(NodeXml::element(ns, "actif").with_text(active));
    }
    node
}

fn invalid(field: &str, reason: impl Into<String>) -> BehaviorsError {
    BehaviorsError::DataValue {
        field: field.to_string(),
        reason: reason.into(),
    }
}

fn table<'a>(value: &'a Value, field: &str) -> Result<&'a Mapping, BehaviorsError> {
    value
        .as_mapping()
        .ok_or_else(|| invalid(field, "une table (clé: valeur) est attendue"))
}

/// Refuses unknown keys (a typo must not pass for 'neutral').
fn verify_keys(
    table: &Mapping,
    field: &str,
    permitted_items: &[&str],
) -> Result<(), BehaviorsError> {
    for key in table.keys() {
        match key.as_str() {
            Some(name) if permitted_items.contains(&name) => {}
            Some(name) => return Err(invalid(&format!("{field}.{name}"), "clé inconnue")),
            None => return Err(invalid(field, "clé qui n'est pas un texte")),
        }
    }
    Ok(())
}

fn integer(value: &Value, field: &str) -> Result<u64, BehaviorsError> {
    value
        .as_u64()
        .ok_or_else(|| invalid(field, "un entier positif ou nul est attendu"))
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, BehaviorsError> {
    value
        .as_str()
        .ok_or_else(|| invalid(field, "un texte est attendu"))
}

fn boolean(value: &Value, field: &str) -> Result<bool, BehaviorsError> {
    value
        .as_bool()
        .ok_or_else(|| invalid(field, "un booléen est attendu"))
}

fn list<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], BehaviorsError> {
    value
        .as_sequence()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(field, "une liste est attendue"))
}

fn read_latency(value: &Value) -> Result<Latency, BehaviorsError> {
    if value.is_null() {
        return Ok(Latency::default());
    }
    let t = table(value, "latence")?;
    verify_keys(t, "latence", &["fixe_ms", "gigue_ms", "par_kio_ms"])?;
    let duration = |key: &str| -> Result<Duration, BehaviorsError> {
        match t.get(key) {
            None => Ok(Duration::ZERO),
            Some(v) => Ok(Duration::from_millis(integer(
                v,
                &format!("latence.{key}"),
            )?)),
        }
    };
    Ok(Latency {
        fixed: duration("fixe_ms")?,
        jitter: duration("gigue_ms")?,
        by_kio: duration("par_kio_ms")?,
    })
}

fn read_failures(value: &Value) -> Result<Vec<Failure>, BehaviorsError> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    list(value, "pannes")?
        .iter()
        .enumerate()
        .map(|(i, v)| read_failure(v, &format!("pannes[{i}]")))
        .collect()
}

fn read_failure(value: &Value, field: &str) -> Result<Failure, BehaviorsError> {
    let t = table(value, field)?;
    verify_keys(t, field, &["declencheur", "effet", "repetition"])?;
    let trigger = t
        .get("declencheur")
        .ok_or_else(|| invalid(&format!("{field}.declencheur"), "champ obligatoire"))?;
    let effect = t
        .get("effet")
        .ok_or_else(|| invalid(&format!("{field}.effet"), "champ obligatoire"))?;
    // Safe default: a fault that did not say 'always' triggers only once.
    let repetition = match t.get("repetition") {
        None => Repetition::Once,
        Some(v) => match text(v, &format!("{field}.repetition"))? {
            "une_fois" => Repetition::Once,
            "toujours" => Repetition::Always,
            other => {
                return Err(invalid(
                    &format!("{field}.repetition"),
                    format!("« {other} » inconnu (une_fois ou toujours)"),
                ));
            }
        },
    };
    Ok(Failure {
        trigger: read_trigger(trigger, &format!("{field}.declencheur"))?,
        effect: read_effect(effect, &format!("{field}.effet"))?,
        repetition,
    })
}

/// Reads a value of the form `name` or `{name: argument}`: returns the name and the argument.
fn form<'a>(value: &'a Value, field: &str) -> Result<(&'a str, Option<&'a Value>), BehaviorsError> {
    match value {
        Value::String(name) => Ok((name.as_str(), None)),
        Value::Mapping(t) if t.len() == 1 => {
            let (key, argument) = t
                .iter()
                .next()
                .ok_or_else(|| invalid(field, "table vide"))?;
            let name = key
                .as_str()
                .ok_or_else(|| invalid(field, "le nom doit être un texte"))?;
            Ok((name, Some(argument)))
        }
        _ => Err(invalid(
            field,
            "un nom ou une table à une seule clé est attendu",
        )),
    }
}

fn read_trigger(value: &Value, field: &str) -> Result<Trigger, BehaviorsError> {
    match form(value, field)? {
        ("toujours", None) => Ok(Trigger::Always),
        ("apres_messages", Some(v)) => Ok(Trigger::AfterMessages(integer(v, field)?)),
        ("apres_connexions", Some(v)) => Ok(Trigger::AfterConnections(integer(v, field)?)),
        ("operation", Some(v)) => {
            let name = text(v, field)?;
            if name.trim().is_empty() {
                Err(invalid(field, "le nom d'opération est vide"))
            } else {
                Ok(Trigger::Operation(name.to_string()))
            }
        }
        ("etape", Some(v)) => read_step(v, field),
        (name, _) => Err(invalid(field, format!("« {name} » inconnu ou mal formé"))),
    }
}

fn read_step(value: &Value, field: &str) -> Result<Trigger, BehaviorsError> {
    let t = table(value, field)?;
    verify_keys(t, field, &["operation", "etape"])?;
    let operation = text(
        t.get("operation")
            .ok_or_else(|| invalid(&format!("{field}.operation"), "champ obligatoire"))?,
        &format!("{field}.operation"),
    )?;
    if operation.trim().is_empty() {
        return Err(invalid(
            &format!("{field}.operation"),
            "le nom d'opération est vide",
        ));
    }
    let step_name = text(
        t.get("etape")
            .ok_or_else(|| invalid(&format!("{field}.etape"), "champ obligatoire"))?,
        &format!("{field}.etape"),
    )?;
    let step = match step_name {
        "recu" => OperationStep::Received,
        "applique" => OperationStep::Applied,
        "avant_reponse" => OperationStep::BeforeResponse,
        other => {
            return Err(invalid(
                &format!("{field}.etape"),
                format!("étape « {other} » inconnue"),
            ));
        }
    };
    Ok(Trigger::Step {
        operation: operation.to_string(),
        step,
    })
}

fn read_effect(value: &Value, field: &str) -> Result<Effect, BehaviorsError> {
    match form(value, field)? {
        ("couper_connexion", None) => Ok(Effect::CutConnection),
        ("muet", None) => Ok(Effect::Silent),
        ("refuser_connexion", None) => Ok(Effect::RefuseConnection),
        ("fermer_apres_reponse", None) => Ok(Effect::CloseAfterResponse),
        ("delai_ms", Some(v)) => Ok(Effect::Timeout(Duration::from_millis(integer(
            v,
            &format!("{field}.delai_ms"),
        )?))),
        ("erreur_rpc", Some(v)) => {
            let path = format!("{field}.erreur_rpc");
            let t = table(v, &path)?;
            verify_keys(t, &path, &["tag", "message"])?;
            let field_tag = format!("{path}.tag");
            let text_tag = text(
                t.get("tag")
                    .ok_or_else(|| invalid(&field_tag, "champ obligatoire"))?,
                &field_tag,
            )?;
            let tag = TagError::from_text(text_tag).ok_or_else(|| {
                invalid(
                    &field_tag,
                    format!("« {text_tag} » n'est pas un code de l'annexe A de RFC 6241"),
                )
            })?;
            let message = match t.get("message") {
                None => String::new(),
                Some(m) => text(m, &format!("{path}.message"))?.to_string(),
            };
            Ok(Effect::RpcError { tag, message })
        }
        (name, _) => Err(invalid(field, format!("« {name} » inconnu ou mal formé"))),
    }
}

fn read_quirks(value: &Value) -> Result<Quirks, BehaviorsError> {
    if value.is_null() {
        return Ok(Quirks::default());
    }
    let t = table(value, "quirks")?;
    verify_keys(
        t,
        "quirks",
        &[
            "capacites",
            "versions_base",
            "avec_candidate",
            "running_modifiable",
            "prefixe_reponse",
            "attributs_reponse",
        ],
    )?;
    let mut p = Quirks::default();
    if let Some(v) = t.get("capacites") {
        let field = "particularites.capacites";
        p.capabilities = Some(
            list(v, field)?
                .iter()
                .map(|c| text(c, field).map(str::to_string))
                .collect::<Result<_, _>>()?,
        );
    }
    if let Some(v) = t.get("versions_base") {
        let field = "particularites.versions_base";
        p.versions_base = Some(
            list(v, field)?
                .iter()
                .map(|e| read_version(e, field))
                .collect::<Result<_, _>>()?,
        );
    }
    if let Some(v) = t.get("avec_candidate") {
        p.with_candidate = Some(boolean(v, "particularites.avec_candidate")?);
    }
    if let Some(v) = t.get("running_modifiable") {
        p.running_modifiable = Some(boolean(v, "particularites.running_modifiable")?);
    }
    if let Some(v) = t.get("prefixe_reponse") {
        p.prefix_response = Some(text(v, "particularites.prefixe_reponse")?.to_string());
    }
    if let Some(v) = t.get("attributs_reponse") {
        let field = "particularites.attributs_reponse";
        p.attributes_response = list(v, field)?
            .iter()
            .map(|pair| match list(pair, field)? {
                [name, value] => Ok((
                    text(name, field)?.to_string(),
                    text(value, field)?.to_string(),
                )),
                _ => Err(invalid(
                    field,
                    "chaque élément doit être une paire [nom, valeur]",
                )),
            })
            .collect::<Result<_, _>>()?;
    }
    Ok(p)
}

fn read_version(value: &Value, field: &str) -> Result<VersionBase, BehaviorsError> {
    // `1.0` written without quotes is a number for YAML: it is accepted too.
    let version = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(invalid(
                field,
                "une version (« 1.0 » ou « 1.1 ») est attendue",
            ));
        }
    };
    match version.as_str() {
        "1.0" => Ok(VersionBase::V1_0),
        "1.1" => Ok(VersionBase::V1_1),
        other => Err(invalid(
            field,
            format!("version de base « {other} » inconnue (1.0 ou 1.1)"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_error(text: &str) -> Option<String> {
        match Behaviors::from_yaml(text) {
            Err(BehaviorsError::DataValue { field, .. }) => Some(field),
            _ => None,
        }
    }

    #[test]
    fn random_reference_sequence_splitmix64() {
        // Published SplitMix64 values for seed 0: the randomness does not change from one version
        // to the next, so the jitters and generated configurations stay reproducible.
        let mut a = Random::new(0);
        assert_eq!(a.next(), 0xE220_A839_7B1D_CDAF);
        assert_eq!(a.next(), 0x6E78_9E6A_A1B9_65F4);
        assert_eq!(a.next(), 0x06C4_5D18_8009_454F);
    }

    #[test]
    fn random_between_full_and_exchanged_bound() {
        let mut a = Random::new(3);
        // Full u64 interval: no overflow.
        let _ = a.between(0, u64::MAX);
        let v = a.between(10, 5);
        assert!((5..=10).contains(&v));
        assert_eq!(a.between(7, 7), 7);
        assert_ne!(Random::new(0).next(), 0);
    }

    #[test]
    fn latency_without_jitter_does_not_consume_random() {
        let l = Latency {
            fixed: Duration::from_millis(5),
            jitter: Duration::ZERO,
            by_kio: Duration::ZERO,
        };
        let mut a = Random::new(9);
        assert_eq!(l.compute(100_000, &mut a), Duration::from_millis(5));
        assert_eq!(a.next(), Random::new(9).next());
    }

    #[test]
    fn latency_jitter_bounded() {
        let l = Latency {
            jitter: Duration::from_nanos(7),
            ..Latency::default()
        };
        let mut a = Random::new(1);
        for _ in 0..200 {
            assert!(l.compute(0, &mut a) <= Duration::from_nanos(7));
        }
    }

    #[test]
    fn after_zero_messages_triggers_first() {
        let p = Failure {
            trigger: Trigger::AfterMessages(0),
            effect: Effect::Silent,
            repetition: Repetition::Once,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_message("get"), Some(Effect::Silent));
        assert_eq!(e.on_message("get"), None);
    }

    #[test]
    fn content_trigger_requires_operation_and_text() {
        let p = Failure {
            trigger: Trigger::Content {
                operation: "edit-config".into(),
                contains: "refused".into(),
            },
            effect: Effect::Silent,
            repetition: Repetition::Always,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_message("edit-config"), None);
        assert_eq!(e.on_message_content("edit-config", "<a>fine</a>"), None);
        assert_eq!(e.on_message_content("commit", "<a>refused</a>"), None);
        assert_eq!(
            e.on_message_content("edit-config", "<a>refused</a>"),
            Some(Effect::Silent)
        );
    }

    #[test]
    fn after_connections_no_trigger_on_message() {
        let p = Failure {
            trigger: Trigger::AfterConnections(0),
            effect: Effect::Silent,
            repetition: Repetition::Always,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_message("get"), None);
        assert_eq!(e.on_connection(), Some(Effect::Silent));
    }

    #[test]
    fn failure_operation_ignored_on_connection() {
        let p = Failure {
            trigger: Trigger::Operation("commit".into()),
            effect: Effect::Silent,
            repetition: Repetition::Always,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_connection(), None);
    }

    #[test]
    fn yaml_empty_or_null() {
        assert_eq!(Behaviors::from_yaml("").ok(), Some(Behaviors::default()));
        assert_eq!(
            Behaviors::from_yaml("latence:\npannes:\nquirks:\n").ok(),
            Some(Behaviors::default())
        );
    }

    #[test]
    fn yaml_trigger_forms_and_effects() {
        let text = "pannes:
  - {declencheur: toujours, effet: muet}
  - {declencheur: {apres_connexions: 4}, effet: {delai_ms: 0}, repetition: toujours}
  - {declencheur: {operation: lock}, effet: {erreur_rpc: {tag: lock-denied}}}
";
        let c = Behaviors::from_yaml(text).ok();
        let outages = c.map(|c| c.outages).unwrap_or_default();
        assert_eq!(outages.len(), 3);
        assert_eq!(outages[0].repetition, Repetition::Once);
        assert_eq!(outages[0].trigger, Trigger::Always);
        assert_eq!(outages[1].trigger, Trigger::AfterConnections(4));
        assert_eq!(outages[1].effect, Effect::Timeout(Duration::ZERO));
        assert_eq!(
            outages[2].effect,
            Effect::RpcError {
                tag: TagError::LockDenied,
                message: String::new()
            }
        );
    }

    #[test]
    fn yaml_versions_without_quotes() {
        let c = Behaviors::from_yaml("quirks:\n  versions_base: [1.0, 1.1]\n").ok();
        assert_eq!(
            c.and_then(|c| c.quirks.versions_base),
            Some(vec![VersionBase::V1_0, VersionBase::V1_1])
        );
    }

    #[test]
    fn yaml_value_errors() {
        let case = [
            ("autre: 1\n", "autre"),
            ("[1, 2]\n", "racine"),
            ("graine: -1\n", "graine"),
            ("graine: abc\n", "graine"),
            ("latence: 3\n", "latence"),
            ("latence:\n  vitesse: 3\n", "vitesse"),
            ("pannes: 3\n", "pannes"),
            ("pannes: [3]\n", "pannes[0]"),
            ("pannes:\n  - {effet: muet}\n", "declencheur"),
            ("pannes:\n  - {declencheur: toujours}\n", "effet"),
            (
                "pannes:\n  - {declencheur: toujours, effet: muet, x: 1}\n",
                "x",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: muet, repetition: 3}\n",
                "repetition",
            ),
            (
                "pannes:\n  - {declencheur: {apres_messages: x}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {a: 1, b: 2}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: 3, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {operation: 3}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {toujours: 1}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {muet: 1}}\n",
                "effet",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: 3}}\n",
                "erreur_rpc",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {message: m}}}\n",
                "tag",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: 3}}}\n",
                "tag",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: in-use, message: 3}}}\n",
                "message",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: in-use, z: 3}}}\n",
                "z",
            ),
            ("quirks: 3\n", "quirks"),
            ("quirks:\n  zzz: 3\n", "zzz"),
            ("quirks:\n  capacites: 3\n", "capacites"),
            ("quirks:\n  capacites: [3]\n", "capacites"),
            ("quirks:\n  versions_base: [true]\n", "versions_base"),
            ("quirks:\n  avec_candidate: oui\n", "avec_candidate"),
            ("quirks:\n  running_modifiable: 1\n", "running_modifiable"),
            ("quirks:\n  prefixe_reponse: 1\n", "prefixe_reponse"),
            ("quirks:\n  attributs_reponse: [[a]]\n", "attributs_reponse"),
            (
                "quirks:\n  attributs_reponse: [[a, 1]]\n",
                "attributs_reponse",
            ),
            ("quirks:\n  attributs_reponse: [a]\n", "attributs_reponse"),
        ];
        for (text, fragment) in case {
            let field = value_error(text);
            assert!(
                field.as_deref().is_some_and(|c| c.contains(fragment)),
                "{text:?} -> {field:?}, attendu un champ contenant {fragment:?}"
            );
        }
    }

    #[test]
    fn generator_small_targets() {
        for target in 0..=40usize {
            let (config, schema) = ConfigGenerator {
                target_lines: target,
                seed: 5,
            }
            .generate();
            let lines = config.serialize_indented().lines().count();
            assert!(
                lines >= target.min(7) && lines <= target + 9,
                "cible {target} : {lines}"
            );
            assert_eq!(schema.lists.len(), 1);
            if target <= 1 {
                assert!(config.children.is_empty());
                assert_eq!(lines, 1);
            } else {
                assert_eq!(config.children.len(), 1);
            }
        }
    }

    #[test]
    fn generator_line_count_exact_or_minor_excess() {
        // A complete entry takes 6 lines, `<data>` and `<interfaces>` take 4: the remainder of the
        // division by 6 gives the overshoot (0 for a remainder of 0, 3, 4 or 5).
        for target in 10..=70usize {
            let (config, _) = ConfigGenerator {
                target_lines: target,
                seed: 8,
            }
            .generate();
            let lines = config.serialize_indented().lines().count();
            let expected = match (target - 4) % 6 {
                1 | 2 => target + 3 - (target - 4) % 6,
                _ => target,
            };
            assert_eq!(lines, expected, "cible {target}");
        }
    }

    #[test]
    fn generator_leaves_of_entries() {
        // 4 + 6 (full) + 3 (remainder 3: an entry with one leaf) lines.
        let (config, _) = ConfigGenerator {
            target_lines: 13,
            seed: 1,
        }
        .generate();
        let entries = &config.children[0].children;
        let leaves: Vec<usize> = entries.iter().map(|e| e.children.len()).collect();
        assert_eq!(leaves, vec![4, 1]);
        let names: Vec<&str> = entries[0]
            .children
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(names, vec!["name", "mtu", "description", "actif"]);
        // Remainder 4: an entry with 2 leaves (name, mtu); remainder 5: 3 leaves.
        for (target, expected) in [(8usize, vec![2usize]), (9, vec![3])] {
            let (config, _) = ConfigGenerator {
                target_lines: target,
                seed: 1,
            }
            .generate();
            let f: Vec<usize> = config.children[0]
                .children
                .iter()
                .map(|e| e.children.len())
                .collect();
            assert_eq!(f, expected, "cible {target}");
        }
    }

    #[test]
    fn generator_distinct_keys() {
        let (config, _) = ConfigGenerator {
            target_lines: 500,
            seed: 2,
        }
        .generate();
        let names: Vec<Option<&str>> = config.children[0]
            .children
            .iter()
            .map(|e| e.children.first().and_then(|n| n.text.as_deref()))
            .collect();
        let unique_constraints: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(unique_constraints.len(), names.len());
        assert!(names.iter().all(Option::is_some));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn yaml_j2_reads_quirks_and_step() {
        let outcome = Behaviors::from_yaml_j2(
            "pannes:\n  - {declencheur: {etape: {operation: commit, etape: applique}}, effet: muet}\nquirks:\n  avec_confirmed_commit: false\n  avec_validate: false\n  ignorer_minuteur: true\n",
        );
        let (c, j2) = outcome.unwrap();
        assert_eq!(
            c.outages[0].trigger,
            Trigger::Step {
                operation: "commit".into(),
                step: OperationStep::Applied
            }
        );
        assert_eq!(
            j2,
            QuirksJ2 {
                with_confirmed_commit: Some(false),
                with_validate: Some(false),
                ignore_timer: Some(true)
            }
        );
    }
}
