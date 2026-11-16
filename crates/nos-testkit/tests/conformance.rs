//! Tests d'acceptation verrouillés de WP515T : kit de conformité des profils et niveaux de support
//! (`nos_testkit::conformance`, contrat WP502).
//!
//! Les tests ne s'appuient que sur l'API publique du contrat. Le serveur (`ServerDriver`) et
//! l'équipement (`DeviceProbe`) sont remplacés par de **faux** qui partagent un même « monde »
//! (configuration JSON RFC 7951, journal des `Set` reçus, mutisme) et qui savent injecter chaque
//! défaut visé (plan faux, écriture perdue, résidu, non-atomicité, écart non vu, serveur bloqué...).
//! Les profils et fragments sont **inventés** et écrits à l'exécution dans des dossiers temporaires.
//! Ils échouent tant que WP515 n'est pas codé (`unimplemented!`).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nos_testkit::conformance::{
    DeviceAccess, ExpectedFragment, ObservedCapabilities, ProfilePath, VerificationTarget,
    KitControl, ReportEntry, CertificationState, ProfileRegistryState, SyncState, FragmentKit,
    DisplayedKind, ProfileIdentity, SECRET_WORDS, InformativeMeasures, ObservedModule, TargetNature,
    ProofLevel, SupportLevel, DisplayedOperation, OperationsFragment, OptionsAudit,
    ServerDriver, DisplayedPlan, SeenProfile, NotApplicableReason, ConformanceReport,
    ApplicationResult, ConfirmedCommitResult, ControlResult, TargetSummary, ObservedSchema,
    HumanSignature, DeviceProbe, RequestSource, TargetTransport, ValueToPath,
    DisplayedValue, ExpectedValue, Verdict, apply_human_signature, audit,
    compute_levels, canonical_xml, fingerprint_profile, profile_registry_state, execute_control,
    mask_secrets, update_registry, plan_equal_request, request_equal_fragment,
};
use nos_testkit::sim_gnmi::{
    ControlPath, SimulatedDecision, SetRequest, ControlItem, TestkitError, FutureKit,
    UpdateControl, CapturedGnmiRequest, RpcGnmi, SecretGnmi, ControlValue,
    TlsControlVerification, encode_set_request,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

type Res = Result<(), Box<dyn Error>>;
type Setting = fn(&mut State);
type Edit = fn(&mut Value);

const TIMESTAMP: &str = "2026-11-13T09:00:00Z";

// ---------------------------------------------------------------------------------------------
// Dossiers temporaires et fichiers
// ---------------------------------------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new() -> Result<Folder, std::io::Error> {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("nos-conformite-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path)?;
        Ok(Folder(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(base: &Path, relative: &str, content: &str) -> Result<(), std::io::Error> {
    let file = base.join(relative);
    if let Some(parent) = file.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(file, content)
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn read_registry(path: &Path) -> Result<Value, Box<dyn Error>> {
    let text = std::fs::read_to_string(path)?;
    Ok(yaml_serde::from_str::<Value>(&text)?)
}

// ---------------------------------------------------------------------------------------------
// Profils et fragments inventés
// ---------------------------------------------------------------------------------------------

const GNMI_PROFILE: &str = "\
name: banc-gnmi
brand: inventee
model: simulee
family: test
software_versions: [\"1.0\"]
support_level: communautaire
transport:
  type: gnmi
  port: 9339
  encoding: json_ietf
  origin: openconfig
  read_paths: [\"/interfaces\"]
  required_models: [\"openconfig-interfaces\"]
  recognition: [\"openconfig-interfaces\"]
modules:
  source: capacites-gnmi
  departure: [\"openconfig-interfaces\"]
write_strategy:
  type: set-gnmi
conformance_kit:
  fragments: [\"fragments/interface.yaml\"]
";

const NETCONF_PROFILE: &str = "\
name: banc-netconf
brand: inventee
model: simulee
family: test
support_level: communautaire
recognition: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]
transport: { type: netconf, port: 830 }
modules: { source: get-schema, departure: [\"modele-test\"] }
target_datastore: candidate
defaults_mode: trim
read_filters: ['<configuration xmlns=\"urn:exemple:test\"/>']
write_strategy:
  type: candidate-commit
  confirmed_commit: { timeout_s: 120, persist: false }
";

const FRAGMENT_INTERFACE: &str = "\
format: 1
name: interface-mtu
description: \"Règle le MTU d'une interface de test puis la supprime.\"
origin: openconfig
apply:
  deletions:
    - \"/interfaces/interface[name=Ethernet7]\"
  updates:
    - path: \"/interfaces/interface[name=Ethernet1]/config\"
      value: { name: Ethernet1, mtu: 9000 }
expected:
  - path: \"/interfaces/interface[name=Ethernet1]/config/mtu\"
    value: 9000
  - path: \"/interfaces/interface[name=Ethernet9]\"
    absent: true
return_to_empty:
  deletions: [\"/interfaces/interface[name=Ethernet1]\"]
invalid:
  updates:
    - path: \"/interfaces/interface[name=Ethernet1]/config/mtu\"
      value: \"pas-un-entier\"
";

const FRAGMENT_WITHOUT_RETURN_NOR_INVALID: &str = "\
format: 1
name: interface-mtu
origin: openconfig
apply:
  updates:
    - path: \"/interfaces/interface[name=Ethernet1]/config\"
      value: { name: Ethernet1, mtu: 9000 }
expected:
  - path: \"/interfaces/interface[name=Ethernet1]/config/mtu\"
    value: 9000
";

fn config_initial() -> Value {
    json!({
        "interfaces": { "interface": [
            { "name": "Ethernet2", "config": { "name": "Ethernet2", "mtu": 1500 } },
            { "name": "Ethernet3", "config": { "name": "Ethernet3", "mtu": 1500 } }
        ] }
    })
}

// ---------------------------------------------------------------------------------------------
// Chemins et modèle JSON du faux équipement
// ---------------------------------------------------------------------------------------------

fn internal_error(reason: impl Into<String>) -> TestkitError {
    TestkitError::Internal {
        reason: reason.into(),
    }
}

fn element(segment: &str) -> Result<ControlItem, TestkitError> {
    let (name, mut remains) = match segment.find('[') {
        Some(i) => (&segment[..i], &segment[i..]),
        None => (segment, ""),
    };
    let mut keys = BTreeMap::new();
    while let Some(r) = remains.strip_prefix('[') {
        let end = r
            .find(']')
            .ok_or_else(|| internal_error("crochet non fermé"))?;
        let (k, v) = r[..end]
            .split_once('=')
            .ok_or_else(|| internal_error("clé sans valeur"))?;
        keys.insert(k.to_string(), v.to_string());
        remains = &r[end + 1..];
    }
    Ok(ControlItem {
        name: name.to_string(),
        keys,
    })
}

/// Analyse `[origin:]/a/b[k=v]`. `origin` (s'il est donné) l'emporte sur celle du texte.
fn path(text: &str, origin: Option<&str>) -> Result<ControlPath, TestkitError> {
    let (origine_texte, body) = match text.find(':') {
        Some(i) if !text.starts_with('/') => (Some(text[..i].to_string()), &text[i + 1..]),
        _ => (None, text),
    };
    let mut elements = Vec::new();
    for segment in body.split('/').filter(|s| !s.is_empty()) {
        elements.push(element(segment)?);
    }
    Ok(ControlPath {
        origin: origin.map(str::to_string).or(origine_texte),
        elements,
    })
}

fn key_matches(entry: &Value, keys: &BTreeMap<String, String>) -> bool {
    keys.iter().all(|(k, v)| match entry.get(k) {
        Some(Value::String(s)) => s == v,
        Some(other) => other.to_string().as_str() == v.as_str(),
        None => false,
    })
}

fn merge_into(target: &mut Value, source: &Value) {
    match (target.as_object_mut(), source.as_object()) {
        (Some(c), Some(s)) => {
            for (k, v) in s {
                match c.get_mut(k) {
                    Some(e) if e.is_object() && v.is_object() => merge_into(e, v),
                    _ => {
                        c.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        _ => *target = source.clone(),
    }
}

fn put(node: &mut Value, elems: &[ControlItem], value: &Value, merge: bool) {
    let Some((head, remains)) = elems.split_first() else {
        if merge {
            merge_into(node, value);
        } else {
            *node = value.clone();
        }
        return;
    };
    if !node.is_object() {
        *node = json!({});
    }
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if head.keys.is_empty() {
        let child = obj.entry(head.name.clone()).or_insert(Value::Null);
        put(child, remains, value, merge);
        return;
    }
    let list = obj.entry(head.name.clone()).or_insert_with(|| json!([]));
    if !list.is_array() {
        *list = json!([]);
    }
    let Some(tab) = list.as_array_mut() else {
        return;
    };
    let position = match tab.iter().position(|e| key_matches(e, &head.keys)) {
        Some(i) => i,
        None => {
            let mut new = serde_json::Map::new();
            for (k, v) in &head.keys {
                new.insert(k.clone(), Value::String(v.clone()));
            }
            tab.push(Value::Object(new));
            tab.len() - 1
        }
    };
    if let Some(entry) = tab.get_mut(position) {
        put(entry, remains, value, merge);
    }
}

fn delete(node: &mut Value, elems: &[ControlItem], residual: bool) {
    let Some((head, remains)) = elems.split_first() else {
        return;
    };
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if head.keys.is_empty() {
        if remains.is_empty() {
            obj.remove(&head.name);
        } else if let Some(child) = obj.get_mut(&head.name) {
            delete(child, remains, residual);
        }
        return;
    }
    let Some(tab) = obj.get_mut(&head.name).and_then(Value::as_array_mut) else {
        return;
    };
    if remains.is_empty() {
        if residual {
            // Défaut injecté : ne retire que la sous-arborescence `config` (l'entrée reste).
            for e in tab.iter_mut().filter(|e| key_matches(e, &head.keys)) {
                if let Some(o) = e.as_object_mut() {
                    o.remove("config");
                }
            }
        } else {
            tab.retain(|e| !key_matches(e, &head.keys));
        }
    } else if let Some(entry) = tab.iter_mut().find(|e| key_matches(e, &head.keys)) {
        delete(entry, remains, residual);
    }
}

fn clean(node: &mut Value) {
    match node {
        Value::Object(o) => {
            for (_, v) in o.iter_mut() {
                clean(v);
            }
            o.retain(|_, v| !matches!(v, Value::Array(a) if a.is_empty()) && v != &json!({}));
        }
        Value::Array(a) => {
            for v in a.iter_mut() {
                clean(v);
            }
        }
        _ => {}
    }
}

fn invert_lists(node: &mut Value) {
    match node {
        Value::Array(a) => {
            a.reverse();
            for e in a.iter_mut() {
                invert_lists(e);
            }
        }
        Value::Object(o) => {
            for (_, e) in o.iter_mut() {
                invert_lists(e);
            }
        }
        _ => {}
    }
}

/// Règle de validation du faux équipement : la feuille `mtu` doit être un nombre.
fn value_invalid(c: &ControlPath, value: &Value) -> bool {
    let leaf_mtu = c.elements.last().is_some_and(|e| e.name == "mtu");
    (leaf_mtu && !value.is_number())
        || value
            .as_object()
            .and_then(|o| o.get("mtu"))
            .is_some_and(|m| !m.is_number())
}

fn falsify(value: &Value, active: bool) -> Value {
    if !active {
        return value.clone();
    }
    match value {
        Value::Object(o) => Value::Object(
            o.iter()
                .map(|(k, v)| {
                    if k == "mtu" {
                        (k.clone(), json!(1500))
                    } else {
                        (k.clone(), falsify(v, true))
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Le monde partagé : faux équipement, faux serveur
// ---------------------------------------------------------------------------------------------

/// Défauts injectables (tous faux par défaut : monde nominal).
#[derive(Clone, Default)]
struct Defaults {
    plan_false_value: bool,
    request_also_false: bool,
    plan_reverse_order: bool,
    set_during_plan: bool,
    set_duplicated: bool,
    blind_log: bool,
    lost_writing: bool,
    residual_deletion: bool,
    not_atomic: bool,
    accepted_invalid: bool,
    elsewhere_denial: bool,
    reading_unstable: bool,
    read_latency_ms: u64,
    blind_sync: bool,
    always_out_of_sync: bool,
    server_blocked_if_silent: bool,
    server_unavailable_if_silent: bool,
    schema_in_error: bool,
    schema_incomplete: bool,
    capabilities_in_error: bool,
    commit_not_announced: bool,
    commit_not_undone: bool,
    trim_ignore: bool,
    reading_in_error: bool,
    leak: Option<String>,
}

struct State {
    config: Value,
    copy: Value,
    log: Vec<CapturedGnmiRequest>,
    silent: bool,
    last_out_of_band: Option<String>,
    reads: u32,
    capabilities: ObservedCapabilities,
    d: Defaults,
}

impl State {
    fn write_log(&mut self, bytes: Vec<u8>, decision: SimulatedDecision) {
        if self.d.blind_log {
            return;
        }
        let number_value = u64::try_from(self.log.len()).unwrap_or(0) + 1;
        self.log.push(CapturedGnmiRequest {
            number_value,
            connection: 1,
            rpc: RpcGnmi::Set,
            received_to_ns: 0,
            bytes,
            user: Some("testeur".to_string()),
            authenticated: true,
            decision,
        });
    }

    fn apply_ops(
        &mut self,
        ops: &OperationsFragment,
        origin: Option<&str>,
        stop_invalid: bool,
    ) -> Result<(), TestkitError> {
        let residual = self.d.residual_deletion;
        for s in &ops.deletions {
            let c = path(s, origin)?;
            delete(&mut self.config, &c.elements, residual);
            clean(&mut self.config);
        }
        for (list, merge) in [(&ops.replacements, false), (&ops.updates, true)] {
            for op in list {
                let c = path(&op.path, origin)?;
                if stop_invalid && value_invalid(&c, &op.value) {
                    return Ok(());
                }
                put(&mut self.config, &c.elements, &op.value, merge);
            }
        }
        Ok(())
    }

    fn first_invalid(
        ops: &OperationsFragment,
        origin: Option<&str>,
    ) -> Result<Option<String>, TestkitError> {
        for op in ops.replacements.iter().chain(&ops.updates) {
            let c = path(&op.path, origin)?;
            if value_invalid(&c, &op.value) {
                return Ok(Some(c.to_string()));
            }
        }
        Ok(None)
    }

    /// Un `Set` arrive à l'équipement. `Ok(Err(message))` : refusé par la cible.
    fn receive_set(
        &mut self,
        ops: &OperationsFragment,
        origin: Option<&str>,
    ) -> Result<Result<(), String>, TestkitError> {
        let fake = self.d.plan_false_value && self.d.request_also_false;
        let request = request_since(ops, origin, fake)?;
        let bytes = encode_set_request(&request)?;
        if let (Some(cur_path), false) = (
            Self::first_invalid(ops, origin)?,
            self.d.accepted_invalid,
        ) {
            if self.d.not_atomic {
                self.apply_ops(ops, origin, true)?;
            }
            let code = if self.d.elsewhere_denial { 13 } else { 3 };
            self.write_log(
                bytes,
                SimulatedDecision::Status {
                    code,
                    applied_one: false,
                },
            );
            let message = if self.d.elsewhere_denial {
                "erreur interne de la cible".to_string()
            } else {
                format!("INVALID_ARGUMENT : opération update {cur_path} refusée")
            };
            return Ok(Err(message));
        }
        if !self.d.lost_writing {
            self.apply_ops(ops, origin, false)?;
        }
        self.write_log(bytes.clone(), SimulatedDecision::Processed);
        if self.d.set_duplicated {
            self.write_log(bytes, SimulatedDecision::Processed);
        }
        Ok(Ok(()))
    }
}

fn request_since(
    ops: &OperationsFragment,
    origin: Option<&str>,
    fake: bool,
) -> Result<SetRequest, TestkitError> {
    let mut request = SetRequest::default();
    for s in &ops.deletions {
        request.deletions.push(path(s, origin)?);
    }
    for (list, target) in [
        (&ops.replacements, &mut request.replacements),
        (&ops.updates, &mut request.updates),
    ] {
        for op in list {
            let bytes = serde_json::to_vec(&falsify(&op.value, fake))
                .map_err(|e| internal_error(e.to_string()))?;
            target.push(UpdateControl {
                path: path(&op.path, origin)?,
                value: ControlValue::JsonIetf(bytes),
            });
        }
    }
    Ok(request)
}

fn plan_from(
    ops: &OperationsFragment,
    origin: Option<&str>,
    d: &Defaults,
) -> Result<DisplayedPlan, TestkitError> {
    let mut operations = Vec::new();
    for s in &ops.deletions {
        operations.push(DisplayedOperation {
            kind: DisplayedKind::Deletion,
            path: path(s, origin)?,
            value: None,
        });
    }
    for (list, kind) in [
        (&ops.replacements, DisplayedKind::Replacement),
        (&ops.updates, DisplayedKind::Update),
    ] {
        for op in list {
            operations.push(DisplayedOperation {
                kind,
                path: path(&op.path, origin)?,
                value: Some(DisplayedValue::Json(falsify(
                    &op.value,
                    d.plan_false_value,
                ))),
            });
        }
    }
    if d.plan_reverse_order {
        operations.reverse();
    }
    Ok(DisplayedPlan {
        operations,
        xml: None,
    })
}

struct World {
    state: Mutex<State>,
}

impl World {
    fn new(transport: TargetTransport) -> World {
        let capabilities = match transport {
            TargetTransport::Gnmi => ObservedCapabilities {
                capabilities: vec![
                    "encodage:JSON".to_string(),
                    "encodage:JSON_IETF".to_string(),
                    "openconfig-interfaces:2.4.3".to_string(),
                ],
                default_modes: Vec::new(),
            },
            TargetTransport::Netconf => ObservedCapabilities {
                capabilities: vec![
                    "urn:ietf:params:netconf:capability:candidate:1.0".to_string(),
                    "urn:ietf:params:netconf:capability:confirmed-commit:1.1".to_string(),
                    "urn:ietf:params:netconf:capability:with-defaults:1.0".to_string(),
                ],
                default_modes: vec!["report-all".to_string(), "trim".to_string()],
            },
        };
        World {
            state: Mutex::new(State {
                config: config_initial(),
                copy: config_initial(),
                log: Vec::new(),
                silent: false,
                last_out_of_band: None,
                reads: 0,
                capabilities,
                d: Defaults::default(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct FakeServer {
    world: Arc<World>,
}

impl FakeServer {
    /// Si la cible est muette : un serveur nominal rend une erreur de délai vite ; un serveur
    /// défaillant se bloque.
    async fn guard_silent(&self) -> Result<(), TestkitError> {
        let (silent, blocked) = {
            let e = self.world.lock();
            (e.silent, e.d.server_blocked_if_silent)
        };
        if !silent {
            return Ok(());
        }
        if blocked {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        Err(TestkitError::TimeoutExceeded {
            operation: "équipement muet".to_string(),
        })
    }
}

impl ServerDriver for FakeServer {
    fn sync_from<'a>(&'a self, _device: &'a str) -> FutureKit<'a, ()> {
        Box::pin(async move {
            self.guard_silent().await?;
            let mut e = self.world.lock();
            e.copy = e.config.clone();
            Ok(())
        })
    }

    fn display_plan<'a>(
        &'a self,
        _device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, DisplayedPlan> {
        Box::pin(async move {
            self.guard_silent().await?;
            let mut e = self.world.lock();
            if e.d.set_during_plan {
                // Défaut : « afficher » écrit réellement.
                let _ = e.receive_set(operations, origin)?;
            }
            plan_from(operations, origin, &e.d)
        })
    }

    fn apply<'a>(
        &'a self,
        _device: &'a str,
        operations: &'a OperationsFragment,
        origin: Option<&'a str>,
    ) -> FutureKit<'a, ApplicationResult> {
        Box::pin(async move {
            self.guard_silent().await?;
            let mut e = self.world.lock();
            let plan = plan_from(operations, origin, &e.d)?;
            match e.receive_set(operations, origin)? {
                Ok(()) => {
                    if !e.d.lost_writing {
                        e.copy = e.config.clone();
                    }
                    let message = match &e.d.leak {
                        Some(f) => format!("accepté ({f})"),
                        None => "accepté".to_string(),
                    };
                    Ok(ApplicationResult {
                        plan,
                        success: true,
                        message,
                    })
                }
                Err(message) => Ok(ApplicationResult {
                    plan,
                    success: false,
                    message,
                }),
            }
        })
    }

    fn read_config<'a>(&'a self, _device: &'a str) -> FutureKit<'a, Value> {
        Box::pin(async move {
            self.guard_silent().await?;
            Ok(self.world.lock().copy.clone())
        })
    }

    fn verify_sync<'a>(&'a self, _device: &'a str) -> FutureKit<'a, SyncState> {
        Box::pin(async move {
            self.guard_silent().await?;
            let e = self.world.lock();
            if e.d.blind_sync {
                return Ok(SyncState::InSync);
            }
            if e.d.always_out_of_sync {
                return Ok(SyncState::OutOfSync {
                    drifts: vec!["/interfaces".to_string()],
                });
            }
            if e.config == e.copy {
                Ok(SyncState::InSync)
            } else {
                Ok(SyncState::OutOfSync {
                    drifts: vec![
                        e.last_out_of_band
                            .clone()
                            .unwrap_or_else(|| "/".to_string()),
                    ],
                })
            }
        })
    }

    fn available<'a>(&'a self) -> FutureKit<'a, bool> {
        Box::pin(async move {
            let e = self.world.lock();
            Ok(!(e.silent && e.d.server_unavailable_if_silent))
        })
    }
}

struct FakeProbe {
    world: Arc<World>,
    nature: TargetNature,
}

impl DeviceProbe for FakeProbe {
    fn nature(&self) -> TargetNature {
        self.nature
    }

    fn capabilities<'a>(&'a self) -> FutureKit<'a, ObservedCapabilities> {
        Box::pin(async move {
            let e = self.world.lock();
            if e.d.capabilities_in_error {
                let reason = match &e.d.leak {
                    Some(f) => format!("certificat refusé ({f})"),
                    None => "certificat refusé".to_string(),
                };
                return Err(TestkitError::Tls { reason });
            }
            Ok(e.capabilities.clone())
        })
    }

    fn read<'a>(&'a self, _paths: &'a [String]) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let (latency, in_error, value) = {
                let mut e = self.world.lock();
                e.reads += 1;
                let mut v = e.config.clone();
                if e.d.reading_unstable && e.reads.is_multiple_of(2) {
                    invert_lists(&mut v);
                }
                (e.d.read_latency_ms, e.d.reading_in_error, v)
            };
            if latency > 0 {
                tokio::time::sleep(Duration::from_millis(latency)).await;
            }
            if in_error {
                return Err(TestkitError::Transport {
                    reason: "lecture impossible".to_string(),
                });
            }
            Ok(value)
        })
    }

    fn read_schema<'a>(&'a self) -> FutureKit<'a, ObservedSchema> {
        Box::pin(async move {
            let e = self.world.lock();
            if e.d.schema_in_error {
                let reason = match &e.d.leak {
                    Some(f) => format!("source injoignable (authentification {f})"),
                    None => "source injoignable".to_string(),
                };
                return Err(TestkitError::Transport { reason });
            }
            if e.d.schema_incomplete {
                return Ok(ObservedSchema {
                    modules: vec![ObservedModule {
                        name: "autre-module".to_string(),
                        revision: None,
                    }],
                });
            }
            Ok(ObservedSchema {
                modules: vec![
                    ObservedModule {
                        name: "modele-test".to_string(),
                        revision: None,
                    },
                    ObservedModule {
                        name: "openconfig-interfaces".to_string(),
                        revision: Some("2.4.3".to_string()),
                    },
                ],
            })
        })
    }

    fn read_with_defaults<'a>(&'a self, mode: &'a str) -> FutureKit<'a, Value> {
        Box::pin(async move {
            let complete = json!({ "interfaces": { "interface": [
                { "name": "Ethernet2", "config": { "name": "Ethernet2", "mtu": 1500, "enabled": true } }
            ] } });
            let reduced = json!({ "interfaces": { "interface": [
                { "name": "Ethernet2", "config": { "name": "Ethernet2", "mtu": 1500 } }
            ] } });
            let ignore = self.world.lock().d.trim_ignore;
            if mode == "trim" && !ignore {
                Ok(reduced)
            } else {
                Ok(complete)
            }
        })
    }

    fn confirmed_commit<'a>(&'a self, _timeout_s: u32) -> FutureKit<'a, ConfirmedCommitResult> {
        Box::pin(async move {
            let e = self.world.lock();
            Ok(ConfirmedCommitResult {
                announcement: !e.d.commit_not_announced,
                undone_only: !e.d.commit_not_announced && !e.d.commit_not_undone,
            })
        })
    }

    fn requests_received<'a>(&'a self) -> FutureKit<'a, Option<RequestSource>> {
        Box::pin(async move {
            if self.nature == TargetNature::TestkitSimulator {
                Ok(Some(RequestSource::Gnmi(
                    self.world.lock().log.clone(),
                )))
            } else {
                Ok(None)
            }
        })
    }

    fn modify_out_of_band<'a>(
        &'a self,
        text_path: &'a str,
        value: &'a Value,
    ) -> FutureKit<'a, ()> {
        Box::pin(async move {
            let c = path(text_path, None)?;
            let mut e = self.world.lock();
            put(&mut e.config, &c.elements, value, false);
            e.last_out_of_band = Some(text_path.to_string());
            Ok(())
        })
    }

    fn render_silent<'a>(&'a self, silent: bool) -> FutureKit<'a, ()> {
        Box::pin(async move {
            self.world.lock().silent = silent;
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Le banc : profil sur disque + faux + options
// ---------------------------------------------------------------------------------------------

struct Bench {
    folder: Folder,
    profile: ProfilePath,
    seen: SeenProfile,
    target: VerificationTarget,
    world: Arc<World>,
    probe: FakeProbe,
    server: FakeServer,
    options: OptionsAudit,
}

fn access(transport: TargetTransport) -> DeviceAccess {
    let mut a = DeviceAccess::new("equipement-test", transport, "127.0.0.1:9339");
    a.user = Some("testeur".to_string());
    a.variable_password = Some("NOS_VARIABLE_MOT_DE_PASSE_TEST".to_string());
    a.verification_tls = Some(TlsControlVerification::Fingerprint("ab".repeat(32)));
    a.fingerprint_host_key = Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string());
    a
}

fn target_of(nature: TargetNature, transport: TargetTransport) -> VerificationTarget {
    match nature {
        TargetNature::TestkitSimulator => VerificationTarget::TestkitSimulator(access(transport)),
        TargetNature::ImageBuilder => VerificationTarget::ImageBuilder {
            image: "banc:1.0".to_string(),
            access: access(transport),
        },
        TargetNature::RealHardware => VerificationTarget::RealHardware {
            reference: "inv-0001".to_string(),
            access: access(transport),
        },
    }
}

fn test_options() -> OptionsAudit {
    OptionsAudit {
        timestamp: Some(TIMESTAMP.to_string()),
        control_timeout: Duration::from_secs(8),
        silent_timeout: Duration::from_millis(400),
        ..OptionsAudit::by_default()
    }
}

impl Bench {
    fn gnmi(nature: TargetNature) -> Result<Bench, Box<dyn Error>> {
        Bench::new(TargetTransport::Gnmi, nature, "banc-gnmi", GNMI_PROFILE, true)
    }

    fn netconf(nature: TargetNature, profile_yaml: &str) -> Result<Bench, Box<dyn Error>> {
        Bench::new(
            TargetTransport::Netconf,
            nature,
            "banc-netconf",
            profile_yaml,
            false,
        )
    }

    fn new(
        transport: TargetTransport,
        nature: TargetNature,
        name: &str,
        profile_yaml: &str,
        with_fragment: bool,
    ) -> Result<Bench, Box<dyn Error>> {
        let folder = Folder::new()?;
        let root = folder.path().join("profils").join(name);
        write(&root, "profil.yaml", profile_yaml)?;
        if with_fragment {
            write(&root, "fragments/interface.yaml", FRAGMENT_INTERFACE)?;
        }
        let profile = ProfilePath::new(&root);
        let seen = SeenProfile::read(&profile)?;
        let world = Arc::new(World::new(transport));
        Ok(Bench {
            folder,
            profile,
            seen,
            target: target_of(nature, transport),
            probe: FakeProbe {
                world: Arc::clone(&world),
                nature,
            },
            server: FakeServer {
                world: Arc::clone(&world),
            },
            world,
            options: test_options(),
        })
    }

    fn set(&self, f: impl FnOnce(&mut State)) {
        f(&mut self.world.lock());
    }

    fn root(&self) -> &Path {
        self.profile.folder()
    }

    fn registry(&self) -> PathBuf {
        self.folder.path().join("profils").join("registre.yaml")
    }

    async fn control(&self, c: KitControl) -> Result<ControlResult, TestkitError> {
        execute_control(
            c,
            &self.profile,
            &self.seen,
            &self.target,
            &self.probe,
            &self.server,
            &self.options,
        )
        .await
    }

    async fn audit(&self) -> Result<ConformanceReport, TestkitError> {
        self.audit_on(&self.profile).await
    }

    async fn audit_on(&self, profile: &ProfilePath) -> Result<ConformanceReport, TestkitError> {
        audit(
            profile,
            &self.target,
            &self.probe,
            &self.server,
            &self.options,
        )
        .await
    }

    fn set_count(&self) -> usize {
        self.world.lock().log.len()
    }
}

// ---------------------------------------------------------------------------------------------
// Rapports de synthèse (sans passer par un audit)
// ---------------------------------------------------------------------------------------------

fn outcome(c: KitControl, verdict: Verdict) -> ControlResult {
    let not_applicable = verdict == Verdict::NotApplicable;
    ControlResult {
        control: c,
        verdict,
        reason_not_applicable: not_applicable.then_some(NotApplicableReason::UndeclaredFunction),
        proof_level: (c == KitControl::Kit06 && verdict == Verdict::Succeeded)
            .then_some(ProofLevel::ReceivedBytes),
        duration_ms: 5,
        diagnostic: "contrôle simulé".to_string(),
        proofs: Vec::new(),
    }
}

fn all_succeeded() -> Vec<ControlResult> {
    KitControl::all()
        .into_iter()
        .map(|c| outcome(c, Verdict::Succeeded))
        .collect()
}

fn with_verdict(
    mut list: Vec<ControlResult>,
    c: KitControl,
    verdict: Verdict,
) -> Vec<ControlResult> {
    list.retain(|r| r.control != c);
    list.push(outcome(c, verdict));
    list.sort_by_key(|r| r.control);
    list
}

fn entry(
    name: &str,
    fingerprint: &str,
    nature: TargetNature,
    checks: Vec<ControlResult>,
    partial: bool,
) -> ReportEntry {
    ReportEntry {
        timestamp: TIMESTAMP.to_string(),
        profile: ProfileIdentity {
            name: name.to_string(),
            path: format!("profils/{name}"),
            fingerprint_sha256: fingerprint.to_string(),
        },
        target: TargetSummary {
            nature,
            transport: TargetTransport::Gnmi,
            address: "127.0.0.1:9339".to_string(),
            reference: match nature {
                TargetNature::TestkitSimulator => None,
                TargetNature::ImageBuilder => Some("banc:1.0".to_string()),
                TargetNature::RealHardware => Some("inv-0001".to_string()),
            },
        },
        checks,
        level_declared: Some(SupportLevel::Simulator),
        measures: InformativeMeasures::default(),
        partial,
    }
}

fn report_summary(
    name: &str,
    fingerprint: &str,
    nature: TargetNature,
    checks: Vec<ControlResult>,
    partial: bool,
) -> Result<ConformanceReport, TestkitError> {
    ConformanceReport::build(entry(name, fingerprint, nature, checks, partial))
}

fn registry_entry(name: &str, level: &str, fingerprint: &str, signature: bool) -> String {
    let mut text = format!(
        "  {name}:\n    level: {level}\n    fingerprint_profile: \"{fingerprint}\"\n    version_kit: \"0.0.0\"\n    date: \"2026-01-01T00:00:00Z\"\n    target: image-constructeur\n    rapport_sha256: \"{}\"\n    controles: {{ reussis: 12, echoues: 0, non_applicables: 2 }}\n    a_revalider: false\n",
        "b".repeat(64)
    );
    if signature {
        text.push_str(&format!(
            "    signature_humaine:\n      signer: \"Camille Test\"\n      date: \"2026-02-01T10:00:00Z\"\n      fingerprint_profile: \"{fingerprint}\"\n      fingerprint_report: \"{}\"\n",
            "c".repeat(64)
        ));
    }
    text
}

fn yaml_registry(entries: &[String]) -> String {
    format!("version_format: 1\nprofiles:\n{}", entries.concat())
}

// =============================================================================================
// Fragments (format et confinement)
// =============================================================================================

// exigence: BRIEF-PROD-4
// exigence: BRIEF-SEC-1
#[test]
fn k00_fragments_format_and_confinement() -> Res {
    let f = FragmentKit::from_yaml(FRAGMENT_INTERFACE, "interface.yaml")?;
    assert_eq!(f.name, "interface-mtu");
    assert_eq!(f.origin.as_deref(), Some("openconfig"));
    assert_eq!(
        f.apply.deletions,
        vec!["/interfaces/interface[name=Ethernet7]".to_string()]
    );
    assert_eq!(f.apply.updates.len(), 1);
    assert_eq!(
        f.apply.updates.first().map(|v| v.value.clone()),
        Some(json!({ "name": "Ethernet1", "mtu": 9000 }))
    );
    assert_eq!(f.expected.len(), 2);
    assert_eq!(
        f.expected.first(),
        Some(&ExpectedFragment {
            path: "/interfaces/interface[name=Ethernet1]/config/mtu".to_string(),
            value: ExpectedValue::Present(json!(9000)),
        })
    );
    assert_eq!(
        f.expected.get(1).map(|a| a.value.clone()),
        Some(ExpectedValue::Absent)
    );
    assert!(f.return_to_empty.is_some());
    assert!(f.invalid.is_some());

    // Champ inconnu, `value` et `absent` ensemble, noms de secret : refusés.
    let unknown = format!("{FRAGMENT_INTERFACE}champ_inconnu: 1\n");
    assert!(FragmentKit::from_yaml(&unknown, "a.yaml").is_err());
    let two = FRAGMENT_INTERFACE.replace("    absent: true", "    value: 1\n    absent: true");
    assert!(FragmentKit::from_yaml(&two, "a.yaml").is_err());
    for word in ["mot_de_passe", "secret", "cle_privee", "jeton"] {
        let with_secret = format!("{FRAGMENT_INTERFACE}{word}: valeur-de-test-123\n");
        assert!(
            FragmentKit::from_yaml(&with_secret, "a.yaml").is_err(),
            "{word}"
        );
    }

    // Plus de 1 000 opérations : refusé.
    let mut bulk = String::from("format: 1\nname: gros\napply:\n  updates:\n");
    for i in 0..1001 {
        bulk.push_str(&format!(
            "    - path: \"/interfaces/interface[name=E{i}]/config\"\n      value: {{ name: E{i} }}\n"
        ));
    }
    bulk.push_str("expected: []\n");
    assert!(FragmentKit::from_yaml(&bulk, "gros.yaml").is_err());

    // Confinement : `..`, fichier absent, dossier au lieu d'un fichier.
    let folder = Folder::new()?;
    let root = folder.path().join("profils").join("p");
    write(&root, "fragments/ok.yaml", FRAGMENT_INTERFACE)?;
    write(folder.path(), "hors.yaml", FRAGMENT_INTERFACE)?;
    let profile = ProfilePath::new(&root);
    let load = FragmentKit::do_load(&profile, "fragments/ok.yaml")?;
    assert_eq!(load.name, "interface-mtu");
    assert!(matches!(
        FragmentKit::do_load(&profile, "../../hors.yaml"),
        Err(TestkitError::Fragment { .. })
    ));
    assert!(matches!(
        FragmentKit::do_load(&profile, "fragments/absent.yaml"),
        Err(TestkitError::Fragment { .. })
    ));
    assert!(FragmentKit::do_load(&profile, "fragments").is_err());
    Ok(())
}

// =============================================================================================
// Contrôles KIT-01 à KIT-14
// =============================================================================================

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k01_control_format_invalid() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    // Nominal : la lecture indépendante voit ce que le profil déclare.
    assert_eq!(bench.seen.name, "banc-gnmi");
    assert_eq!(bench.seen.transports.len(), 1);
    assert_eq!(
        bench.seen
            .transports
            .first()
            .map(|t| t.type_transport.as_str()),
        Some("gnmi")
    );
    assert_eq!(
        bench.seen.fragments,
        vec!["fragments/interface.yaml".to_string()]
    );
    assert_eq!(bench.seen.write_strategy.as_deref(), Some("set-gnmi"));
    let report = bench.audit().await?;
    assert_eq!(
        report.checks().first().map(|c| c.verdict),
        Some(Verdict::Succeeded)
    );

    let variants: Vec<(&str, String)> = vec![
        (
            "champ obligatoire manquant",
            GNMI_PROFILE.replace("name: banc-gnmi\n", ""),
        ),
        ("champ inconnu", format!("{GNMI_PROFILE}champ_inconnu: 1\n")),
        (
            "niveau invalide",
            GNMI_PROFILE.replace("communautaire", "platine"),
        ),
        (
            "transport et transports",
            format!(
                "{GNMI_PROFILE}transports: [{{ type: gnmi, port: 1, read_paths: [\"/a\"] }}]\n"
            ),
        ),
        (
            "stratégie incohérente",
            GNMI_PROFILE.replace("type: set-gnmi", "type: candidate-commit"),
        ),
        (
            "sans chemins de lecture",
            GNMI_PROFILE.replace("read_paths: [\"/interfaces\"]", "read_paths: []"),
        ),
        (
            "fragment déclaré absent",
            GNMI_PROFILE.replace("fragments/interface.yaml", "fragments/absent.yaml"),
        ),
        (
            "fragment qui sort du dossier",
            GNMI_PROFILE.replace("fragments/interface.yaml", "../x.yaml"),
        ),
        ("yaml illisible", "name: [pas fermé\n".to_string()),
    ];
    for (name, text) in &variants {
        let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
        write(bench.root(), "profil.yaml", text)?;
        let r = bench.audit().await?;
        let first = r.checks().first().map(|c| (c.control, c.verdict));
        assert_eq!(
            first,
            Some((KitControl::Kit01, Verdict::Failed)),
            "{name}"
        );
        // L'échec de KIT-01 arrête tout : les autres contrôles sont absents.
        assert_eq!(r.checks().len(), 1, "{name}");
        assert_eq!(r.exit_code(), 1, "{name}");
        assert_eq!(r.level_reached(), SupportLevel::Community, "{name}");
    }

    // La lecture seule refuse aussi les trois fautes de structure les plus nettes.
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    for text in [&variants[0].1, &variants[1].1, &variants[2].1] {
        write(bench.root(), "profil.yaml", text)?;
        assert!(matches!(
            SeenProfile::read(&bench.profile),
            Err(TestkitError::Profile { .. })
        ));
    }
    // Fichier de profil trop gros (plus de 1 Mio).
    let bulk = format!("{GNMI_PROFILE}# {}\n", "x".repeat(1024 * 1024 + 16));
    write(bench.root(), "profil.yaml", &bulk)?;
    assert!(SeenProfile::read(&bench.profile).is_err());
    // Dossier de profil introuvable : erreur du kit, pas un rapport.
    let absent = ProfilePath::new(&bench.folder.path().join("profils").join("inexistant"));
    assert!(bench.audit_on(&absent).await.is_err());
    Ok(())
}

// exigence: BRIEF-PROD-4
// exigence: BRIEF-SEC-1
#[tokio::test]
async fn k02_control_cleanliness_secret_present() -> Res {
    let secret = "Zx9-valeur-connue";
    let dirty_items: Vec<(&str, &str, String)> = vec![
        (
            "yang constructeur",
            "ancien.yang",
            "module x { namespace urn:x; prefix x; }\n".to_string(),
        ),
        (
            "clé privée PEM",
            "cles/cle.pem",
            // En-tête coupé en deux : le vérificateur juridique refuse l'en-tête entier dans le dépôt.
            concat!(
                "-----BEGIN ",
                "PRIVATE KEY-----\nAAAA\n-----END ",
                "PRIVATE KEY-----\n"
            )
            .to_string(),
        ),
        (
            "clé privée OpenSSH",
            "cles/id",
            concat!(
                "-----BEGIN OPENSSH ",
                "PRIVATE KEY-----\nAAAA\n-----END OPENSSH ",
                "PRIVATE KEY-----\n"
            )
            .to_string(),
        ),
        (
            "champ mot_de_passe",
            "notes.yaml",
            "mot_de_passe: valeur-de-test-123\n".to_string(),
        ),
        (
            "champ jeton",
            "notes.yaml",
            "jeton: valeur-de-test-123\n".to_string(),
        ),
        (
            "secret connu",
            "LISEZMOI.md",
            format!("connexion avec {secret} sur le banc\n"),
        ),
    ];
    let own = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = own.control(KitControl::Kit02).await?;
    assert_eq!(r.verdict, Verdict::Succeeded);

    for (name, file, content) in &dirty_items {
        let mut bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
        bench.options.secrets_known = vec![SecretGnmi::new(secret)];
        write(bench.root(), file, content)?;
        let r = bench.control(KitControl::Kit02).await?;
        assert_eq!(r.verdict, Verdict::Failed, "{name}");
        // Le diagnostic ne recopie ni le secret, ni la valeur du champ.
        let text = format!("{} {:?}", r.diagnostic, r);
        assert!(!text.contains(secret), "{name}");
        assert!(!text.contains("valeur-de-test-123"), "{name}");
    }
    // Chaque mot de la liste unique est refusé comme nom de champ (même liste que le masquage).
    for word in SECRET_WORDS {
        let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
        write(
            bench.root(),
            "parametres.yaml",
            &format!("{word}: valeur-de-test-123\n"),
        )?;
        let r = bench.control(KitControl::Kit02).await?;
        assert_eq!(r.verdict, Verdict::Failed, "{word}");
    }
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k03_control_incoherent_capabilities() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = bench.control(KitControl::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Succeeded);

    // Modèle requis absent de ce que la cible annonce.
    bench.set(|e| {
        e.capabilities
            .capabilities
            .retain(|c| !c.starts_with("openconfig-interfaces"));
    });
    let r = bench.control(KitControl::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    // Encodage `JSON_IETF` absent.
    bench.set(|e| {
        e.capabilities.capabilities = vec![
            "openconfig-interfaces:2.4.3".to_string(),
            "encodage:JSON".to_string(),
        ];
    });
    let r = bench.control(KitControl::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    // Certificat refusé : échec du contrôle, pas une erreur du kit.
    bench.set(|e| e.d.capabilities_in_error = true);
    let r = bench.control(KitControl::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Failed);

    // NETCONF : la `recognition` du profil doit figurer dans les capacités annoncées.
    let nc = Bench::netconf(TargetNature::ImageBuilder, NETCONF_PROFILE)?;
    let r = nc.control(KitControl::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Succeeded);
    nc.set(|e| e.capabilities.capabilities.retain(|c| !c.contains("candidate")));
    let r = nc.control(KitControl::Kit03).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k04_control_source_models_missing() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = bench.control(KitControl::Kit04).await?;
    assert_eq!(r.verdict, Verdict::Succeeded);

    bench.set(|e| e.d.schema_in_error = true);
    let r = bench.control(KitControl::Kit04).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    assert!(!r.diagnostic.is_empty());

    bench.set(|e| {
        e.d.schema_in_error = false;
        e.d.schema_incomplete = true;
    });
    let r = bench.control(KitControl::Kit04).await?;
    assert_eq!(r.verdict, Verdict::Failed);

    // `get-schema` : le module de `departure` doit être rendu.
    let nc = Bench::netconf(TargetNature::ImageBuilder, NETCONF_PROFILE)?;
    assert_eq!(
        nc.control(KitControl::Kit04).await?.verdict,
        Verdict::Succeeded
    );
    nc.set(|e| e.d.schema_incomplete = true);
    assert_eq!(
        nc.control(KitControl::Kit04).await?.verdict,
        Verdict::Failed
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k05_control_read_not_idempotent() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = bench.control(KitControl::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Succeeded);

    // Deux lectures dont l'ordre des entrées de liste change : échec (strict par défaut).
    bench.set(|e| e.d.reading_unstable = true);
    let r = bench.control(KitControl::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    assert!(!r.diagnostic.is_empty());

    // Deux lectures vides ne prouvent rien : échec aussi.
    bench.set(|e| {
        e.d.reading_unstable = false;
        e.config = json!({});
        e.copy = json!({});
    });
    let r = bench.control(KitControl::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Failed);

    // Une lecture qui échoue : échec du contrôle.
    bench.set(|e| {
        e.config = config_initial();
        e.d.reading_in_error = true;
    });
    let r = bench.control(KitControl::Kit05).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    Ok(())
}

fn default_plan_false(e: &mut State) {
    e.d.plan_false_value = true;
}

fn default_plan_and_request_false(e: &mut State) {
    e.d.plan_false_value = true;
    e.d.request_also_false = true;
}

fn default_plan_order(e: &mut State) {
    e.d.plan_reverse_order = true;
}

fn default_display_written(e: &mut State) {
    e.d.set_during_plan = true;
}

fn default_two_set(e: &mut State) {
    e.d.set_duplicated = true;
}

fn default_log_empty(e: &mut State) {
    e.d.blind_log = true;
}

fn default_write_lost(e: &mut State) {
    e.d.lost_writing = true;
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn k06_control_plan_differs_from_request() -> Res {
    // Nominal sur le simulateur : preuve par les octets reçus.
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = bench.control(KitControl::Kit06).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);
    assert_eq!(r.proof_level, Some(ProofLevel::ReceivedBytes));
    assert!(!r.proofs.is_empty());
    assert!(
        bench.set_count() >= 1,
        "au moins un Set reçu pour l'application"
    );

    // Nominal sur une image : la preuve est celle de l'effet, écrite comme telle.
    let image = Bench::gnmi(TargetNature::ImageBuilder)?;
    let r = image.control(KitControl::Kit06).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);
    assert_eq!(r.proof_level, Some(ProofLevel::RereadEffect));

    // Défauts, sur le simulateur.
    let defaults: Vec<(&str, Setting)> = vec![
        ("plan affiché différent de la requête", default_plan_false),
        (
            "plan et requête faux de la même façon",
            default_plan_and_request_false,
        ),
        ("plan dans un autre ordre", default_plan_order),
        ("afficher écrit", default_display_written),
        ("deux Set pour une application", default_two_set),
        ("journal vide", default_log_empty),
        ("écriture perdue", default_write_lost),
    ];
    for (name, set) in defaults {
        let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
        bench.set(set);
        let r = bench.control(KitControl::Kit06).await?;
        assert_eq!(r.verdict, Verdict::Failed, "{name}");
        // Le diagnostic ne contient jamais une valeur de configuration.
        assert!(!r.diagnostic.contains("9000"), "{name} : {}", r.diagnostic);
        assert!(!r.diagnostic.contains("1500"), "{name} : {}", r.diagnostic);
    }
    // L'écart de valeur nomme le chemin fautif.
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    bench.set(default_plan_false);
    let r = bench.control(KitControl::Kit06).await?;
    assert!(r.diagnostic.contains("Ethernet1"), "{}", r.diagnostic);

    // Image : une écriture perdue est vue par la relecture de l'effet.
    let image = Bench::gnmi(TargetNature::ImageBuilder)?;
    image.set(default_write_lost);
    let r = image.control(KitControl::Kit06).await?;
    assert_eq!(r.verdict, Verdict::Failed);

    // Sans fragment : donnée absente du profil.
    let without = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let mut seen = without.seen.clone();
    seen.fragments.clear();
    let r = execute_control(
        KitControl::Kit06,
        &without.profile,
        &seen,
        &without.target,
        &without.probe,
        &without.server,
        &without.options,
    )
    .await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::AbsentProfileData)
    );
    Ok(())
}

fn fragment_ops() -> OperationsFragment {
    OperationsFragment {
        deletions: vec!["/interfaces/interface[name=Ethernet7]".to_string()],
        replacements: Vec::new(),
        updates: vec![ValueToPath {
            path: "/interfaces/interface[name=Ethernet1]/config".to_string(),
            value: json!({ "name": "Ethernet1", "mtu": 9000 }),
        }],
    }
}

fn request_nominal(origin: Option<&str>, value: &Value) -> Result<SetRequest, TestkitError> {
    Ok(SetRequest {
        path_prefix: None,
        deletions: vec![path("/interfaces/interface[name=Ethernet7]", origin)?],
        replacements: Vec::new(),
        updates: vec![UpdateControl {
            path: path("/interfaces/interface[name=Ethernet1]/config", origin)?,
            value: ControlValue::JsonIetf(
                serde_json::to_vec(value).map_err(|e| internal_error(e.to_string()))?,
            ),
        }],
    })
}

fn plan_nominal(
    origin: Option<&str>,
    value: DisplayedValue,
) -> Result<DisplayedPlan, TestkitError> {
    Ok(DisplayedPlan {
        operations: vec![
            DisplayedOperation {
                kind: DisplayedKind::Deletion,
                path: path("/interfaces/interface[name=Ethernet7]", origin)?,
                value: None,
            },
            DisplayedOperation {
                kind: DisplayedKind::Update,
                path: path("/interfaces/interface[name=Ethernet1]/config", origin)?,
                value: Some(value),
            },
        ],
        xml: None,
    })
}

fn request_array(value: &Value) -> Result<SetRequest, TestkitError> {
    Ok(SetRequest {
        path_prefix: None,
        deletions: Vec::new(),
        replacements: Vec::new(),
        updates: vec![UpdateControl {
            path: path("/a/b", None)?,
            value: ControlValue::JsonIetf(
                serde_json::to_vec(value).map_err(|e| internal_error(e.to_string()))?,
            ),
        }],
    })
}

// exigence: BRIEF-SIG-1
#[test]
fn k06b_comparison_plan_request_and_fragment() -> Res {
    let op = Some("openconfig");
    let value = json!({ "name": "Ethernet1", "mtu": 9000 });
    let permute = json!({ "mtu": 9000, "name": "Ethernet1" });
    let fragment = fragment_ops();
    let plan = plan_nominal(op, DisplayedValue::Json(value.clone()))?;

    // Nominal : l'ordre des clés d'un objet ne compte pas.
    let received = request_nominal(op, &permute)?;
    assert_eq!(plan_equal_request(&plan, &received, &fragment, op), Ok(()));
    assert_eq!(request_equal_fragment(&received, &fragment, op), Ok(()));

    // Valeur différente : écart, avec le chemin et sans la valeur.
    let other = request_nominal(op, &json!({ "name": "Ethernet1", "mtu": 1500 }))?;
    let Err(diagnostic) = plan_equal_request(&plan, &other, &fragment, op) else {
        return Err("une valeur différente doit être refusée".into());
    };
    assert!(diagnostic.contains("Ethernet1"), "{diagnostic}");
    assert!(
        !diagnostic.contains("1500") && !diagnostic.contains("9000"),
        "{diagnostic}"
    );
    assert!(request_equal_fragment(&other, &fragment, op).is_err());

    // Ordre des opérations du plan : `delete` puis `update`.
    let mut inverse = plan.clone();
    inverse.operations.reverse();
    assert!(plan_equal_request(&inverse, &received, &fragment, op).is_err());

    // Nombre d'opérations.
    let mut extra = request_nominal(op, &value)?;
    extra
        .deletions
        .push(path("/interfaces/interface[name=Ethernet8]", op)?);
    assert!(plan_equal_request(&plan, &extra, &fragment, op).is_err());
    assert!(request_equal_fragment(&extra, &fragment, op).is_err());
    let mut in_less = request_nominal(op, &value)?;
    in_less.deletions.clear();
    assert!(plan_equal_request(&plan, &in_less, &fragment, op).is_err());

    // Chemin : comparaison structurelle (l'origine `native` vaut l'absence d'origine).
    let without_origin = request_nominal(None, &value)?;
    let plan_native = plan_nominal(Some("native"), DisplayedValue::Json(value.clone()))?;
    assert_eq!(
        plan_equal_request(&plan_native, &without_origin, &fragment, None),
        Ok(())
    );
    // Une autre origine est un écart.
    let other_origin = request_nominal(Some("rfc7951"), &value)?;
    assert!(request_equal_fragment(&other_origin, &fragment, op).is_err());
    // Une autre clé de liste est un écart.
    let mut other_key = request_nominal(op, &value)?;
    other_key.deletions = vec![path("/interfaces/interface[name=Ethernet99]", op)?];
    assert!(request_equal_fragment(&other_key, &fragment, op).is_err());

    // L'ordre des éléments d'un tableau compte.
    let array = OperationsFragment {
        deletions: Vec::new(),
        replacements: Vec::new(),
        updates: vec![ValueToPath {
            path: "/a/b".to_string(),
            value: json!({ "x": [1, 2] }),
        }],
    };
    assert_eq!(
        request_equal_fragment(&request_array(&json!({ "x": [1, 2] }))?, &array, None),
        Ok(())
    );
    assert!(
        request_equal_fragment(&request_array(&json!({ "x": [2, 1] }))?, &array, None).is_err()
    );

    // Valeur masquée : jamais acceptée sans comparaison à la valeur du fragment.
    let masked = plan_nominal(op, DisplayedValue::Masked)?;
    assert_eq!(plan_equal_request(&masked, &received, &fragment, op), Ok(()));
    assert!(plan_equal_request(&masked, &other, &fragment, op).is_err());
    let empty_fragment = OperationsFragment::default();
    assert!(plan_equal_request(&masked, &received, &empty_fragment, op).is_err());

    // Plan en texte (gNMI) : une ligne par opération, ligne inconnue refusée.
    let text = "delete openconfig:/interfaces/interface[name=Ethernet7]\n\
                 update openconfig:/interfaces/interface[name=Ethernet1]/config {\"mtu\":9000,\"name\":\"Ethernet1\"}\n";
    let lu = DisplayedPlan::from_gnmi_text(text)?;
    assert_eq!(lu.operations.len(), 2);
    assert_eq!(
        lu.operations.first().map(|o| o.kind),
        Some(DisplayedKind::Deletion)
    );
    assert_eq!(
        lu.operations.get(1).map(|o| o.kind),
        Some(DisplayedKind::Update)
    );
    assert_eq!(
        lu.operations.get(1).and_then(|o| o.value.clone()),
        Some(DisplayedValue::Json(value))
    );
    let expected = path("/interfaces/interface[name=Ethernet7]", op)?;
    assert!(
        lu.operations
            .first()
            .is_some_and(|o| o.path.equivalent(&expected))
    );
    assert!(matches!(
        DisplayedPlan::from_gnmi_text("delete tout le reste"),
        Err(TestkitError::Protocol { .. })
    ));

    // XML : forme canonique (espaces, attributs, préfixes de noms).
    let a = canonical_xml(r#"<config xmlns="urn:ex"><a x="1" y="2">v</a></config>"#)?;
    let b = canonical_xml("<config xmlns=\"urn:ex\">\n  <a y=\"2\" x=\"1\">v</a>\n</config>")?;
    let c = canonical_xml(r#"<p:config xmlns:p="urn:ex"><p:a x="1" y="2">v</p:a></p:config>"#)?;
    let d = canonical_xml(r#"<config xmlns="urn:ex"><a x="1" y="2">w</a></config>"#)?;
    assert_eq!(a, b);
    assert_eq!(a, c);
    assert_ne!(a, d);
    assert!(matches!(
        canonical_xml("<a><b></a>"),
        Err(TestkitError::Protocol { .. })
    ));
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k07_control_deletion_residue() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let prior = bench.world.lock().config.clone();
    let r = bench.control(KitControl::Kit07).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);
    // Aucune configuration n'est laissée sur l'équipement.
    assert_eq!(bench.world.lock().config, prior);

    // Suppression qui laisse un résidu orphelin.
    let dirty = Bench::gnmi(TargetNature::TestkitSimulator)?;
    dirty.set(|e| e.d.residual_deletion = true);
    let r = dirty.control(KitControl::Kit07).await?;
    assert_eq!(r.verdict, Verdict::Failed);

    // Fragment sans `return_to_empty` : donnée absente du profil.
    let without = Bench::gnmi(TargetNature::TestkitSimulator)?;
    write(
        without.root(),
        "fragments/interface.yaml",
        FRAGMENT_WITHOUT_RETURN_NOR_INVALID,
    )?;
    let r = without.control(KitControl::Kit07).await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::AbsentProfileData)
    );
    Ok(())
}

fn default_non_atomic(e: &mut State) {
    e.d.not_atomic = true;
}

fn default_accepted_invalid(e: &mut State) {
    e.d.accepted_invalid = true;
}

fn default_denial_elsewhere(e: &mut State) {
    e.d.elsewhere_denial = true;
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k08_control_atomicity_violation_detected() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let prior = bench.world.lock().config.clone();
    let r = bench.control(KitControl::Kit08).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);
    assert_eq!(bench.world.lock().config, prior);
    // Au moins l'application seule et la transaction refusée ont été reçues.
    assert!(bench.set_count() >= 2);

    let defaults: Vec<(&str, Setting)> = vec![
        ("changement partiel laissé", default_non_atomic),
        ("transaction invalide acceptée", default_accepted_invalid),
        (
            "refus qui ne vise pas l'opération invalide",
            default_denial_elsewhere,
        ),
    ];
    for (name, set) in defaults {
        let dirty = Bench::gnmi(TargetNature::TestkitSimulator)?;
        dirty.set(set);
        let r = dirty.control(KitControl::Kit08).await?;
        assert_eq!(r.verdict, Verdict::Failed, "{name}");
    }

    // Fragment sans `invalid` : donnée absente du profil.
    let without = Bench::gnmi(TargetNature::TestkitSimulator)?;
    write(
        without.root(),
        "fragments/interface.yaml",
        FRAGMENT_WITHOUT_RETURN_NOR_INVALID,
    )?;
    let r = without.control(KitControl::Kit08).await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::AbsentProfileData)
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k09_control_confirmed_commit_missing() -> Res {
    let bench = Bench::netconf(TargetNature::ImageBuilder, NETCONF_PROFILE)?;
    assert!(bench.seen.confirmed_commit);
    let r = bench.control(KitControl::Kit09).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);

    // Déclaré par le profil mais non annoncé par la cible.
    bench.set(|e| e.d.commit_not_announced = true);
    assert_eq!(
        bench.control(KitControl::Kit09).await?.verdict,
        Verdict::Failed
    );
    // Annoncé mais non défait seul dans le délai.
    bench.set(|e| {
        e.d.commit_not_announced = false;
        e.d.commit_not_undone = true;
    });
    assert_eq!(
        bench.control(KitControl::Kit09).await?.verdict,
        Verdict::Failed
    );

    // Profil sans commit confirmé : fonction non déclarée (ne compte pas comme contrôle manquant).
    let without = Bench::netconf(
        TargetNature::ImageBuilder,
        &NETCONF_PROFILE.replace("  confirmed_commit: { timeout_s: 120, persist: false }\n", ""),
    )?;
    assert!(!without.seen.confirmed_commit);
    let r = without.control(KitControl::Kit09).await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::UndeclaredFunction)
    );
    // Un profil gNMI non plus.
    let gnmi = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = gnmi.control(KitControl::Kit09).await?;
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::UndeclaredFunction)
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k10_control_drift_not_detected() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = bench.control(KitControl::Kit10).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);
    // Le kit a bien écrit hors bande, directement sur l'équipement.
    assert!(bench.world.lock().last_out_of_band.is_some());

    // Le serveur ne voit jamais l'écart.
    let blind = Bench::gnmi(TargetNature::TestkitSimulator)?;
    blind.set(|e| e.d.blind_sync = true);
    assert_eq!(
        blind.control(KitControl::Kit10).await?.verdict,
        Verdict::Failed
    );
    // L'état de départ n'est pas « en synchro » : le défaut est nommé, ce n'est pas une preuve.
    let departure = Bench::gnmi(TargetNature::TestkitSimulator)?;
    departure.set(|e| e.d.always_out_of_sync = true);
    assert_eq!(
        departure.control(KitControl::Kit10).await?.verdict,
        Verdict::Failed
    );

    // Sans fragment : pas de chemin sûr à modifier.
    let without = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let mut seen = without.seen.clone();
    seen.fragments.clear();
    let r = execute_control(
        KitControl::Kit10,
        &without.profile,
        &seen,
        &without.target,
        &without.probe,
        &without.server,
        &without.options,
    )
    .await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::AbsentProfileData)
    );
    Ok(())
}

// exigence: RFC6243-2.1.3-MUST-1
// exigence: RFC6243-2.1.3-MUST-2
// exigence: RFC6243-2.1.3-MUST-3
// exigence: RFC6243-2.1.3-MUST-4
// exigence: RFC6243-2.2.3-MUST-1
// exigence: RFC6243-2.3.1-MUST-1
// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k11_control_with_defaults_false() -> Res {
    let bench = Bench::netconf(TargetNature::ImageBuilder, NETCONF_PROFILE)?;
    assert_eq!(bench.seen.defaults_mode.as_deref(), Some("trim"));
    let r = bench.control(KitControl::Kit11).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);

    // Le mode déclaré n'est pas annoncé par la cible (`with-defaults` de la RFC 6243).
    bench.set(|e| e.capabilities.default_modes = vec!["report-all".to_string()]);
    assert_eq!(
        bench.control(KitControl::Kit11).await?.verdict,
        Verdict::Failed
    );
    // Annoncé mais non respecté : `trim` rend quand même les valeurs par défaut.
    bench.set(|e| {
        e.capabilities.default_modes = vec!["report-all".to_string(), "trim".to_string()];
        e.d.trim_ignore = true;
    });
    assert_eq!(
        bench.control(KitControl::Kit11).await?.verdict,
        Verdict::Failed
    );

    // `report-all` déclaré : la cible doit rendre toutes les valeurs par défaut.
    let ra = Bench::netconf(
        TargetNature::ImageBuilder,
        &NETCONF_PROFILE.replace("defaults_mode: trim", "defaults_mode: report-all"),
    )?;
    assert_eq!(ra.seen.defaults_mode.as_deref(), Some("report-all"));
    assert_eq!(
        ra.control(KitControl::Kit11).await?.verdict,
        Verdict::Succeeded
    );

    // Profil gNMI, ou profil sans `defaults_mode` : fonction non déclarée.
    let gnmi = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let r = gnmi.control(KitControl::Kit11).await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::UndeclaredFunction)
    );
    let without = Bench::netconf(
        TargetNature::ImageBuilder,
        &NETCONF_PROFILE.replace("defaults_mode: trim\n", ""),
    )?;
    let r = without.control(KitControl::Kit11).await?;
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::UndeclaredFunction)
    );
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn k12_control_resilience_failure_silent() -> Res {
    // Nominal : le serveur rend une erreur de délai, reste disponible, la cible est remise en voix.
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let start = Instant::now();
    let r = bench.control(KitControl::Kit12).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);
    assert!(start.elapsed() < Duration::from_secs(30));
    assert!(
        !bench.world.lock().silent,
        "la cible doit être remise en voix"
    );

    // Serveur qui ne répond plus : le contrôle conclut à l'échec dans ses délais.
    let blocked = Bench::gnmi(TargetNature::TestkitSimulator)?;
    blocked.set(|e| e.d.server_blocked_if_silent = true);
    let start = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(40), blocked.control(KitControl::Kit12))
        .await
        .map_err(|_| "KIT-12 s'est lui-même bloqué sur un serveur muet")??;
    assert_eq!(r.verdict, Verdict::Failed);
    assert!(
        start.elapsed() < Duration::from_secs(30),
        "le délai du contrôle doit être tenu"
    );
    assert!(
        !blocked.world.lock().silent,
        "la cible est remise en voix même après un échec"
    );

    // Serveur qui tombe pendant le mutisme.
    let fall = Bench::gnmi(TargetNature::TestkitSimulator)?;
    fall.set(|e| e.d.server_unavailable_if_silent = true);
    let r = fall.control(KitControl::Kit12).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    assert!(!fall.world.lock().silent);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k13_control_openconfig_unsupported() -> Res {
    let mut bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    // Profil sans section `openconfig` : fonction non déclarée.
    assert!(bench.seen.openconfig_functions.is_empty());
    let r = bench.control(KitControl::Kit13).await?;
    assert_eq!(r.verdict, Verdict::NotApplicable);
    assert_eq!(
        r.reason_not_applicable,
        Some(NotApplicableReason::UndeclaredFunction)
    );

    // Fonction déclarée et réellement prise en charge : le fragment s'applique et se relit.
    bench.seen.openconfig_functions = vec!["interfaces".to_string()];
    let r = bench.control(KitControl::Kit13).await?;
    assert_eq!(r.verdict, Verdict::Succeeded, "{}", r.diagnostic);

    // Fonction déclarée mais non prise en charge : l'écriture est acceptée puis ne se relit pas.
    bench.set(|e| e.d.lost_writing = true);
    let r = bench.control(KitControl::Kit13).await?;
    assert_eq!(r.verdict, Verdict::Failed);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k14_measure_performance_informative() -> Res {
    let mut bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    bench.set(|e| e.d.read_latency_ms = 200);
    bench.options.checks = Some(vec![KitControl::Kit14]);
    let report = bench.audit().await?;
    assert_eq!(report.checks().len(), 1);
    let kit14 = report.checks().first().map(|c| (c.control, c.verdict));
    assert_eq!(kit14, Some((KitControl::Kit14, Verdict::Succeeded)));
    let measure = report.measures().reading_complete_ms;
    assert!(measure.is_some_and(|ms| ms >= 150), "{measure:?}");
    // Une lecture lente n'est jamais bloquante ; l'audit est partiel.
    assert_eq!(report.exit_code(), 0);
    assert!(report.partial());
    assert_eq!(report.level_assigned(), None);

    // Même une lecture qui échoue ne fait pas échouer l'informatif.
    let letter_case = Bench::gnmi(TargetNature::TestkitSimulator)?;
    letter_case.set(|e| e.d.reading_in_error = true);
    let r = letter_case.control(KitControl::Kit14).await?;
    assert_ne!(r.verdict, Verdict::Failed);
    assert!(!KitControl::Kit14.mandatory());
    Ok(())
}

// =============================================================================================
// Niveaux de support
// =============================================================================================

const THREE_KINDS: [TargetNature; 3] = [
    TargetNature::TestkitSimulator,
    TargetNature::ImageBuilder,
    TargetNature::RealHardware,
];

fn assert_levels_expected(
    report: &ConformanceReport,
    reached: SupportLevel,
    assigned: Option<SupportLevel>,
    certification: CertificationState,
) {
    assert_eq!(report.level_reached(), reached);
    assert_eq!(report.level_assigned(), assigned);
    assert_eq!(report.certification(), certification);
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n01_community_status_on_simulator() -> Res {
    let bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    let report = bench.audit().await?;
    // Les 14 contrôles, dans l'ordre ; aucun échec ; les seuls « non applicable » sont des fonctions
    // non déclarées (un contrôle manquant ramènerait à `community` pour une autre raison).
    let codes: Vec<String> = report
        .checks()
        .iter()
        .map(|c| c.control.code())
        .collect();
    let expected_all: Vec<String> = KitControl::all().iter().map(KitControl::code).collect();
    assert_eq!(codes, expected_all);
    for c in report.checks() {
        assert_ne!(
            c.verdict,
            Verdict::Failed,
            "{} : {}",
            c.control.code(),
            c.diagnostic
        );
        if c.verdict == Verdict::NotApplicable {
            assert_eq!(
                c.reason_not_applicable,
                Some(NotApplicableReason::UndeclaredFunction)
            );
        }
    }
    assert!(!report.partial());
    assert_eq!(report.exit_code(), 0);
    assert_levels_expected(
        &report,
        SupportLevel::Community,
        Some(SupportLevel::Community),
        CertificationState::NoneEntry,
    );
    // Le plafond autonome du kit est `simulator`.
    assert_eq!(SupportLevel::autonomous_cap(), SupportLevel::Simulator);
    // Fonction pure : un simulateur du testkit ne dépasse jamais `community`.
    let levels = compute_levels(TargetNature::TestkitSimulator, &all_succeeded(), false);
    assert_eq!(
        levels,
        (
            SupportLevel::Community,
            Some(SupportLevel::Community),
            CertificationState::NoneEntry
        )
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n02_status_tested_simulator_on_image() -> Res {
    let bench = Bench::gnmi(TargetNature::ImageBuilder)?;
    let report = bench.audit().await?;
    for c in report.checks() {
        assert_ne!(
            c.verdict,
            Verdict::Failed,
            "{} : {}",
            c.control.code(),
            c.diagnostic
        );
    }
    assert_eq!(report.target().nature, TargetNature::ImageBuilder);
    assert_eq!(report.target().reference.as_deref(), Some("banc:1.0"));
    assert_levels_expected(
        &report,
        SupportLevel::Simulator,
        Some(SupportLevel::Simulator),
        CertificationState::NoneEntry,
    );
    // Image : la preuve de KIT-06 est celle de l'effet, écrite comme telle.
    let kit06 = report
        .checks()
        .iter()
        .find(|c| c.control == KitControl::Kit06);
    assert_eq!(
        kit06.and_then(|c| c.proof_level),
        Some(ProofLevel::RereadEffect)
    );
    let levels = compute_levels(TargetNature::ImageBuilder, &all_succeeded(), false);
    assert_eq!(
        levels,
        (
            SupportLevel::Simulator,
            Some(SupportLevel::Simulator),
            CertificationState::NoneEntry
        )
    );
    // Le niveau déclaré par le profil n'entre pas dans le calcul (`community` ici).
    assert_eq!(report.level_declared(), Some(SupportLevel::Community));
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n03_status_certified_requires_signature() -> Res {
    let bench = Bench::gnmi(TargetNature::RealHardware)?;
    let report = bench.audit().await?;
    // Matériel réel : `certifie` est proposé, jamais attribué ; l'état « proposée » = attente d'un humain.
    assert_levels_expected(
        &report,
        SupportLevel::Certified,
        None,
        CertificationState::Proposed,
    );
    assert_eq!(report.exit_code(), 0);
    let levels = compute_levels(TargetNature::RealHardware, &all_succeeded(), false);
    assert_eq!(
        levels,
        (SupportLevel::Certified, None, CertificationState::Proposed)
    );

    // Le registre garde son niveau et reçoit une proposition en attente de signature.
    let registry = bench.registry();
    let fingerprint = fingerprint_profile(&bench.profile)?;
    update_registry(&registry, &report)?;
    let v = read_registry(&registry)?;
    let entry = v["profils"]["banc-gnmi"].clone();
    assert_eq!(entry["niveau"], json!("communautaire"));
    assert_eq!(entry["proposition"]["niveau"], json!("certifie"));
    assert_eq!(entry["proposition"]["en_attente_signature"], json!(true));
    assert_eq!(
        entry["proposition"]["rapport_sha256"],
        json!(report.fingerprint_proposed()?)
    );
    assert!(entry.get("signature_humaine").is_none_or(Value::is_null));
    assert_eq!(
        profile_registry_state(&registry, "banc-gnmi", &fingerprint)?,
        ProfileRegistryState::UpToDate {
            level: SupportLevel::Community
        }
    );

    // La signature humaine est exigée : sans elle (ou avec une signature qui ne couvre pas
    // exactement ce rapport et ce profil), rien ne s'écrit.
    let prior = std::fs::read(&registry)?;
    let signature = HumanSignature {
        signer: "Camille Test".to_string(),
        date: "2026-11-20T10:00:00Z".to_string(),
        fingerprint_profile: fingerprint.clone(),
        fingerprint_report: report.fingerprint_proposed()?,
    };
    let authorized_list = vec!["Camille Test".to_string()];
    // Liste de signataires vide : refus (en J5 `certifie` reste manuel).
    assert!(matches!(
        apply_human_signature(&registry, &bench.profile, &signature, &[]),
        Err(TestkitError::Signature { .. })
    ));
    assert_eq!(std::fs::read(&registry)?, prior);
    // Signataire non autorisé.
    let other = vec!["Autre Personne".to_string()];
    assert!(matches!(
        apply_human_signature(&registry, &bench.profile, &signature, &other),
        Err(TestkitError::Signature { .. })
    ));
    assert_eq!(std::fs::read(&registry)?, prior);
    // Empreinte de rapport qui n'est pas celle de la proposition.
    let bad_report = HumanSignature {
        fingerprint_report: "0".repeat(64),
        ..signature.clone()
    };
    assert!(
        apply_human_signature(&registry, &bench.profile, &bad_report, &authorized_list).is_err()
    );
    assert_eq!(std::fs::read(&registry)?, prior);
    // Empreinte de profil qui n'est pas celle du dossier.
    let bad_profile = HumanSignature {
        fingerprint_profile: "0".repeat(64),
        ..signature.clone()
    };
    assert!(
        apply_human_signature(&registry, &bench.profile, &bad_profile, &authorized_list).is_err()
    );
    assert_eq!(std::fs::read(&registry)?, prior);
    // Profil modifié depuis l'audit : une signature correcte ne le certifie pas.
    write(bench.root(), "ajout-apres-audit.txt", "modification\n")?;
    assert!(apply_human_signature(&registry, &bench.profile, &signature, &authorized_list).is_err());
    assert_eq!(std::fs::read(&registry)?, prior);
    std::fs::remove_file(bench.root().join("ajout-apres-audit.txt"))?;

    // Signature complète d'une personne autorisée : `certifie`, signature consignée, proposition retirée.
    apply_human_signature(&registry, &bench.profile, &signature, &authorized_list)?;
    let v = read_registry(&registry)?;
    let entry = v["profils"]["banc-gnmi"].clone();
    assert_eq!(entry["niveau"], json!("certifie"));
    assert_eq!(
        entry["signature_humaine"]["signataire"],
        json!("Camille Test")
    );
    assert_eq!(
        entry["signature_humaine"]["fingerprint_profile"],
        json!(fingerprint)
    );
    assert!(entry.get("proposition").is_none_or(Value::is_null));
    assert_eq!(
        profile_registry_state(&registry, "banc-gnmi", &fingerprint)?,
        ProfileRegistryState::UpToDate {
            level: SupportLevel::Certified
        }
    );
    // Un nouvel audit réussi, même profil : `certifie` et sa signature restent.
    let new = bench.audit().await?;
    update_registry(&registry, &new)?;
    let v = read_registry(&registry)?;
    assert_eq!(v["profils"]["banc-gnmi"]["niveau"], json!("certifie"));
    assert_eq!(
        v["profils"]["banc-gnmi"]["signature_humaine"]["signataire"],
        json!("Camille Test")
    );

    // Le fichier `signature-certification.yaml` : quatre champs, rien d'autre.
    let yaml = format!(
        "signer: \"Camille Test\"\ndate: \"2026-11-20T10:00:00Z\"\nfingerprint_profile: \"{fingerprint}\"\nfingerprint_report: \"{}\"\n",
        "d".repeat(64)
    );
    let read_data = HumanSignature::from_yaml(&yaml)?;
    assert_eq!(read_data.signer, "Camille Test");
    assert_eq!(read_data.fingerprint_report, "d".repeat(64));
    assert!(HumanSignature::from_yaml(&format!("{yaml}champ_inconnu: 1\n")).is_err());
    assert!(
        HumanSignature::from_yaml(&yaml.replace("signer: \"Camille Test\"\n", "")).is_err()
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n04_mandatory_failure_lowers_status() -> Res {
    // Bout en bout : une écriture perdue fait échouer un contrôle obligatoire, sur chaque nature.
    for nature in THREE_KINDS {
        let bench = Bench::gnmi(nature)?;
        bench.set(|e| e.d.lost_writing = true);
        let report = bench.audit().await?;
        assert!(
            report
                .checks()
                .iter()
                .any(|c| c.control.mandatory() && c.verdict == Verdict::Failed)
        );
        assert_eq!(report.exit_code(), 1);
        assert_levels_expected(
            &report,
            SupportLevel::Community,
            Some(SupportLevel::Community),
            CertificationState::NoneEntry,
        );
    }

    // Fonction pure : chaque contrôle obligatoire en échec, sur chaque nature.
    for nature in THREE_KINDS {
        for c in KitControl::all()
            .into_iter()
            .filter(KitControl::mandatory)
        {
            let list = with_verdict(all_succeeded(), c, Verdict::Failed);
            let levels = compute_levels(nature, &list, false);
            assert_eq!(
                levels,
                (
                    SupportLevel::Community,
                    Some(SupportLevel::Community),
                    CertificationState::NoneEntry
                ),
                "{nature:?} {}",
                c.code()
            );
        }
    }
    // L'échec du seul contrôle informatif ne change rien (code de sortie 0, niveau gardé).
    let list = with_verdict(all_succeeded(), KitControl::Kit14, Verdict::Failed);
    let (reached, _, _) = compute_levels(TargetNature::ImageBuilder, &list, false);
    assert_eq!(reached, SupportLevel::Simulator);
    let report = report_summary(
        "p",
        &"a".repeat(64),
        TargetNature::ImageBuilder,
        list,
        false,
    )?;
    assert_eq!(report.exit_code(), 0);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn n05_control_missing_or_partial_lowers_status() -> Res {
    let community = (
        SupportLevel::Community,
        Some(SupportLevel::Community),
        CertificationState::NoneEntry,
    );
    // Non applicable pour une autre raison que « fonction non déclarée » : contrôle manquant.
    for reason in [
        NotApplicableReason::AbsentProfileData,
        NotApplicableReason::UnsuitableTarget,
    ] {
        let mut list = all_succeeded();
        list.retain(|r| r.control != KitControl::Kit07);
        list.push(ControlResult {
            reason_not_applicable: Some(reason),
            ..outcome(KitControl::Kit07, Verdict::NotApplicable)
        });
        list.sort_by_key(|r| r.control);
        assert_eq!(
            compute_levels(TargetNature::ImageBuilder, &list, false),
            community,
            "{reason:?}"
        );
        assert_eq!(
            compute_levels(TargetNature::RealHardware, &list, false),
            community,
            "{reason:?}"
        );
    }
    // Fonction non déclarée : le droit au niveau `simulator` reste.
    let list = with_verdict(all_succeeded(), KitControl::Kit09, Verdict::NotApplicable);
    assert_eq!(
        compute_levels(TargetNature::ImageBuilder, &list, false),
        (
            SupportLevel::Simulator,
            Some(SupportLevel::Simulator),
            CertificationState::NoneEntry
        )
    );
    // Contrôle obligatoire absent de la liste.
    let mut incomplete = all_succeeded();
    incomplete.retain(|r| r.control != KitControl::Kit13);
    assert_eq!(
        compute_levels(TargetNature::ImageBuilder, &incomplete, false),
        community
    );
    // Audit partiel : le registre n'est pas touché (rien n'est attribué).
    assert_eq!(
        compute_levels(TargetNature::ImageBuilder, &all_succeeded(), true),
        (
            SupportLevel::Community,
            None,
            CertificationState::NoneEntry
        )
    );
    assert_eq!(
        compute_levels(TargetNature::RealHardware, &all_succeeded(), true),
        (
            SupportLevel::Community,
            None,
            CertificationState::NoneEntry
        )
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn n06_nature_comes_from_probe() -> Res {
    // Un simulateur ne peut pas se faire passer pour une image (ni pour du matériel).
    let mut bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    for target in [
        target_of(TargetNature::ImageBuilder, TargetTransport::Gnmi),
        target_of(TargetNature::RealHardware, TargetTransport::Gnmi),
    ] {
        bench.target = target;
        assert!(matches!(
            bench.audit().await,
            Err(TestkitError::Configuration { .. })
        ));
    }
    // Et l'inverse : une cible « simulateur » devant une sonde d'image est refusée aussi.
    let mut image = Bench::gnmi(TargetNature::ImageBuilder)?;
    image.target = target_of(TargetNature::TestkitSimulator, TargetTransport::Gnmi);
    assert!(matches!(
        image.audit().await,
        Err(TestkitError::Configuration { .. })
    ));
    // Options invalides : secret trop court, délai nul, horodatage mal formé.
    let mut short = Bench::gnmi(TargetNature::TestkitSimulator)?;
    short.options.secrets_known = vec![SecretGnmi::new("xy!7")];
    let Err(error) = short.audit().await else {
        return Err("un secret de moins de 6 octets doit être refusé".into());
    };
    assert!(matches!(error, TestkitError::Configuration { .. }));
    assert!(!error.to_string().contains("xy!7"));
    assert!(short.options.verify().is_err());
    let mut null = test_options();
    null.control_timeout = Duration::ZERO;
    assert!(null.verify().is_err());
    let mut null = test_options();
    null.silent_timeout = Duration::ZERO;
    assert!(null.verify().is_err());
    let mut wrong = test_options();
    wrong.timestamp = Some("hier soir".to_string());
    assert!(wrong.verify().is_err());
    assert!(test_options().verify().is_ok());
    Ok(())
}

// =============================================================================================
// Rapports et registre
// =============================================================================================

fn forms(secret: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let json = serde_json::to_string(secret)?;
    let escaped = json.trim_matches('"').to_string();
    let mut percent = String::new();
    for b in secret.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            percent.push(char::from(b));
        } else {
            percent.push_str(&format!("%{b:02X}"));
        }
    }
    Ok(vec![secret.to_string(), escaped, percent])
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn r01_report_without_secret() -> Res {
    let s1 = "Pa\"ss\\w/rd&=+ 42";
    let s2 = "Mot\u{1}Passe-Test";
    let mut all_of_them = forms(s1)?;
    all_of_them.extend(forms(s2)?);
    let secrets = vec![SecretGnmi::new(s1), SecretGnmi::new(s2)];

    // Le faux serveur et la fausse cible laissent fuiter les secrets partout où ils le peuvent :
    // message d'application, erreur de négociation, erreur de schéma ; un fichier du profil en porte un.
    let leak = format!(
        "{} | jeton=autre-valeur-88 | password=valeur-non-declaree-77",
        all_of_them.join(" | ")
    );
    let mut bench = Bench::gnmi(TargetNature::TestkitSimulator)?;
    bench.options.secrets_known = secrets.clone();
    bench.set(|e| {
        e.d.leak = Some(leak);
        e.d.schema_in_error = true;
        e.d.capabilities_in_error = true;
    });
    write(
        bench.root(),
        "LISEZMOI.md",
        &format!("mot de passe du banc : {s1}\n"),
    )?;
    let report = bench.audit().await?;
    let json = report.to_json()?;
    let markdown = report.to_markdown();
    let debug = format!("{report:?}");
    for form in &all_of_them {
        assert!(!json.contains(form), "JSON : {form}");
        assert!(!markdown.contains(form), "Markdown : {form}");
        assert!(!debug.contains(form), "Debug : {form}");
    }
    for interdit in [
        "valeur-non-declaree-77",
        "autre-valeur-88",
        "NOS_VARIABLE_MOT_DE_PASSE_TEST",
    ] {
        assert!(!json.contains(interdit), "JSON : {interdit}");
        assert!(!markdown.contains(interdit), "Markdown : {interdit}");
    }
    for c in report.checks() {
        for form in &all_of_them {
            assert!(!c.diagnostic.contains(form));
            assert!(c.proofs.iter().all(|p| !p.summary.contains(form)));
        }
        // Les résumés de preuve sont bornés (2 048 caractères) et portent une empreinte.
        assert!(
            c.proofs
                .iter()
                .all(|p| p.summary.chars().count() <= 2048 && is_sha256(&p.sha256))
        );
    }
    // KIT-02 a vu le secret dans le profil ; le rapport l'écrit sans le recopier.
    let kit02 = report
        .checks()
        .iter()
        .find(|c| c.control == KitControl::Kit02);
    assert_eq!(kit02.map(|c| c.verdict), Some(Verdict::Failed));
    assert!(report.verify_without_secret(&secrets).is_ok());

    // `mask_secrets` : trois formes, mots de la liste unique jusqu'à la fin de ligne, secrets
    // trop courts ignorés.
    for form in &all_of_them {
        let masked = mask_secrets(&format!("avant {form} après"), &secrets);
        assert!(!masked.contains(form), "{form}");
        assert!(masked.contains("***"), "{form}");
        assert!(
            masked.starts_with("avant ") && masked.ends_with(" après"),
            "{masked}"
        );
    }
    let line = mask_secrets("user=a password=valeur-x-123\nsuite sans secret", &[]);
    assert!(!line.contains("valeur-x-123"), "{line}");
    assert!(line.contains("suite sans secret"), "{line}");
    for word in SECRET_WORDS {
        let m = mask_secrets(
            &format!("x {} = valeur-secrete-999", word.to_uppercase()),
            &[],
        );
        assert!(!m.contains("valeur-secrete-999"), "{word} : {m}");
    }
    let short = mask_secrets("le mot abc reste", &[SecretGnmi::new("abc")]);
    assert_eq!(short, "le mot abc reste");
    assert_eq!(mask_secrets("", &secrets), "");
    assert_eq!(
        mask_secrets("rien à cacher ici", &secrets),
        "rien à cacher ici"
    );

    // Un rapport dont un diagnostic porte un secret : refusé à la construction, ou écrit masqué.
    let mut list = all_succeeded();
    if let Some(r) = list.first_mut() {
        r.diagnostic = format!("échec avec {s1} et password=valeur-non-declaree-77");
    }
    match report_summary(
        "p",
        &"a".repeat(64),
        TargetNature::ImageBuilder,
        list,
        false,
    ) {
        Err(e) => assert!(matches!(e, TestkitError::Configuration { .. })),
        Ok(r) => {
            let text = format!("{}{}", r.to_json()?, r.to_markdown());
            assert!(!text.contains(s1));
            assert!(!text.contains("valeur-non-declaree-77"));
        }
    }
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn r02_update_registry_targeted() -> Res {
    let folder = Folder::new()?;
    let registry = folder.path().join("registre.yaml");
    let fingerprint = "e".repeat(64);
    let report = report_summary(
        "gamma-profil",
        &fingerprint,
        TargetNature::ImageBuilder,
        with_verdict(all_succeeded(), KitControl::Kit09, Verdict::NotApplicable),
        false,
    )?;

    // Registre absent : créé, version 1, une entrée.
    update_registry(&registry, &report)?;
    let v = read_registry(&registry)?;
    assert_eq!(v["version_format"], json!(1));
    let g = v["profils"]["gamma-profil"].clone();
    assert_eq!(g["niveau"], json!("simulateur"));
    assert_eq!(g["fingerprint_profile"], json!(fingerprint));
    assert_eq!(g["cible"], json!("image-constructeur"));
    assert_eq!(g["a_revalider"], json!(false));
    assert_eq!(g["controles"]["reussis"], json!(13));
    assert_eq!(g["controles"]["echoues"], json!(0));
    assert_eq!(g["controles"]["non_applicables"], json!(1));
    assert_eq!(
        g["rapport_sha256"],
        json!(sha_hex(report.to_json()?.as_bytes()))
    );
    assert!(g.get("signature_humaine").is_none_or(Value::is_null));

    // Registre déjà peuplé : les autres entrées gardent contenu et ordre.
    let a = "a".repeat(64);
    let b = "9".repeat(64);
    let text = yaml_registry(&[
        registry_entry("alpha-profil", "simulateur", &a, false),
        registry_entry("beta-profil", "communautaire", &b, false),
    ]);
    let populated = folder.path().join("peuple.yaml");
    std::fs::write(&populated, text)?;
    let prior = read_registry(&populated)?;
    update_registry(&populated, &report)?;
    let after = read_registry(&populated)?;
    assert_eq!(
        after["profils"]["alpha-profil"],
        prior["profils"]["alpha-profil"]
    );
    assert_eq!(
        after["profils"]["beta-profil"],
        prior["profils"]["beta-profil"]
    );
    assert_eq!(
        after["profils"]["gamma-profil"]["niveau"],
        json!("simulateur")
    );
    let file = std::fs::read_to_string(&populated)?;
    let (pa, problem, pg) = (
        file.find("alpha-profil:"),
        file.find("beta-profil:"),
        file.find("gamma-profil:"),
    );
    assert!(pa.is_some() && problem.is_some() && pg.is_some());
    assert!(
        pa < problem && problem < pg,
        "l'ordre des entrées est conservé, la nouvelle est à la suite"
    );

    // Idempotent : refaire le même audit ne change pas le reste.
    update_registry(&populated, &report)?;
    let still = read_registry(&populated)?;
    assert_eq!(
        still["profils"]["alpha-profil"],
        prior["profils"]["alpha-profil"]
    );
    assert_eq!(
        still["profils"]["gamma-profil"],
        after["profils"]["gamma-profil"]
    );
    // Écriture atomique : aucun fichier temporaire ne reste à côté du registre.
    let mut names: Vec<String> = std::fs::read_dir(folder.path())?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["peuple.yaml".to_string(), "registre.yaml".to_string()]
    );
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn r03_invalidation_on_fingerprint_change() -> Res {
    let folder = Folder::new()?;
    let root = folder.path().join("profils").join("profil-a");
    write(&root, "profil.yaml", GNMI_PROFILE)?;
    write(&root, "fragments/interface.yaml", FRAGMENT_INTERFACE)?;
    let profile = ProfilePath::new(&root);
    let e1 = fingerprint_profile(&profile)?;
    assert!(is_sha256(&e1), "{e1}");
    assert_eq!(e1, fingerprint_profile(&profile)?, "déterministe");

    // Sensible au contenu, au nom et au découpage nom/contenu ; insensible à la signature seule.
    write(
        &root,
        "fragments/interface.yaml",
        &format!("{FRAGMENT_INTERFACE}# modifié\n"),
    )?;
    let e2 = fingerprint_profile(&profile)?;
    assert_ne!(e1, e2);
    write(&root, "fragments/interface.yaml", FRAGMENT_INTERFACE)?;
    assert_eq!(
        e1,
        fingerprint_profile(&profile)?,
        "revenir au contenu d'origine rend la même empreinte"
    );
    write(&root, "signature-certification.yaml", "signer: x\n")?;
    assert_eq!(
        e1,
        fingerprint_profile(&profile)?,
        "la signature est exclue de l'empreinte"
    );
    std::fs::remove_file(root.join("signature-certification.yaml"))?;
    write(&root, "autre.txt", "contenu")?;
    let e3 = fingerprint_profile(&profile)?;
    assert_ne!(e1, e3, "un fichier ajouté change l'empreinte");
    std::fs::remove_file(root.join("autre.txt"))?;
    // `ab` + `c` n'est pas `a` + `bc` : chemin, longueur et octets sont délimités.
    let d1 = folder.path().join("d1");
    let d2 = folder.path().join("d2");
    write(&d1, "ab", "c")?;
    write(&d2, "a", "bc")?;
    assert_ne!(
        fingerprint_profile(&ProfilePath::new(&d1))?,
        fingerprint_profile(&ProfilePath::new(&d2))?
    );
    // Limites : plus de 256 fichiers, ou un fichier de plus de 1 Mio : erreur.
    let too_much = folder.path().join("trop");
    for i in 0..257 {
        write(&too_much, &format!("f{i:03}.txt"), "x")?;
    }
    assert!(fingerprint_profile(&ProfilePath::new(&too_much)).is_err());
    let bulk = folder.path().join("gros");
    write(&bulk, "gros.bin", &"x".repeat(1024 * 1024 + 1))?;
    assert!(fingerprint_profile(&ProfilePath::new(&bulk)).is_err());

    // État dans le registre : absent, à jour, à revalider, incohérent.
    let registry = folder.path().join("profils").join("registre.yaml");
    assert_eq!(
        profile_registry_state(&registry, "profil-a", &e1)?,
        ProfileRegistryState::Absent
    );
    let report = report_summary(
        "profil-a",
        &e1,
        TargetNature::ImageBuilder,
        all_succeeded(),
        false,
    )?;
    update_registry(&registry, &report)?;
    assert_eq!(
        profile_registry_state(&registry, "profil-a", &e1)?,
        ProfileRegistryState::UpToDate {
            level: SupportLevel::Simulator
        }
    );
    assert_eq!(
        profile_registry_state(&registry, "autre-profil", &e1)?,
        ProfileRegistryState::Absent
    );
    // Le dossier change : le niveau inscrit n'est plus une preuve.
    assert_eq!(
        profile_registry_state(&registry, "profil-a", &e2)?,
        ProfileRegistryState::ToRevalidate {
            previous_level: SupportLevel::Simulator
        }
    );

    // `certifie` écrit à la main sans signature, ou avec une signature d'un autre profil : incohérent.
    let without_signature = folder.path().join("sans.yaml");
    std::fs::write(
        &without_signature,
        yaml_registry(&[registry_entry("profil-a", "certifie", &e1, false)]),
    )?;
    assert!(matches!(
        profile_registry_state(&without_signature, "profil-a", &e1)?,
        ProfileRegistryState::Incoherent { .. }
    ));
    let signed = folder.path().join("signe.yaml");
    std::fs::write(
        &signed,
        yaml_registry(&[registry_entry("profil-a", "certifie", &e1, true)]),
    )?;
    assert_eq!(
        profile_registry_state(&signed, "profil-a", &e1)?,
        ProfileRegistryState::UpToDate {
            level: SupportLevel::Certified
        }
    );
    assert_eq!(
        profile_registry_state(&signed, "profil-a", &e2)?,
        ProfileRegistryState::ToRevalidate {
            previous_level: SupportLevel::Certified
        }
    );
    let bogus = folder.path().join("faux.yaml");
    let text = yaml_registry(&[registry_entry("profil-a", "certifie", &e1, true)]).replacen(
        &format!("fingerprint_profile: \"{e1}\"\n      empreinte_rapport"),
        &format!(
            "fingerprint_profile: \"{}\"\n      empreinte_rapport",
            "7".repeat(64)
        ),
        1,
    );
    std::fs::write(&bogus, text)?;
    assert!(matches!(
        profile_registry_state(&bogus, "profil-a", &e1)?,
        ProfileRegistryState::Incoherent { .. }
    ));
    // Registre illisible : erreur, pas un état.
    let letter_case = folder.path().join("casse.yaml");
    std::fs::write(&letter_case, "profiles: [pas fermé\n")?;
    assert!(profile_registry_state(&letter_case, "profil-a", &e1).is_err());
    Ok(())
}

fn edit_level_reached(v: &mut Value) {
    v["niveau_atteint"] = json!("simulateur");
}

fn edit_level_assigned(v: &mut Value) {
    v["niveau_attribue"] = json!("simulateur");
}

fn edit_certified(v: &mut Value) {
    v["niveau_atteint"] = json!("certifie");
}

fn edit_verdict(v: &mut Value) {
    v["controles"][4]["verdict"] = json!("reussi");
}

fn edit_certification(v: &mut Value) {
    v["certification"]["etat"] = json!("proposee");
}

fn edit_version(v: &mut Value) {
    v["version_format"] = json!(99);
}

// exigence: BRIEF-PROD-4
#[test]
fn r04_json_report_edit_refused() -> Res {
    let fingerprint = "a".repeat(64);
    let failure = with_verdict(all_succeeded(), KitControl::Kit05, Verdict::Failed);
    let report = report_summary(
        "p",
        &fingerprint,
        TargetNature::ImageBuilder,
        failure,
        false,
    )?;
    assert_eq!(report.version_format(), 1);
    assert_eq!(report.version_kit(), nos_testkit::conformance::VERSION_KIT);
    assert_eq!(report.timestamp(), TIMESTAMP);
    assert_eq!(report.profile().name, "p");
    assert_eq!(report.checks().len(), 14);

    // Aller-retour fidèle.
    let text = report.to_json()?;
    assert_eq!(ConformanceReport::from_json(&text)?, report);
    let v: Value = serde_json::from_str(&text)?;
    assert_eq!(v["controles"].as_array().map(Vec::len), Some(14));
    assert_eq!(v["niveau_atteint"], json!("communautaire"));
    assert_eq!(v["certification"]["etat"], json!("aucune"));

    // Un JSON retouché pour afficher un niveau plus haut est refusé (les niveaux sont recalculés).
    let edits: Vec<(&str, Edit)> = vec![
        ("niveau atteint", edit_level_reached),
        ("niveau attribué", edit_level_assigned),
        ("certifié", edit_certified),
        ("verdict", edit_verdict),
        ("certification", edit_certification),
        ("version de format", edit_version),
    ];
    for (name, retouche) in edits {
        let mut copy = v.clone();
        retouche(&mut copy);
        let r = ConformanceReport::from_json(&serde_json::to_string(&copy)?);
        assert!(r.is_err(), "{name}");
    }
    // Contrôles dans le désordre ou en double : refusés à la construction.
    let mut disorder = all_succeeded();
    disorder.reverse();
    assert!(
        report_summary(
            "p",
            &fingerprint,
            TargetNature::ImageBuilder,
            disorder,
            false
        )
        .is_err()
    );
    let mut double = all_succeeded();
    double.push(outcome(KitControl::Kit01, Verdict::Succeeded));
    assert!(
        report_summary(
            "p",
            &fingerprint,
            TargetNature::ImageBuilder,
            double,
            false
        )
        .is_err()
    );
    assert!(ConformanceReport::from_json("pas du json").is_err());

    // Markdown : titre, les 14 contrôles.
    let md = report.to_markdown();
    assert!(md.contains("Rapport de conformité"));
    for c in KitControl::all() {
        assert!(md.contains(&c.code()), "{}", c.code());
    }

    // Empreinte proposée : stable à l'horodatage et aux durées près, sensible aux verdicts.
    let mut other_entry = entry(
        "p",
        &fingerprint,
        TargetNature::ImageBuilder,
        with_verdict(all_succeeded(), KitControl::Kit05, Verdict::Failed),
        false,
    );
    other_entry.timestamp = "2027-01-01T00:00:00Z".to_string();
    for c in &mut other_entry.checks {
        c.duration_ms = 999;
    }
    other_entry.measures = InformativeMeasures {
        reading_complete_ms: Some(12345),
    };
    let other = ConformanceReport::build(other_entry)?;
    assert!(is_sha256(&report.fingerprint_proposed()?));
    assert_eq!(report.fingerprint_proposed()?, other.fingerprint_proposed()?);
    let succeeded = report_summary(
        "p",
        &fingerprint,
        TargetNature::ImageBuilder,
        all_succeeded(),
        false,
    )?;
    assert_ne!(report.fingerprint_proposed()?, succeeded.fingerprint_proposed()?);
    Ok(())
}

// exigence: BRIEF-PROD-4
#[test]
fn r05_registry_rules_of_level() -> Res {
    let e = "a".repeat(64);
    let other = "5".repeat(64);
    let image_ok = |name: &str, fingerprint: &str| {
        report_summary(
            name,
            fingerprint,
            TargetNature::ImageBuilder,
            all_succeeded(),
            false,
        )
    };

    // Audit partiel : n'écrit rien (registre absent : il reste absent ; présent : octets identiques).
    let folder = Folder::new()?;
    let partial_list: Vec<ControlResult> = all_succeeded().into_iter().take(5).collect();
    let partial = report_summary("p", &e, TargetNature::ImageBuilder, partial_list, true)?;
    assert!(partial.partial());
    assert_eq!(partial.level_assigned(), None);
    let absent = folder.path().join("absent.yaml");
    update_registry(&absent, &partial)?;
    assert!(!absent.exists());
    let present = folder.path().join("present.yaml");
    std::fs::write(
        &present,
        yaml_registry(&[registry_entry("p", "simulateur", &e, false)]),
    )?;
    let prior = std::fs::read(&present)?;
    update_registry(&present, &partial)?;
    assert_eq!(std::fs::read(&present)?, prior);

    // Simulateur du testkit : ne baisse jamais un niveau existant, même en cas d'échec ; crée
    // `community`.
    let sim_failure = report_summary(
        "p",
        &other,
        TargetNature::TestkitSimulator,
        with_verdict(all_succeeded(), KitControl::Kit05, Verdict::Failed),
        false,
    )?;
    assert_eq!(sim_failure.exit_code(), 1);
    let signed = folder.path().join("signe.yaml");
    std::fs::write(
        &signed,
        yaml_registry(&[registry_entry("p", "certifie", &e, true)]),
    )?;
    let prior = read_registry(&signed)?;
    update_registry(&signed, &sim_failure)?;
    assert_eq!(
        read_registry(&signed)?["profils"]["p"],
        prior["profils"]["p"]
    );
    let new = folder.path().join("neuf.yaml");
    update_registry(&new, &sim_failure)?;
    assert_eq!(
        read_registry(&new)?["profils"]["p"]["niveau"],
        json!("communautaire")
    );

    // Image : un échec obligatoire abaisse à `community` et retire la signature.
    let image_failure = report_summary(
        "p",
        &e,
        TargetNature::ImageBuilder,
        with_verdict(all_succeeded(), KitControl::Kit05, Verdict::Failed),
        false,
    )?;
    let lower = folder.path().join("abaisse.yaml");
    std::fs::write(
        &lower,
        yaml_registry(&[registry_entry("p", "certifie", &e, true)]),
    )?;
    update_registry(&lower, &image_failure)?;
    let p = read_registry(&lower)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("communautaire"));
    assert!(p.get("signature_humaine").is_none_or(Value::is_null));

    // Image qui réussit : un `certifie` de même empreinte reste avec sa signature ; autre
    // empreinte : signature retirée.
    let guard = folder.path().join("garde.yaml");
    std::fs::write(
        &guard,
        yaml_registry(&[registry_entry("p", "certifie", &e, true)]),
    )?;
    update_registry(&guard, &image_ok("p", &e)?)?;
    let p = read_registry(&guard)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("certifie"));
    assert_eq!(p["signature_humaine"]["signataire"], json!("Camille Test"));
    let change = folder.path().join("change.yaml");
    std::fs::write(
        &change,
        yaml_registry(&[registry_entry("p", "certifie", &e, true)]),
    )?;
    update_registry(&change, &image_ok("p", &other)?)?;
    let p = read_registry(&change)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("simulateur"));
    assert_eq!(p["fingerprint_profile"], json!(other));
    assert!(p.get("signature_humaine").is_none_or(Value::is_null));

    // Matériel réel qui réussit, sans signature : le niveau inscrit ne change pas, une proposition
    // est écrite.
    let hardware = report_summary("p", &e, TargetNature::RealHardware, all_succeeded(), false)?;
    assert_eq!(hardware.level_assigned(), None);
    let propose = folder.path().join("propose.yaml");
    std::fs::write(
        &propose,
        yaml_registry(&[registry_entry("p", "simulateur", &e, false)]),
    )?;
    update_registry(&propose, &hardware)?;
    let p = read_registry(&propose)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("simulateur"));
    assert_eq!(p["proposition"]["niveau"], json!("certifie"));
    assert_eq!(p["proposition"]["en_attente_signature"], json!(true));
    // Matériel réel qui échoue : abaissé à `community`.
    let hardware_failure = report_summary(
        "p",
        &e,
        TargetNature::RealHardware,
        with_verdict(all_succeeded(), KitControl::Kit07, Verdict::Failed),
        false,
    )?;
    update_registry(&propose, &hardware_failure)?;
    let p = read_registry(&propose)?["profils"]["p"].clone();
    assert_eq!(p["niveau"], json!("communautaire"));

    // Version de format inconnue, ou YAML illisible : erreur, fichier inchangé.
    for (name, content) in [
        ("version", "version_format: 99\nprofiles: {}\n"),
        ("yaml", "profiles: [pas fermé\n"),
    ] {
        let f = folder.path().join(format!("{name}.yaml"));
        std::fs::write(&f, content)?;
        let r = update_registry(&f, &image_ok("p", &e)?);
        assert!(matches!(r, Err(TestkitError::Registry { .. })), "{name}");
        assert_eq!(std::fs::read_to_string(&f)?, content, "{name}");
    }
    Ok(())
}
