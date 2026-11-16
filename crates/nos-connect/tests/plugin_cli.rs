//! Tests d'acceptation de l'interface des plugins CLI (WP516T, contrat WP501 §2.5 et §3.1).
//!
//! Tout est inventé pour ces tests : le modèle YANG `t-router`, le faux équipement (un terminal en
//! mémoire avec invite `router#`, pagination `--More--`, mode « direct » et mode « candidat »), les
//! commandes (`define`, `cancel`, `remove`, `configure`, `validate`, `abandon`, `terminate`) et le
//! plugin de test (`PluginTest`). Aucune syntaxe d'un constructeur.
//!
//! Le faux équipement ne ment pas : il garde les octets reçus, les lignes reçues, l'état de sa
//! configuration et les délais que le cœur lui demande. Les tests comparent ce qui est **réellement
//! parti** (équipement, journal de la session, observateur) à ce que le plan annonçait.
//!
//! Ces tests sont ROUGES tant que WP516 n'est pas codé (`unimplemented!("WP516")`).

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use nos_connect::errors::{WriteEffect, ConnectionError};
use nos_connect::plugin_cli::{
    CliCancellation, CliPluginCapabilities, RollbackCapabilities, COMMAND_TIMEOUT_CAP, ModuleYang,
    CliObserver, PlanCli, PluginCli, CliPluginRegistry, CliSessionRules, SessionCli,
    SupervisedCliSession, TransportCli, apply_with_return, build_cli_plan,
    read_isolated_config, mask_line, clean_output,
};
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::{Difference, ChangeKind, diff};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

// ---------------------------------------------------------------------------------------------
// Outils
// ---------------------------------------------------------------------------------------------

const PROMPT: &str = "routeur#";
const PAGE: &str = "--More--";
const NAME: &str = "routeur-test";

const CMD_A: &str = "definir contact noc";
const CMD_B: &str = "definir description lien-nord";
const CMD_C: &str = "definir emplacement salle-2";

const LEAVES: [&str; 6] = [
    "hostname",
    "description",
    "contact",
    "emplacement",
    "password",
    "jeton-snmp",
];

const T_ROUTER: &str = r#"
module t-routeur {
  yang-version 1.1; namespace "urn:nos:test:routeur"; prefix tr;
  container routeur {
    leaf hostname { type string; }
    leaf description { type string; }
    leaf contact { type string; }
    leaf emplacement { type string; }
    leaf password { type string; }
    leaf jeton-snmp { type string; }
  }
}
"#;

const T_OTHER: &str = r#"
module t-autre {
  yang-version 1.1; namespace "urn:nos:test:autre"; prefix ta;
  container autre { leaf x { type string; } }
}
"#;

/// Extraction qui fait échouer le test avec un message clair (les aides hors `#[test]` n'ont pas
/// droit à `unwrap`).
trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: Debug> Expected<T> for Result<T, E> {
    fn expected(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

impl<T> Expected<T> for Option<T> {
    fn expected(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn compile(text: &str) -> Arc<YangContext> {
    let c = ContextBuilder::new()
        .add_module_text(text, FormatSource::Yang)
        .expected()
        .compile()
        .expected();
    Arc::new(c)
}

fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| compile(T_ROUTER)).clone()
}

fn ctx_other() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| compile(T_OTHER)).clone()
}

fn leaf_path(name: &str) -> DataPath {
    DataPath::parse(&format!("/t-routeur:routeur/{name}")).expected()
}

fn tree(leaves: &[(&str, &str)]) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (k, v) in leaves {
        a.define_text(&leaf_path(k), v).expected();
    }
    a
}

fn difference(prior: &[(&str, &str)], after: &[(&str, &str)]) -> Difference {
    diff(&tree(prior), &tree(after)).expected()
}

/// Trois créations de feuilles : le plugin trie ses lignes, donc l'ordre attendu est A, B, C.
fn diff_standard() -> Difference {
    difference(
        &[("hostname", "r1")],
        &[
            ("hostname", "r1"),
            ("contact", "noc"),
            ("description", "lien-nord"),
            ("emplacement", "salle-2"),
        ],
    )
}

fn diff_with(leaf: &str, value: &str) -> Difference {
    difference(
        &[("hostname", "r1")],
        &[("hostname", "r1"), (leaf, value)],
    )
}

fn cfg(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn texts(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn vec_s(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// Rend `(line, response, number_value)` d'un refus de commande, nu ou enveloppé dans un retour arrière.
fn denial(e: &ConnectionError) -> Option<(String, String, usize)> {
    match e {
        ConnectionError::CliCommandRefused {
            line,
            response,
            number_value,
            ..
        } => Some((line.clone(), response.clone(), *number_value)),
        ConnectionError::CliApplicationCancelled { cause, .. } => denial(cause),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Faux équipement
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct State {
    /// Tout ce que le cœur a écrit, tel quel.
    bytes: Vec<Vec<u8>>,
    /// Lignes reçues (fin de ligne retirée), hors réponses de pagination.
    lines: Vec<String>,
    /// Octets à rendre aux prochaines lectures.
    output: VecDeque<Vec<u8>>,
    /// Pages restantes d'une commande paginée.
    pages: VecDeque<Vec<u8>>,
    in_page: bool,
    page_responses: usize,
    infinite: bool,
    display_pages: Vec<String>,
    config: BTreeMap<String, String>,
    candidate: Option<BTreeMap<String, String>>,
    /// Préfixes de lignes refusés par l'équipement.
    refused: Vec<String>,
    denial_text: Option<String>,
    /// Préfixes de lignes sans réponse (une seule fois).
    silent: Vec<String>,
    /// Préfixes de lignes qui coupent la liaison.
    cut: Vec<String>,
    cut_active: bool,
    /// Délais que le cœur a demandés à `read`.
    timeouts: Vec<Duration>,
    /// Réponse de taille imposée à `display configuration`.
    bulk: Option<usize>,
    /// Réponse brute à toute ligne.
    raw: Option<Vec<u8>>,
}

struct Device {
    state: Arc<Mutex<State>>,
}

fn respond(e: &mut State, line: &str) {
    let echo = format!("{line}\r\n");
    if e.cut.iter().any(|p| line.starts_with(p.as_str())) {
        e.cut_active = true;
        return;
    }
    if let Some(i) = e.silent.iter().position(|p| line.starts_with(p.as_str())) {
        e.silent.remove(i);
        return;
    }
    if e.refused.iter().any(|p| line.starts_with(p.as_str())) {
        let text = e
            .denial_text
            .clone()
            .unwrap_or_else(|| "% erreur de syntaxe".to_owned());
        e.output
            .push_back(format!("{echo}{text} : {line}\r\n{PROMPT}").into_bytes());
        return;
    }
    if line.is_empty() {
        e.output.push_back(format!("\r\n{PROMPT}").into_bytes());
        return;
    }
    if let Some(raw) = &e.raw {
        e.output.push_back(raw.clone());
        return;
    }
    if e.infinite {
        e.in_page = true;
        e.output
            .push_back(format!("{echo}page\r\n{PAGE}").into_bytes());
        return;
    }
    let mut words = line.splitn(3, ' ');
    let m0 = words.next().unwrap_or("");
    let m1 = words.next().unwrap_or("");
    let m2 = words.next().unwrap_or("");
    match m0 {
        "configurer" => {
            if m1 == "candidat" {
                e.candidate = Some(e.config.clone());
            }
        }
        "definir" => {
            let target = e.candidate.as_mut().unwrap_or(&mut e.config);
            target.insert(m1.to_owned(), m2.to_owned());
        }
        "annuler" | "retirer" => {
            let target = e.candidate.as_mut().unwrap_or(&mut e.config);
            target.remove(m1);
        }
        "valider" => {
            if let Some(c) = &e.candidate {
                e.config = c.clone();
            }
        }
        "abandonner" | "terminer" => e.candidate = None,
        "afficher" if m1 == "configuration" => {
            if !e.display_pages.is_empty() {
                let pages = e.display_pages.clone();
                e.output
                    .push_back(format!("{echo}{}\r\n{PAGE}", pages[0]).into_bytes());
                e.in_page = true;
                for (i, p) in pages.iter().enumerate().skip(1) {
                    let end = if i + 1 < pages.len() { PAGE } else { PROMPT };
                    e.pages.push_back(format!("{p}\r\n{end}").into_bytes());
                }
                return;
            }
            if let Some(n) = e.bulk {
                e.output
                    .push_back(format!("{echo}{}\r\n{PROMPT}", "a".repeat(n)).into_bytes());
                return;
            }
            let mut text = echo.clone();
            for (k, v) in &e.config {
                text.push_str(&format!("{k} {v}\r\n"));
            }
            text.push_str(PROMPT);
            e.output.push_back(text.into_bytes());
            return;
        }
        _ => {}
    }
    e.output.push_back(format!("{echo}{PROMPT}").into_bytes());
}

impl TransportCli for Device {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        let mut e = lock(&self.state);
        if e.cut_active {
            return Err(ConnectionError::ClosedSession);
        }
        e.bytes.push(bytes.to_vec());
        let text = String::from_utf8_lossy(bytes).into_owned();
        let line = text.trim_end_matches(['\r', '\n']).to_owned();
        if e.in_page && line.trim().is_empty() {
            e.page_responses += 1;
            if let Some(page) = e.pages.pop_front() {
                e.in_page = page.ends_with(PAGE.as_bytes());
                e.output.push_back(page);
            } else if e.infinite && e.page_responses < 100 {
                e.output.push_back(format!("page\r\n{PAGE}").into_bytes());
            } else {
                e.in_page = false;
                e.output.push_back(PROMPT.as_bytes().to_vec());
            }
            return Ok(());
        }
        e.lines.push(line.clone());
        respond(&mut e, &line);
        Ok(())
    }

    fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
        let mut e = lock(&self.state);
        e.timeouts.push(timeout);
        if e.cut_active {
            return Err(ConnectionError::ClosedSession);
        }
        match e.output.pop_front() {
            Some(bytes) => Ok(bytes),
            None => Err(ConnectionError::TimeoutExceeded {
                operation: "cli".to_owned(),
                duration: timeout,
            }),
        }
    }
}

#[derive(Default)]
struct Spy {
    sent_items: Mutex<Vec<String>>,
    received_items: Mutex<Vec<usize>>,
}

impl CliObserver for Spy {
    fn was_sent(&self, line: &str) {
        lock(&self.sent_items).push(line.to_owned());
    }
    fn received_entry(&self, size: usize) {
        lock(&self.received_items).push(size);
    }
}

struct Bench {
    session: SupervisedCliSession,
    state: Arc<Mutex<State>>,
    spy: Arc<Spy>,
}

impl Bench {
    fn new(rules: CliSessionRules, config: &[(&str, &str)]) -> Bench {
        let state = Arc::new(Mutex::new(State::default()));
        {
            let mut e = lock(&state);
            for (k, v) in config {
                e.config.insert((*k).to_owned(), (*v).to_owned());
            }
        }
        let spy = Arc::new(Spy::default());
        let session = SupervisedCliSession::new_value(
            Box::new(Device {
                state: Arc::clone(&state),
            }),
            rules,
        )
        .with_observer(Arc::clone(&spy) as Arc<dyn CliObserver>);
        Bench {
            session,
            state,
            spy,
        }
    }

    /// Session réglée comme le cœur le ferait pour ce plugin ; l'équipement a `hostname r1`.
    fn purpose(plugin: &PluginTest) -> Bench {
        Bench::new(rules_for(plugin), &[("hostname", "r1")])
    }

    fn simple() -> Bench {
        Bench::new(CliSessionRules::by_default(PROMPT), &[("hostname", "r1")])
    }

    fn lines(&self) -> Vec<String> {
        lock(&self.state).lines.clone()
    }

    fn config(&self) -> BTreeMap<String, String> {
        lock(&self.state).config.clone()
    }

    fn bytes_count(&self) -> usize {
        lock(&self.state).bytes.len()
    }

    fn set<F: FnOnce(&mut State)>(&self, f: F) {
        f(&mut lock(&self.state));
    }
}

fn rules_for(plugin: &PluginTest) -> CliSessionRules {
    CliSessionRules::by_default(PROMPT).with_capabilities(&plugin.capabilities())
}

// ---------------------------------------------------------------------------------------------
// Plugin de test
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValidateMode {
    Ok,
    Failed,
    Expire,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Panic {
    NoneEntry,
    Read,
    Calculation,
    Apply,
    Inverse,
}

struct PluginTest {
    name: String,
    returned: RollbackCapabilities,
    modules: Vec<ModuleYang>,
    enter: Vec<String>,
    validate: Vec<String>,
    exit: Vec<String>,
    patterns: Vec<String>,
    mode_validate: ValidateMode,
    abandon_on_error: bool,
    inverse_errors: bool,
    other_schema: bool,
    force: Option<Vec<String>>,
    cancel_after: Option<(CliCancellation, usize)>,
    pause_after_first: Option<Duration>,
    panic: Mutex<Panic>,
    // observations
    applied_all: Mutex<Vec<Vec<String>>>,
    abandons: AtomicUsize,
    calls_apply: AtomicUsize,
}

impl PluginTest {
    fn base(returned: RollbackCapabilities) -> PluginTest {
        PluginTest {
            name: NAME.to_owned(),
            returned,
            modules: vec![ModuleYang {
                name: "t-routeur".to_owned(),
                revision: None,
                text: T_ROUTER.to_owned(),
            }],
            enter: vec_s(&["configurer direct"]),
            validate: Vec::new(),
            exit: vec_s(&["terminer"]),
            patterns: Vec::new(),
            mode_validate: ValidateMode::Ok,
            abandon_on_error: false,
            inverse_errors: false,
            other_schema: false,
            force: None,
            cancel_after: None,
            pause_after_first: None,
            panic: Mutex::new(Panic::NoneEntry),
            applied_all: Mutex::new(Vec::new()),
            abandons: AtomicUsize::new(0),
            calls_apply: AtomicUsize::new(0),
        }
    }

    fn inverse_items() -> PluginTest {
        PluginTest::base(RollbackCapabilities::InverseCommands)
    }

    fn without_return() -> PluginTest {
        PluginTest::base(RollbackCapabilities::NoneValue)
    }

    fn native() -> PluginTest {
        let mut p = PluginTest::base(RollbackCapabilities::NativeCommit);
        p.enter = vec_s(&["configurer candidat"]);
        p.validate = vec_s(&["valider"]);
        p
    }

    fn arm(&self, p: Panic) {
        *lock(&self.panic) = p;
    }

    /// Vrai (une seule fois) si la panique `p` est armée.
    fn trigger(&self, p: Panic) -> bool {
        let mut g = lock(&self.panic);
        if *g == p {
            *g = Panic::NoneEntry;
            true
        } else {
            false
        }
    }

    fn error(&self, message: &str) -> ConnectionError {
        ConnectionError::PluginCliError {
            plugin: self.name.clone(),
            message: message.to_owned(),
        }
    }

    fn applied_all(&self) -> Vec<Vec<String>> {
        lock(&self.applied_all).clone()
    }
}

fn inverse(line: &str) -> String {
    match line.split_whitespace().nth(1) {
        Some(k) => format!("annuler {k}"),
        None => "annuler".to_owned(),
    }
}

impl PluginCli for PluginTest {
    fn name(&self) -> &str {
        &self.name
    }

    fn modules_yang(&self) -> &[ModuleYang] {
        &self.modules
    }

    fn read_config(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError> {
        if self.trigger(Panic::Read) {
            panic!("panne volontaire du plugin de test (lecture)");
        }
        let output = session.send_line("afficher configuration")?;
        if self.other_schema {
            let mut a = DataTree::new(ctx_other());
            let c = DataPath::parse("/t-autre:autre/x")?;
            a.define_text(&c, "valeur")?;
            return Ok(a);
        }
        let mut a = DataTree::new(Arc::clone(context));
        for line in output.lines() {
            if let Some((k, v)) = line.split_once(' ')
                && LEAVES.contains(&k)
            {
                a.define_text(&leaf_path(k), v)?;
            }
        }
        Ok(a)
    }

    fn compute_commands(&self, diff: &Difference) -> Result<Vec<String>, ConnectionError> {
        if self.trigger(Panic::Calculation) {
            panic!("panne volontaire du plugin de test (calcul)");
        }
        if let Some(f) = &self.force {
            return Ok(f.clone());
        }
        let mut lines = Vec::new();
        for c in diff.changes() {
            let name = c
                .path
                .last_step()
                .map(|e| e.name.clone())
                .unwrap_or_default();
            let line = match &c.kind {
                ChangeKind::Created { content, .. } => match content.view().value() {
                    Some(v) => format!("definir {name} {}", v.canonical_form()),
                    None => return Err(self.error("création sans valeur")),
                },
                ChangeKind::ModifiedValue { after, .. } => {
                    format!("definir {name} {}", after.canonical_form())
                }
                ChangeKind::Deleted { .. } => format!("retirer {name}"),
                ChangeKind::Moved { .. } => return Err(self.error("déplacement")),
            };
            lines.push(line);
        }
        lines.sort();
        Ok(lines)
    }

    fn apply(
        &self,
        session: &mut dyn SessionCli,
        commands: &[String],
    ) -> Result<(), ConnectionError> {
        self.calls_apply.fetch_add(1, Ordering::SeqCst);
        for (i, line) in commands.iter().enumerate() {
            let response = session.send_line(line)?;
            if response.contains('%') {
                return Err(ConnectionError::CliCommandRefused {
                    plugin: self.name.clone(),
                    number_value: i + 1,
                    line: line.clone(),
                    response,
                });
            }
            if let Some((cancellation, after)) = &self.cancel_after
                && i + 1 == *after
            {
                cancellation.cancel();
            }
            if i == 0 {
                if let Some(pause) = self.pause_after_first {
                    std::thread::sleep(pause);
                }
                if self.trigger(Panic::Apply) {
                    panic!("panne volontaire du plugin de test (appliquer)");
                }
            }
        }
        Ok(())
    }

    fn capabilities(&self) -> CliPluginCapabilities {
        CliPluginCapabilities {
            rollback: self.returned,
            prompt_pagination: Some(PAGE.to_owned()),
            command_timeout: Duration::from_secs(5),
            enter_config: self.enter.clone(),
            validate: self.validate.clone(),
            exit_config: self.exit.clone(),
            secret_patterns: self.patterns.clone(),
        }
    }

    // Piège : ces trois méthodes répondent même si la capacité déclarée ne les prévoit pas. Un
    // cœur qui les appelle à tort laisse des lignes `cancel` ou `abandon` dans le journal.
    fn inverse_commands(
        &self,
        _diff: &Difference,
        applied_all: &[String],
    ) -> Result<Vec<String>, ConnectionError> {
        lock(&self.applied_all).push(applied_all.to_vec());
        if self.trigger(Panic::Inverse) {
            panic!("panne volontaire du plugin de test (inverses)");
        }
        if self.inverse_errors {
            return Err(self.error("pas d'inverse"));
        }
        Ok(applied_all.iter().rev().map(|l| inverse(l)).collect())
    }

    fn validate_native(&self, _session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        match self.mode_validate {
            ValidateMode::Ok => Ok(()),
            ValidateMode::Failed => Err(self.error("validation refusée")),
            ValidateMode::Expire => Err(ConnectionError::TimeoutExceeded {
                operation: "cli".to_owned(),
                duration: Duration::from_secs(5),
            }),
        }
    }

    fn abandon_native(&self, session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        self.abandons.fetch_add(1, Ordering::SeqCst);
        if self.abandon_on_error {
            return Err(self.error("abandon impossible"));
        }
        session.send_line("abandonner")?;
        Ok(())
    }
}

fn launch(
    plugin: &PluginTest,
    bench: &mut Bench,
    d: &Difference,
) -> Result<nos_connect::plugin_cli::CliApplicationReport, ConnectionError> {
    apply_with_return(plugin, &mut bench.session, d, "sw1")
}

// =============================================================================================
// Enregistrement et cycle de vie
// =============================================================================================

// exigence: BRIEF-PROD-2
#[test]
fn e01_registry_initially_empty() {
    let registry = CliPluginRegistry::new();
    assert!(registry.names().is_empty());
    // Aucun plugin préenregistré : toute recherche échoue, y compris sur des noms plausibles.
    for name in ["ios", "cisco-ios", NAME, "exemple-cli"] {
        let r = registry.obtain(name);
        assert!(
            matches!(&r, Err(ConnectionError::UnknownCliPlugin { plugin }) if plugin == name),
            "{name} : plugin inattendu dans un registre neuf"
        );
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn e02_registration_plugin_success() {
    let mut registry = CliPluginRegistry::new();
    registry
        .record(Arc::new(PluginTest::inverse_items()))
        .expected();
    let mut other = PluginTest::native();
    other.name = "autre-plugin_2".to_owned();
    registry.record(Arc::new(other)).expected();

    assert_eq!(registry.names(), vec!["autre-plugin_2", NAME]);
    let p = registry.obtain(NAME).expected();
    assert_eq!(p.name(), NAME);
    assert_eq!(
        p.capabilities().rollback,
        RollbackCapabilities::InverseCommands
    );
    let q = registry.obtain("autre-plugin_2").expected();
    assert_eq!(
        q.capabilities().rollback,
        RollbackCapabilities::NativeCommit
    );
    assert_eq!(q.modules_yang().len(), 1);
}

// exigence: BRIEF-PROD-4
#[test]
fn e03_rejection_unknown_plugin() {
    let mut registry = CliPluginRegistry::new();
    registry
        .record(Arc::new(PluginTest::inverse_items()))
        .expected();
    let r = registry.obtain("absent");
    assert!(
        matches!(&r, Err(ConnectionError::UnknownCliPlugin { plugin }) if plugin == "absent"),
        "{:?}",
        r.err()
    );
    // La casse compte : le nom enregistré est en minuscules.
    let r = registry.obtain("ROUTEUR-TEST");
    assert!(matches!(r, Err(ConnectionError::UnknownCliPlugin { .. })));
    // Une erreur de recherche ne change rien au registre.
    assert_eq!(registry.names(), vec![NAME]);
}

// exigence: BRIEF-PROD-4
#[test]
fn e04_rejection_duplicate_plugin() {
    let mut registry = CliPluginRegistry::new();
    registry
        .record(Arc::new(PluginTest::inverse_items()))
        .expected();
    let r = registry.record(Arc::new(PluginTest::without_return()));
    assert!(
        matches!(&r, Err(ConnectionError::DuplicateCliPlugin { plugin }) if plugin == NAME),
        "{r:?}"
    );
    // L'ancien reste en place : ses capacités sont celles du premier enregistrement.
    let p = registry.obtain(NAME).expected();
    assert_eq!(
        p.capabilities().rollback,
        RollbackCapabilities::InverseCommands
    );
    assert_eq!(registry.names(), vec![NAME]);
}

// exigence: BRIEF-TEST-7, BRIEF-PROD-4
#[test]
fn e05_rejection_plugin_name_not_identifier() {
    let bad = [
        String::new(),
        "Majuscule".to_owned(),
        "avec espace".to_owned(),
        "a/b".to_owned(),
        "a.b".to_owned(),
        "tiret\n".to_owned(),
        "é".to_owned(),
        "x".repeat(65),
    ];
    let mut registry = CliPluginRegistry::new();
    for name in &bad {
        let mut p = PluginTest::inverse_items();
        p.name = name.clone();
        let r = registry.record(Arc::new(p));
        assert!(
            matches!(&r, Err(ConnectionError::PluginCliError { .. })),
            "nom {name:?} accepté : {r:?}"
        );
    }
    assert!(registry.names().is_empty());
    // Les bornes permises passent : 1 caractère, 64 caractères, chiffres, tiret et soulignement.
    for name in ["a", "0", "x-1_b", &"y".repeat(64)] {
        let mut p = PluginTest::inverse_items();
        p.name = name.to_owned();
        let r = registry.record(Arc::new(p));
        assert!(r.is_ok(), "nom {name:?} refusé : {r:?}");
    }
    assert_eq!(registry.names().len(), 4);
}

// =============================================================================================
// Lecture et analyse
// =============================================================================================

// exigence: BRIEF-PROD-4
#[test]
fn l01_reading_config_conformant() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::new(
        rules_for(&plugin),
        &[
            ("hostname", "r1"),
            ("description", "lien-nord"),
            ("contact", "noc"),
        ],
    );
    let lu = read_isolated_config(&plugin, &mut bench.session, &ctx()).expected();
    let expected = tree(&[
        ("hostname", "r1"),
        ("description", "lien-nord"),
        ("contact", "noc"),
    ]);
    assert!(lu == expected, "arbre lu différent de l'arbre attendu");
    assert_eq!(lu.size(), expected.size());
    // La commande d'affichage est partie telle quelle, et seulement elle.
    assert_eq!(bench.lines(), vec!["afficher configuration"]);
    assert_eq!(
        texts(bench.session.log()),
        vec!["afficher configuration"]
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn l02_rejection_tree_out_of_schema() {
    let mut plugin = PluginTest::inverse_items();
    plugin.other_schema = true;
    let mut bench = Bench::purpose(&plugin);
    let r = read_isolated_config(&plugin, &mut bench.session, &ctx());
    assert!(r.is_err(), "un arbre d'un autre schéma a été accepté");
    if let Err(e) = r {
        assert!(
            matches!(
                e.cause(),
                ConnectionError::Data(_)
                    | ConnectionError::Schema(_)
                    | ConnectionError::PluginCliError { .. }
            ),
            "{e:?}"
        );
        // Rien n'a été écrit : l'effet d'une lecture refusée est `Unchanged`.
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
    }
    assert_eq!(bench.lines(), vec!["afficher configuration"]);
}

// exigence: BRIEF-PROD-4
#[test]
fn l03_management_pagination_cli() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| {
        e.display_pages = vec![
            "hostname r1".to_owned(),
            "description lien-nord".to_owned(),
            "contact noc".to_owned(),
        ];
    });
    let output = bench
        .session
        .send_line("afficher configuration")
        .expected();
    assert!(
        !output.contains(PAGE),
        "l'invite de pagination est visible : {output:?}"
    );
    let p1 = output.find("hostname r1").expected();
    let p2 = output.find("description lien-nord").expected();
    let p3 = output.find("contact noc").expected();
    assert!(p1 < p2 && p2 < p3, "pages dans le désordre : {output:?}");
    assert_eq!(lock(&bench.state).page_responses, 2);
    // Passer une page n'est pas une ligne de plan : le journal ne garde que la vraie commande.
    assert_eq!(
        texts(bench.session.log()),
        vec!["afficher configuration"]
    );
    assert_eq!(bench.lines(), vec!["afficher configuration"]);

    // Même chose à travers le plugin : l'arbre lu contient les trois feuilles.
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| {
        e.display_pages = vec![
            "hostname r1".to_owned(),
            "description lien-nord".to_owned(),
            "contact noc".to_owned(),
        ];
    });
    let lu = read_isolated_config(&plugin, &mut bench.session, &ctx()).expected();
    let expected = tree(&[
        ("hostname", "r1"),
        ("description", "lien-nord"),
        ("contact", "noc"),
    ]);
    assert!(lu == expected);
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-7
#[test]
fn l04_output_cleaned_without_echo_nor_ansi() {
    let mut bench = Bench::simple();
    bench.set(|e| {
        e.raw = Some(
            b"afficher configuration\r\n\x1b[1mhostname r1\x1b[0m\r\n\x07description\tlien\x00-nord\r\nrouteur#"
                .to_vec(),
        );
    });
    let output = bench
        .session
        .send_line("afficher configuration")
        .expected();
    assert!(!output.contains('\x1b'), "{output:?}");
    assert!(!output.contains('\r'), "{output:?}");
    assert!(
        !output.contains('\x07') && !output.contains('\0'),
        "{output:?}"
    );
    // L'écho de la commande est retiré : la première ligne rendue est la première ligne utile.
    assert_eq!(output.lines().next(), Some("hostname r1"));
    // La tabulation et le saut de ligne sont gardés.
    assert!(output.contains("description\tlien-nord"), "{output:?}");
}

// exigence: BRIEF-TEST-7
#[test]
fn l05_prompt_anchored_end_of_line() {
    let mut bench = Bench::simple();
    // Un premier bloc dont une ligne finit par l'invite sans être la dernière : la réponse n'est
    // pas finie. Le second bloc apporte la suite et la vraie invite.
    bench.set(|e| {
        e.output.push_back(
            format!("afficher configuration\r\nligne qui finit par {PROMPT}\r\nsuite\r\n")
                .into_bytes(),
        );
        e.output.push_back(format!("fin\r\n{PROMPT}").into_bytes());
    });
    // L'équipement reste muet sur la commande : les blocs préparés sont les seuls lus.
    bench.set(|e| e.silent.push("afficher".to_owned()));
    let output = bench
        .session
        .send_line("afficher configuration")
        .expected();
    assert!(output.contains("suite"), "{output:?}");
    assert!(
        output.contains("fin"),
        "la lecture s'est arrêtée trop tôt : {output:?}"
    );
    assert!(lock(&bench.state).output.is_empty());
}

// exigence: BRIEF-TEST-7
#[test]
fn l06_output_too_large_refused() {
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.max_output_size = 1024;
    let mut bench = Bench::new(rules, &[("hostname", "r1")]);
    bench.set(|e| e.bulk = Some(8192));
    let r = bench.session.send_line("afficher configuration");
    assert!(
        matches!(&r, Err(ConnectionError::PluginCliError { .. })),
        "{:?}",
        r.map(|s| s.len())
    );
    // Une sortie qui tient dans la limite passe.
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.max_output_size = 1024;
    let mut bench = Bench::new(rules, &[("hostname", "r1")]);
    bench.set(|e| e.bulk = Some(200));
    let output = bench
        .session
        .send_line("afficher configuration")
        .expected();
    assert!(output.len() >= 200 && output.len() <= 1024);
}

// exigence: BRIEF-TEST-7
#[test]
fn l07_pagination_without_end_bounded() {
    let plugin = PluginTest::inverse_items();
    let mut rules = rules_for(&plugin);
    rules.pages_max = 5;
    let mut bench = Bench::new(rules, &[("hostname", "r1")]);
    bench.set(|e| e.infinite = true);
    let r = bench.session.send_line("afficher configuration");
    assert!(r.is_err(), "une pagination sans fin a été acceptée");
    let responses = lock(&bench.state).page_responses;
    assert!(
        responses <= 6,
        "{responses} pages demandées pour une limite de 5"
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn n01_clean_output_examples() {
    assert_eq!(clean_output(b"\x1b[31mok\x1b[0m\r\n"), "ok\n");
    assert_eq!(clean_output(b"a\tb\nc"), "a\tb\nc");
    assert_eq!(clean_output(b"a\x00b\x07c\x08d"), "abcd");
    let s = clean_output(b"ok\xff\xfe fin");
    assert!(s.contains('\u{FFFD}'), "{s:?}");
    assert!(s.starts_with("ok") && s.ends_with("fin"));
    assert_eq!(clean_output(b""), "");
}

// =============================================================================================
// Écriture et cohérence du plan
// =============================================================================================

// exigence: BRIEF-SIG-1
#[test]
fn w01_plan_equal_sent_commands() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    let d = diff_standard();
    let expected = vec!["configurer direct", CMD_A, CMD_B, CMD_C, "terminer"];

    let plan = build_cli_plan(&plugin, &d, &rules_for(&plugin)).expected();
    assert_eq!(plan.lines(), expected);

    let report = launch(&plugin, &mut bench, &d).expected();
    assert_eq!(report.plan, plan);
    assert_eq!(report.parts, 5);
    assert_eq!(plugin.calls_apply.load(Ordering::SeqCst), 1);

    // Ce qui est parti, dans trois miroirs : l'équipement, le journal de la session, l'observateur.
    assert_eq!(bench.lines(), expected);
    assert_eq!(texts(bench.session.log()), expected);
    assert_eq!(texts(&lock(&bench.spy.sent_items)), expected);
    assert!(!lock(&bench.spy.received_items).is_empty());
    // L'équipement a la configuration voulue.
    assert_eq!(
        bench.config(),
        cfg(&[
            ("hostname", "r1"),
            ("contact", "noc"),
            ("description", "lien-nord"),
            ("emplacement", "salle-2"),
        ])
    );
}

// exigence: BRIEF-SIG-1
#[test]
fn w02_empty_diff_no_command() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    let empty = difference(&[("hostname", "r1")], &[("hostname", "r1")]);
    assert!(empty.is_empty());

    let plan = build_cli_plan(&plugin, &empty, &rules_for(&plugin)).expected();
    assert!(plan.commands.is_empty());
    // Le préambule seul n'est pas envoyé : le plan affiché est vide.
    assert!(plan.lines().is_empty());

    let report = launch(&plugin, &mut bench, &empty).expected();
    assert_eq!(report.parts, 0);
    assert!(report.plan.lines().is_empty());
    assert_eq!(bench.bytes_count(), 0);
    assert!(bench.session.log().is_empty());
    assert!(lock(&bench.spy.sent_items).is_empty());
    assert!(bench.session.is_usable());
    assert_eq!(plugin.calls_apply.load(Ordering::SeqCst), 0);
}

// exigence: BRIEF-PROD-4, BRIEF-SIG-1
#[test]
fn w03_command_execution_error() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { plugin, .. } if plugin == NAME),
        "{err:?}"
    );
    let (line, response, number_value) = denial(&err).expected();
    assert_eq!(line, CMD_B);
    assert!(response.contains("erreur de syntaxe"), "{response:?}");
    assert!(number_value == 2 || number_value == 3, "numéro {number_value}");
    assert!(err.to_string().contains(CMD_B), "{err}");

    // Arrêt immédiat : la commande C n'est jamais partie. Les inverses des lignes parties (B puis
    // A) sont envoyées, puis la sortie.
    let lines = bench.lines();
    assert!(!lines.iter().any(|l| l == CMD_C), "{lines:?}");
    assert_eq!(
        lines,
        vec![
            "configurer direct",
            CMD_A,
            CMD_B,
            "annuler description",
            "annuler contact",
            "terminer"
        ]
    );
    assert_eq!(plugin.applied_all(), vec![vec_s(&[CMD_A, CMD_B])]);
    assert_eq!(bench.config(), cfg(&[("hostname", "r1")]));
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
}

// exigence: BRIEF-SIG-1
#[test]
fn w04_plan_displayed_preamble_and_validation() {
    let plugin = PluginTest::native();
    let d = difference(
        &[("hostname", "r1"), ("description", "ancien")],
        &[("hostname", "r2"), ("contact", "noc")],
    );
    let plan = build_cli_plan(&plugin, &d, &rules_for(&plugin)).expected();
    assert_eq!(
        plan,
        PlanCli {
            enter: vec_s(&["configurer candidat"]),
            commands: vec_s(&[
                "definir contact noc",
                "definir hostname r2",
                "retirer description"
            ]),
            validate: vec_s(&["valider"]),
            exit: vec_s(&["terminer"]),
        }
    );
    assert_eq!(
        plan.lines(),
        vec![
            "configurer candidat",
            "definir contact noc",
            "definir hostname r2",
            "retirer description",
            "valider",
            "terminer"
        ]
    );
}

// exigence: BRIEF-SIG-1, BRIEF-PROD-4
#[test]
fn w05_native_success_sends_validation() {
    let plugin = PluginTest::native();
    let mut bench = Bench::purpose(&plugin);
    let d = diff_standard();
    let plan = build_cli_plan(&plugin, &d, &rules_for(&plugin)).expected();
    let report = launch(&plugin, &mut bench, &d).expected();
    assert_eq!(report.plan, plan);
    // Le plan affiché est exactement ce qui est parti, validation comprise.
    assert_eq!(texts(bench.session.log()), plan.lines());
    assert_eq!(bench.lines(), plan.lines());
    assert_eq!(report.parts, plan.lines().len());
    assert_eq!(
        bench.config(),
        cfg(&[
            ("hostname", "r1"),
            ("contact", "noc"),
            ("description", "lien-nord"),
            ("emplacement", "salle-2"),
        ])
    );
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    assert!(plugin.applied_all().is_empty());
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-7
#[test]
fn p01_line_out_of_plan_denied() {
    let plan = PlanCli {
        enter: vec_s(&["configurer direct"]),
        commands: vec_s(&[CMD_A, CMD_B]),
        validate: Vec::new(),
        exit: vec_s(&["terminer"]),
    };
    // Une ligne qui n'est pas dans le plan.
    let mut bench = Bench::simple();
    bench.session.impose_plan(plan.clone()).expected();
    let r = bench.session.send_line("definir autre z");
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.bytes_count(), 0);
    assert!(bench.session.log().is_empty());

    // Une ligne du plan, mais pas la suivante.
    let mut bench = Bench::simple();
    bench.session.impose_plan(plan.clone()).expected();
    let r = bench.session.send_line(CMD_A);
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.bytes_count(), 0);

    // La même ligne deux fois.
    let mut bench = Bench::simple();
    bench.session.impose_plan(plan.clone()).expected();
    bench.session.send_line("configurer direct").expected();
    let r = bench.session.send_line("configurer direct");
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.lines(), vec!["configurer direct"]);

    // Plan épuisé : plus rien ne part.
    let mut bench = Bench::simple();
    bench.session.impose_plan(plan.clone()).expected();
    for l in plan.lines() {
        bench.session.send_line(l).expected();
    }
    let r = bench.session.send_line("afficher configuration");
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.lines(), plan.lines());
}

// exigence: BRIEF-SIG-1
#[test]
fn p02_plan_imposed_twice_refused() {
    let plan = PlanCli {
        enter: Vec::new(),
        commands: vec_s(&[CMD_A]),
        validate: Vec::new(),
        exit: Vec::new(),
    };
    let mut bench = Bench::simple();
    bench.session.impose_plan(plan.clone()).expected();
    assert_eq!(bench.session.plan_imposed(), Some(&plan));
    let other = PlanCli {
        commands: vec_s(&[CMD_B]),
        ..plan.clone()
    };
    let r = bench.session.impose_plan(other);
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    // Le premier plan reste le seul en vigueur.
    assert_eq!(bench.session.plan_imposed(), Some(&plan));
    let r = bench.session.send_line(CMD_B);
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.bytes_count(), 0);
}

// exigence: BRIEF-SEC-1, BRIEF-TEST-7
#[test]
fn c01_control_characters_refused() {
    let bad = [
        "\n", "\r", "\0", "\x1b", "\x07", "\x08", "\x0b", "\x0c", "\x7f", "\r\n", "\x1b[2J",
        "\x01", "\x1f",
    ];
    for m in bad {
        for form in 0..3 {
            let line = match form {
                0 => format!("definir contact a{m}b"),
                1 => format!("definir contact noc{m}"),
                _ => format!("{m}definir contact noc"),
            };
            // Sans plan.
            let mut bench = Bench::simple();
            let r = bench.session.send_line(&line);
            assert!(
                matches!(r, Err(ConnectionError::DeniedOperation { .. })),
                "{line:?} acceptée sans plan : {r:?}"
            );
            assert_eq!(bench.bytes_count(), 0, "{line:?} est partie");
            assert!(bench.session.log().is_empty());

            // Avec un plan qui contient exactement cette ligne : le plan ne l'autorise pas.
            let mut bench = Bench::simple();
            let plan = PlanCli {
                enter: Vec::new(),
                commands: vec![line.clone()],
                validate: Vec::new(),
                exit: Vec::new(),
            };
            let _ = bench.session.impose_plan(plan);
            let r = bench.session.send_line(&line);
            assert!(
                matches!(r, Err(ConnectionError::DeniedOperation { .. })),
                "{line:?} acceptée par un plan : {r:?}"
            );
            assert_eq!(bench.bytes_count(), 0, "{line:?} est partie");
        }
    }
}

// exigence: BRIEF-TEST-7
#[test]
fn c02_tab_accepted() {
    let mut bench = Bench::simple();
    let line = "definir\tcontact noc";
    let r = bench.session.send_line(line);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(bench.lines(), vec![line]);
    assert_eq!(texts(bench.session.log()), vec![line]);
}

// exigence: BRIEF-TEST-7
#[test]
fn c03_line_too_long_in_bytes() {
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.line_max = 64;
    let just = format!(
        "definir contact {}",
        "a".repeat(64 - "definir contact ".len())
    );
    assert_eq!(just.len(), 64);
    let too_much = format!("{just}a");
    // Multi-octets : 33 caractères de 2 octets font 66 octets.
    let multi = "é".repeat(33);
    assert!(multi.chars().count() < 64 && multi.len() > 64);

    let mut bench = Bench::new(rules.clone(), &[]);
    assert!(bench.session.send_line(&just).is_ok());
    assert_eq!(bench.lines(), vec![just.clone()]);

    for line in [&too_much, &multi] {
        let mut bench = Bench::new(rules.clone(), &[]);
        let r = bench.session.send_line(line);
        assert!(
            matches!(r, Err(ConnectionError::DeniedOperation { .. })),
            "{r:?}"
        );
        assert_eq!(bench.bytes_count(), 0);
    }
    // La limite par défaut est celle du contrat : 1 024 octets.
    let mut bench = Bench::simple();
    assert!(bench.session.send_line(&"b".repeat(1024)).is_ok());
    let mut bench = Bench::simple();
    let r = bench.session.send_line(&"b".repeat(1025));
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn c04_plan_too_long_refused() {
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.max_lines_per_plan = 5;
    // 1 + 3 + 1 = 5 lignes : accepté. Avec 6 : refusé.
    let five = PlanCli {
        enter: vec_s(&["configurer direct"]),
        commands: vec_s(&[CMD_A, CMD_B, CMD_C]),
        validate: Vec::new(),
        exit: vec_s(&["terminer"]),
    };
    let six = PlanCli {
        validate: vec_s(&["valider"]),
        ..five.clone()
    };
    let mut bench = Bench::new(rules.clone(), &[]);
    assert!(bench.session.impose_plan(five).is_ok());
    let mut bench = Bench::new(rules.clone(), &[]);
    let r = bench.session.impose_plan(six);
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.bytes_count(), 0);

    // Des lignes de retour arrière hors limite sont refusées aussi.
    let mut bench = Bench::new(rules, &[]);
    let r = bench
        .session
        .authorize_rollback(vec_s(&["a", "b", "c", "d", "e", "f"]));
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
}

// exigence: BRIEF-TEST-7, BRIEF-SIG-1
#[test]
fn c05_build_plan_bounds_line_count() {
    let mut plugin = PluginTest::inverse_items();
    plugin.force = Some((0..8).map(|i| format!("definir contact c{i}")).collect());
    let mut rules = rules_for(&plugin);
    rules.max_lines_per_plan = 5;
    let r = build_cli_plan(&plugin, &diff_standard(), &rules);
    assert!(
        matches!(&r, Err(ConnectionError::PluginCliError { .. })),
        "{r:?}"
    );

    // Avec la limite du contrat, les mêmes 8 commandes (+ préambule et sortie) passent.
    let plan = build_cli_plan(&plugin, &diff_standard(), &rules_for(&plugin)).expected();
    assert_eq!(plan.lines().len(), 10);
}

// exigence: BRIEF-TEST-7, BRIEF-SEC-1
#[test]
fn c06_plan_with_control_character_refused_before_send() {
    for bad_value in [
        "definir contact a\nb",
        "definir contact a\x1bb",
        "definir contact a\0b",
    ] {
        let mut plugin = PluginTest::inverse_items();
        plugin.force = Some(vec_s(&[CMD_A, bad_value]));
        let mut bench = Bench::purpose(&plugin);
        let r = build_cli_plan(&plugin, &diff_standard(), &rules_for(&plugin));
        assert!(
            matches!(&r, Err(ConnectionError::PluginCliError { .. })),
            "{bad_value:?} : {r:?}"
        );
        // Dans le cycle complet : rien ne part, même pas le préambule ni la première commande.
        let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
        assert!(
            matches!(&err, ConnectionError::PluginCliError { .. }),
            "{err:?}"
        );
        assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
        assert_eq!(bench.bytes_count(), 0);
        assert!(bench.session.log().is_empty());
        assert_eq!(plugin.calls_apply.load(Ordering::SeqCst), 0);
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn j01_log_exactly_lines_parts() {
    let plan = PlanCli {
        enter: vec_s(&["configurer direct"]),
        commands: vec_s(&[CMD_A, CMD_B]),
        validate: Vec::new(),
        exit: vec_s(&["terminer"]),
    };
    let mut bench = Bench::simple();
    bench.session.impose_plan(plan).expected();
    bench.session.send_line("configurer direct").expected();
    bench.session.send_line(CMD_A).expected();
    // Refus : ni le journal, ni l'équipement, ni l'observateur ne voient cette ligne.
    let r = bench.session.send_line("definir autre z");
    assert!(r.is_err());
    let r = bench.session.send_line("def\nini");
    assert!(r.is_err());
    let expected = vec!["configurer direct", CMD_A];
    assert_eq!(texts(bench.session.log()), expected);
    assert_eq!(bench.lines(), expected);
    assert_eq!(texts(&lock(&bench.spy.sent_items)), expected);
}

// =============================================================================================
// Annulation, échéance, plafonds
// =============================================================================================

// exigence: BRIEF-TEST-6, BRIEF-TEST-7
#[test]
fn a01_cancel_before_send_denied() {
    let mut bench = Bench::simple();
    assert!(!bench.session.cancellation().is_cancelled());
    bench.session.cancellation().cancel();
    assert!(bench.session.cancellation().is_cancelled());
    let r = bench.session.send_line("afficher configuration");
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.bytes_count(), 0);

    // Dans le cycle complet : rien ne part, et l'effet est `Unchanged`.
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.session.cancellation().cancel();
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert_eq!(bench.bytes_count(), 0);
    assert!(bench.session.log().is_empty());
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
}

// exigence: BRIEF-TEST-6, BRIEF-PROD-4
#[test]
fn a02_cancel_in_progress_rollback_complete() {
    let mut plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    // Le plugin lève l'annulation juste après sa première commande.
    plugin.cancel_after = Some((bench.session.cancellation().clone(), 1));

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
    // La deuxième commande n'est jamais partie ; le retour arrière et la sortie échappent à
    // l'annulation.
    assert_eq!(
        bench.lines(),
        vec!["configurer direct", CMD_A, "annuler contact", "terminer"]
    );
    assert_eq!(plugin.applied_all(), vec![vec_s(&[CMD_A])]);
    assert_eq!(bench.config(), cfg(&[("hostname", "r1")]));
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-TEST-6
#[test]
fn a03_write_deadline_denied() {
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.write_deadline = Duration::from_millis(400);
    let mut bench = Bench::new(rules, &[]);
    let plan = PlanCli {
        enter: Vec::new(),
        commands: vec_s(&[CMD_A, CMD_B]),
        validate: Vec::new(),
        exit: Vec::new(),
    };
    bench.session.impose_plan(plan).expected();
    bench.session.send_line(CMD_A).expected();
    std::thread::sleep(Duration::from_millis(900));
    let r = bench.session.send_line(CMD_B);
    assert!(
        matches!(r, Err(ConnectionError::DeniedOperation { .. })),
        "{r:?}"
    );
    assert_eq!(bench.lines(), vec![CMD_A]);
}

// exigence: BRIEF-TEST-6, BRIEF-PROD-4
#[test]
fn a04_write_deadline_exceeded_rollback_proceeds_anyway() {
    let mut plugin = PluginTest::inverse_items();
    plugin.pause_after_first = Some(Duration::from_millis(900));
    let mut rules = rules_for(&plugin);
    rules.write_deadline = Duration::from_millis(400);
    let mut bench = Bench::new(rules, &[("hostname", "r1")]);

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { .. }),
        "{err:?}"
    );
    // La deuxième commande est refusée par l'échéance ; la défaite de la première part malgré
    // l'échéance passée (elle a la sienne).
    assert_eq!(
        bench.lines(),
        vec!["configurer direct", CMD_A, "annuler contact", "terminer"]
    );
    assert_eq!(bench.config(), cfg(&[("hostname", "r1")]));
}

// exigence: BRIEF-TEST-6, BRIEF-TEST-7
#[test]
fn d01_wait_timeout_bounded_by_core() {
    // Un plugin qui demande un jour ne dépasse pas le plafond du cœur.
    let mut caps = PluginTest::inverse_items().capabilities();
    caps.command_timeout = Duration::from_secs(86_400);
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.command_timeout = Duration::from_secs(1000);
    let rules = rules.with_capabilities(&caps);
    assert_eq!(rules.command_timeout, COMMAND_TIMEOUT_CAP);

    let mut bench = Bench::new(rules, &[]);
    let r = bench
        .session
        .wait_prompt("x#", Duration::from_secs(86_400));
    assert!(
        matches!(&r, Err(ConnectionError::TimeoutExceeded { .. })),
        "{r:?}"
    );
    {
        let e = lock(&bench.state);
        assert!(!e.timeouts.is_empty());
        assert!(
            e.timeouts.iter().all(|d| *d <= COMMAND_TIMEOUT_CAP),
            "{:?}",
            e.timeouts
        );
    }

    // Une demande plus courte du plugin est respectée.
    let mut bench = Bench::new(CliSessionRules::by_default(PROMPT), &[]);
    let r = bench
        .session
        .wait_prompt("x#", Duration::from_millis(50));
    assert!(
        matches!(&r, Err(ConnectionError::TimeoutExceeded { .. })),
        "{r:?}"
    );
    {
        let e = lock(&bench.state);
        assert!(!e.timeouts.is_empty());
        assert!(
            e.timeouts.iter().all(|d| *d <= Duration::from_millis(50)),
            "{:?}",
            e.timeouts
        );
    }

    // Le cœur borne aussi la valeur par défaut : 30 s, jamais relevée par un plugin.
    let mut caps = PluginTest::inverse_items().capabilities();
    caps.command_timeout = Duration::from_secs(3600);
    let r = CliSessionRules::by_default(PROMPT).with_capabilities(&caps);
    assert_eq!(r.command_timeout, Duration::from_secs(30));
    assert_eq!(r.line_max, 1024);
    assert_eq!(r.max_lines_per_plan, 10_000);
    assert_eq!(r.write_deadline, Duration::from_secs(600));
}

// =============================================================================================
// Stratégies de retour arrière
// =============================================================================================

// exigence: BRIEF-PROD-4
#[test]
fn r01_rollback_native_commit() {
    let plugin = PluginTest::native();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
    let (line, _, _) = denial(&err).expected();
    assert_eq!(line, CMD_B);

    // Abandon natif, une fois ; ni validation, ni commande inverse ; la sortie vient après.
    assert_eq!(
        bench.lines(),
        vec![
            "configurer candidat",
            CMD_A,
            CMD_B,
            "abandonner",
            "terminer"
        ]
    );
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 1);
    assert!(plugin.applied_all().is_empty());
    assert_eq!(bench.config(), cfg(&[("hostname", "r1")]));
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r02_rollback_inverse_commands() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir emplacement".to_owned()));

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);

    // Les trois lignes parties (la dernière a été refusée : elle compte) ont chacune leur inverse,
    // en ordre rétrograde, puis la sortie.
    assert_eq!(
        bench.lines(),
        vec![
            "configurer direct",
            CMD_A,
            CMD_B,
            CMD_C,
            "annuler emplacement",
            "annuler description",
            "annuler contact",
            "terminer"
        ]
    );
    // Le plugin reçoit les seules lignes de commande parties : ni le préambule, ni la sortie.
    assert_eq!(plugin.applied_all(), vec![vec_s(&[CMD_A, CMD_B, CMD_C])]);
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    assert_eq!(bench.config(), cfg(&[("hostname", "r1")]));
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r03_absence_rollback_unknown_state() {
    let plugin = PluginTest::without_return();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { device, reason }
            if device == "sw1" && !reason.is_empty()),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);

    let lines = bench.lines();
    // Pas de nouvel essai à l'aveugle : la ligne refusée n'est partie qu'une fois, la suivante pas
    // du tout, et aucune ligne de défaite n'est inventée.
    assert_eq!(lines.iter().filter(|l| l.as_str() == CMD_B).count(), 1);
    assert!(!lines.iter().any(|l| l == CMD_C), "{lines:?}");
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("annuler") || l.starts_with("abandonner")),
        "{lines:?}"
    );
    // Au plus la sortie du mode de configuration après l'échec.
    let after: Vec<&str> = lines
        .iter()
        .skip_while(|l| l.as_str() != CMD_B)
        .skip(1)
        .map(String::as_str)
        .collect();
    assert!(after.is_empty() || after == vec!["terminer"], "{after:?}");
    assert!(plugin.applied_all().is_empty());
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    // L'équipement garde les lignes parties : le cœur ne prétend pas qu'il est revenu en arrière.
    assert_eq!(
        bench.config().get("contact").map(String::as_str),
        Some("noc")
    );
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-PROD-4
#[test]
fn r04_native_validation_failed_abandon_native() {
    let mut plugin = PluginTest::native();
    plugin.mode_validate = ValidateMode::Failed;
    let mut bench = Bench::purpose(&plugin);

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 1);
    let lines = bench.lines();
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == "abandonner").count(),
        1
    );
    assert_eq!(lines.last().map(String::as_str), Some("terminer"));
    assert!(plugin.applied_all().is_empty());
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r05_native_validation_expired_no_blind_abandon() {
    let mut plugin = PluginTest::native();
    plugin.mode_validate = ValidateMode::Expire;
    let mut bench = Bench::purpose(&plugin);

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { device, .. } if device == "sw1"),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    // L'effet de la validation est inconnu : on n'abandonne pas à l'aveugle.
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    assert!(!bench.lines().iter().any(|l| l == "abandonner"));
    assert!(!bench.session.is_usable());

    // Un abandon natif qui échoue lui-même laisse aussi l'équipement dans un état inconnu.
    let mut plugin = PluginTest::native();
    plugin.abandon_on_error = true;
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
}

// exigence: BRIEF-PROD-4
#[test]
fn r06_inverses_only_partial_lines() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir contact".to_owned()));

    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::CliApplicationCancelled { .. }),
        "{err:?}"
    );
    // La première commande est refusée : elle seule est partie, donc elle seule est défaite.
    assert_eq!(plugin.applied_all(), vec![vec_s(&[CMD_A])]);
    assert_eq!(
        bench.lines(),
        vec!["configurer direct", CMD_A, "annuler contact", "terminer"]
    );
    assert!(!bench.lines().iter().any(|l| l == CMD_B || l == CMD_C));
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r07_rollback_fails_on_desynchronized_device() {
    // Le plugin ne sait pas calculer les inverses.
    let mut plugin = PluginTest::inverse_items();
    plugin.inverse_errors = true;
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { device, .. } if device == "sw1"),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    assert!(!bench.session.is_usable());

    // L'équipement refuse une ligne de défaite.
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| {
        e.refused.push("definir description".to_owned());
        e.refused.push("annuler".to_owned());
    });
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-TEST-6
#[test]
fn r08_outage_during_write() {
    // Coupure de la liaison pendant une commande, plugin sans retour arrière.
    let plugin = PluginTest::without_return();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.cut.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    assert!(!bench.session.is_usable());

    // Coupure, plugin à commandes inverses : la défaite ne peut pas partir, état inconnu.
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.cut.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    assert!(!bench.session.is_usable());
    assert!(!bench.lines().iter().any(|l| l == CMD_C));
}

// exigence: BRIEF-TEST-6, BRIEF-PROD-4
#[test]
fn r09_line_in_progress_at_timeout_counts_as_part() {
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    // L'équipement ne répond pas à la deuxième commande.
    bench.set(|e| e.silent.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(
            &err,
            ConnectionError::CliApplicationCancelled { .. }
                | ConnectionError::DeviceDesynchronized { .. }
        ),
        "{err:?}"
    );
    // La ligne muette est partie : le plugin doit en recevoir la défaite, comme de la première.
    assert_eq!(plugin.applied_all(), vec![vec_s(&[CMD_A, CMD_B])]);
    assert!(!bench.lines().iter().any(|l| l == CMD_C));
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-TEST-6
#[test]
fn r10_session_unusable_after_error() {
    let plugin = PluginTest::without_return();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { .. }),
        "{err:?}"
    );
    assert!(!bench.session.is_usable());

    let prior = bench.lines();
    let r = bench.session.send_line("afficher configuration");
    assert!(r.is_err(), "une session en erreur a encore servi");
    // Un second cycle sur la même session ne part pas non plus.
    let r = launch(&plugin, &mut bench, &diff_standard());
    assert!(r.is_err());
    assert_eq!(bench.lines(), prior);
    // Une lecture non plus.
    let r = read_isolated_config(&plugin, &mut bench.session, &ctx());
    assert!(r.is_err());
    assert_eq!(bench.lines(), prior);
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r11_rollback_authorized_only_after_failure() {
    let mut bench = Bench::simple();
    let plan = PlanCli {
        enter: Vec::new(),
        commands: vec_s(&[CMD_A]),
        validate: Vec::new(),
        exit: Vec::new(),
    };
    bench.session.impose_plan(plan).expected();
    // Sans échec préalable, une ligne de défaite ne part pas, que l'autorisation soit refusée tout de
    // suite ou au moment de l'envoi.
    let _ = bench
        .session
        .authorize_rollback(vec_s(&["annuler contact"]));
    let r = bench.session.send_line("annuler contact");
    assert!(
        r.is_err(),
        "ligne de retour arrière envoyée sans échec : {r:?}"
    );
    assert!(!bench.lines().iter().any(|l| l == "annuler contact"));
    // Une ligne de retour arrière à caractère de contrôle est refusée, échec ou non.
    let r = bench
        .session
        .authorize_rollback(vec_s(&["annuler a\nb"]));
    assert!(r.is_err());
}

// =============================================================================================
// Confidentialité
// =============================================================================================

/// Un `SessionCli` qui n'a que les deux méthodes du contrat : si le trait gagnait une méthode
/// obligatoire (accès à un secret, à un socket), ce fichier ne compilerait plus.
struct SessionWithoutSecret;

impl SessionCli for SessionWithoutSecret {
    fn send_line(&mut self, line: &str) -> Result<String, ConnectionError> {
        Ok(line.to_owned())
    }
    fn wait_prompt(
        &mut self,
        prompt: &str,
        _timeout: Duration,
    ) -> Result<String, ConnectionError> {
        Ok(prompt.to_owned())
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn s01_confidentiality_credentials() {
    // 1. Le trait ne demande que deux méthodes.
    let mut dummy = SessionWithoutSecret;
    let s: &mut dyn SessionCli = &mut dummy;
    assert_eq!(s.send_line("x").expected(), "x");

    // 2. Le cœur détient les identifiants : le plugin, lui, ne reçoit que des sorties d'équipement.
    //    La session `Debug` ne montre que des compteurs, jamais les lignes ni un secret.
    let secret = "Tx9LigneSecrete";
    let line = format!("definir password {secret}");
    let mut bench = Bench::simple();
    let plan = PlanCli {
        enter: Vec::new(),
        commands: vec![line.clone()],
        validate: Vec::new(),
        exit: Vec::new(),
    };
    bench.session.impose_plan(plan).expected();
    bench.session.send_line(&line).expected();
    let debug = format!("{:?}", bench.session);
    assert!(!debug.contains(secret), "{debug}");
    assert!(!debug.contains("password"), "{debug}");
    // Mais le journal garde la ligne exacte (c'est la preuve de ce qui est parti) et l'observateur
    // la reçoit aussi.
    assert_eq!(texts(bench.session.log()), vec![line.as_str()]);
    assert_eq!(texts(&lock(&bench.spy.sent_items)), vec![line.as_str()]);
    assert_eq!(bench.lines(), vec![line.clone()]);

    // 3. Un plugin qui rend une erreur à partir de ce qu'il a vu ne peut pas avoir vu de secret :
    //    la session n'a pas de moyen d'en rendre un.
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    let output = read_isolated_config(&plugin, &mut bench.session, &ctx()).expected();
    assert!(output == tree(&[("hostname", "r1")]));
    assert!(!format!("{:?}", bench.session).contains("hostname"));
}

// exigence: BRIEF-SEC-1
#[test]
fn s05_mask_line_rules() {
    assert_eq!(
        mask_line("username admin password 7 0822455D0A16", &[]),
        "username admin password ***"
    );
    assert_eq!(
        mask_line("enable use-vrf x", &["enable".to_owned()]),
        "enable ***"
    );
    // Sans tenir compte de la casse, pour les mots par défaut comme pour les motifs.
    assert_eq!(
        mask_line("snmp COMMUNITY public RO", &[]),
        "snmp COMMUNITY ***"
    );
    assert_eq!(
        mask_line("ENABLE use-vrf x", &["enable".to_owned()]),
        "ENABLE ***"
    );
    assert_eq!(
        mask_line("enable secret 5 abc", &[]),
        "enable secret ***"
    );
    assert_eq!(mask_line("crypto key abc123", &[]), "crypto key ***");
    assert_eq!(mask_line("api token abcdef", &[]), "api token ***");
    // Le premier mot-clé masque tout le reste, même un second mot-clé.
    assert_eq!(
        mask_line("x password a secret b", &[]),
        "x password ***"
    );
    // Une ligne sans mot-clé reste intacte.
    assert_eq!(
        mask_line("definir description lien-nord", &[]),
        "definir description lien-nord"
    );
    assert_eq!(mask_line("", &[]), "");
    // Masquer une ligne déjà masquée ne la change pas.
    assert_eq!(mask_line("a password ***", &[]), "a password ***");
    // Le secret ne reste nulle part.
    assert!(!mask_line("username admin password 7 0822455D0A16", &[]).contains("0822455D0A16"));
}

// exigence: BRIEF-SEC-1, BRIEF-PROD-4
#[test]
fn s06_command_refused_masked_and_bounded() {
    let secret = "Tx9Delta";
    // Plugin avec retour arrière : le refus est la cause de `CliApplicationCancelled`.
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir password".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_with("password", secret))
        .err()
        .expected();
    let (line, response, _) = denial(&err).expected();
    assert_eq!(line, "definir password ***");
    assert!(!response.contains(secret), "{response:?}");
    let everything = format!("{err} | {err:?}");
    assert!(!everything.contains(secret), "{everything}");
    // L'équipement, lui, a bien reçu la vraie ligne.
    assert!(
        bench.lines()
            .contains(&format!("definir password {secret}"))
    );

    // Plugin sans retour arrière : l'erreur d'état inconnu ne contient pas non plus le secret.
    let plugin = PluginTest::without_return();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir password".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_with("password", secret))
        .err()
        .expected();
    let everything = format!("{err} | {err:?}");
    assert!(!everything.contains(secret), "{everything}");

    // La réponse de l'équipement est bornée à 512 caractères.
    let plugin = PluginTest::inverse_items();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| {
        e.refused.push("definir contact".to_owned());
        e.denial_text = Some("z".repeat(2000));
    });
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    let (_, response, _) = denial(&err).expected();
    assert!(!response.is_empty());
    assert!(
        response.chars().count() <= 512,
        "{} caractères",
        response.chars().count()
    );
}

// exigence: BRIEF-SEC-1, BRIEF-TEST-7
#[test]
fn s07_plan_refused_masked() {
    let mut plugin = PluginTest::inverse_items();
    plugin.force = Some(vec_s(&["definir password Tx9Alpha\nTx9Beta"]));
    let r = build_cli_plan(&plugin, &diff_standard(), &rules_for(&plugin));
    assert!(
        matches!(&r, Err(ConnectionError::PluginCliError { .. })),
        "{r:?}"
    );
    let err = r.err().expected();
    let everything = format!("{err} | {err:?}");
    assert!(!everything.contains("Tx9Alpha"), "{everything}");
    assert!(!everything.contains("Tx9Beta"), "{everything}");

    // Une ligne trop longue qui commence par un secret : même règle.
    let mut plugin = PluginTest::inverse_items();
    plugin.force = Some(vec![format!(
        "definir password Tx9Gamma{}",
        "q".repeat(2000)
    )]);
    let r = build_cli_plan(&plugin, &diff_standard(), &rules_for(&plugin));
    assert!(r.is_err());
    let err = r.err().expected();
    let everything = format!("{err} | {err:?}");
    assert!(!everything.contains("Tx9Gamma"), "{everything}");
}

// exigence: BRIEF-SEC-1
#[test]
fn s08_plugin_secret_patterns_in_errors() {
    let secret = "Tx9Zeta";
    let mut plugin = PluginTest::inverse_items();
    plugin.patterns = vec_s(&["jeton-snmp"]);
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir jeton-snmp".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_with("jeton-snmp", secret))
        .err()
        .expected();
    let (line, response, _) = denial(&err).expected();
    assert_eq!(line, "definir jeton-snmp ***");
    assert!(!response.contains(secret), "{response:?}");
    let everything = format!("{err} | {err:?}");
    assert!(!everything.contains(secret), "{everything}");
    // Pour l'affichage d'un plan, `mask_line` avec les motifs du plugin cache la valeur.
    let plan = build_cli_plan(
        &plugin,
        &diff_with("jeton-snmp", secret),
        &rules_for(&plugin),
    )
    .expected();
    let displayed: Vec<String> = plan
        .lines()
        .iter()
        .map(|l| mask_line(l, &plugin.capabilities().secret_patterns))
        .collect();
    assert!(!displayed.join("\n").contains(secret));
    assert!(
        displayed.contains(&"definir jeton-snmp ***".to_owned()),
        "{displayed:?}"
    );
}

// =============================================================================================
// Isolation des pannes et délais de session
// =============================================================================================

// exigence: BRIEF-TEST-7
#[test]
fn s02_isolation_panic_plugin() {
    let plugin = PluginTest::inverse_items();
    plugin.arm(Panic::Read);
    let mut bench = Bench::purpose(&plugin);
    let r = read_isolated_config(&plugin, &mut bench.session, &ctx());
    assert!(
        matches!(&r, Err(ConnectionError::PluginCliError { plugin, .. }) if plugin == NAME),
        "{:?}",
        r.err()
    );
    // Après une panique, la session n'est plus employée.
    assert!(!bench.session.is_usable());

    // Le processus et le plugin continuent : une autre session lit normalement.
    let mut other = Bench::purpose(&plugin);
    let lu = read_isolated_config(&plugin, &mut other.session, &ctx()).expected();
    assert!(lu == tree(&[("hostname", "r1")]));
    assert!(other.session.is_usable());
}

// exigence: BRIEF-TEST-7, BRIEF-PROD-4
#[test]
fn s09_panic_in_command_calculation() {
    let plugin = PluginTest::inverse_items();
    plugin.arm(Panic::Calculation);
    let r = build_cli_plan(&plugin, &diff_standard(), &rules_for(&plugin));
    assert!(
        matches!(&r, Err(ConnectionError::PluginCliError { plugin, .. }) if plugin == NAME),
        "{r:?}"
    );

    plugin.arm(Panic::Calculation);
    let mut bench = Bench::purpose(&plugin);
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::PluginCliError { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Unchanged);
    assert_eq!(bench.bytes_count(), 0);
}

// exigence: BRIEF-TEST-7, BRIEF-TEST-6
#[test]
fn s10_panic_during_write_and_during_rollback() {
    // Panique de `apply` après la première commande : les lignes parties sont défaites.
    let plugin = PluginTest::inverse_items();
    plugin.arm(Panic::Apply);
    let mut bench = Bench::purpose(&plugin);
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(
            &err,
            ConnectionError::CliApplicationCancelled { .. }
                | ConnectionError::DeviceDesynchronized { .. }
        ),
        "{err:?}"
    );
    assert_eq!(plugin.applied_all(), vec![vec_s(&[CMD_A])]);
    assert!(!bench.lines().iter().any(|l| l == CMD_B));
    assert!(!bench.session.is_usable());

    // Panique du calcul des inverses : le retour arrière échoue, état inconnu.
    let plugin = PluginTest::inverse_items();
    plugin.arm(Panic::Inverse);
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.refused.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { device, .. } if device == "sw1"),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    assert!(!bench.session.is_usable());
}

// exigence: BRIEF-TEST-6
#[test]
fn s03_session_timeout_management() {
    // Équipement muet : `TimeoutExceeded` de l'opération `cli`, borné par le délai de commande.
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.command_timeout = Duration::from_millis(150);
    let mut bench = Bench::new(rules, &[("hostname", "r1")]);
    bench.set(|e| e.silent.push("afficher".to_owned()));
    let r = bench.session.send_line("afficher configuration");
    assert!(
        matches!(&r, Err(ConnectionError::TimeoutExceeded { operation, duration })
            if operation == "cli" && *duration <= Duration::from_millis(150)),
        "{r:?}"
    );
    {
        let e = lock(&bench.state);
        assert!(!e.timeouts.is_empty());
        assert!(
            e.timeouts.iter().all(|d| *d <= Duration::from_millis(150)),
            "{:?}",
            e.timeouts
        );
    }

    // Dans une écriture, le mutisme laisse l'équipement dans un état inconnu et la session morte.
    let plugin = PluginTest::without_return();
    let mut bench = Bench::purpose(&plugin);
    bench.set(|e| e.silent.push("definir description".to_owned()));
    let err = launch(&plugin, &mut bench, &diff_standard()).err().expected();
    assert!(
        matches!(&err, ConnectionError::DeviceDesynchronized { .. }),
        "{err:?}"
    );
    assert_eq!(err.effect_writing(), WriteEffect::Uncertain);
    assert!(!bench.session.is_usable());
    assert!(!bench.lines().iter().any(|l| l == CMD_C));
}

// exigence: BRIEF-TEST-6
#[test]
fn s11_resynchronization_after_incoherent_output() {
    let mut bench = Bench::simple();
    // Une sortie perdue traîne dans le terminal.
    bench.set(|e| {
        e.output
            .push_back(b"reste d'une commande precedente\r\n".to_vec());
    });
    bench.session.resynchronize().expected();
    // La ligne vide a été envoyée, ce qui précédait est jeté : la commande suivante ne voit pas
    // le reste.
    let output = bench
        .session
        .send_line("afficher configuration")
        .expected();
    assert!(!output.contains("reste d'une commande"), "{output:?}");
    assert!(output.contains("hostname r1"), "{output:?}");
    assert_eq!(bench.lines().first().map(String::as_str), Some(""));

    // Équipement muet : la resynchronisation échoue et la session devient inutilisable.
    let mut rules = CliSessionRules::by_default(PROMPT);
    rules.command_timeout = Duration::from_millis(100);
    let mut bench = Bench::new(rules, &[]);
    bench.set(|e| e.silent.push(String::new()));
    let r = bench.session.resynchronize();
    assert!(r.is_err());
    assert!(!bench.session.is_usable());
}
