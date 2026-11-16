//! Tests d'acceptation verrouillés (WP123T) : calcul du plan d'une transaction pour un équipement
//! (`nos-txn::plan`, contrat WP106).
//!
//! Aucun réseau, aucun banc : le plan ne se connecte pas. Le module de test `t-plan` (avec son
//! augmentation `t-plan-aug`) et le module `example-conf` de l'exemple d'affichage sont inventés et écrits
//! ci-dessous. Les réglages effectifs sont construits par l'API de `nos-connect` (profil YAML et
//! capacités du `<hello>` écrits dans ce fichier). Les octets attendus suivent la sortie canonique
//! du codec XML de `nos-data` (contrat WP102) : compact, sans enveloppe, `xmlns` sur les éléments de
//! premier niveau, `nc` et `yang` déclarés là où un descendant en a besoin.
//!
//! Choix de ce fichier là où la spec du paquet et le contrat divergent : le contrat l'emporte
//! (`CheckSync`, cible `candidate` sans verrou refusée, empreinte `v2`, `Plan::display`).
//! Une valeur hors plage (`mtu` = 10) ou une entrée sans clé ne peut pas être construite dans un
//! `DataTree` (invariants I1 et I2 de `nos-data`) : le refus a lieu à la construction de B, avant
//! tout plan ; seule une feuille `mandatory` absente atteint `compute_plan` (voir `plan_target_invalid_denied`).

use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::Capabilities;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{
    DecodingOptions, EncodingOptions, decoder_edition_xml, encoder_edition_xml,
};
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::errors::{DataError, ValidationKind};
use nos_data::merge::{Edition, DefaultOperation};
use nos_data::value::DataValue;
use nos_devices::drifts::compare;
use nos_devices::errors::DeviceError;
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_store::engine::{
    DeviceChange, ConfigStored, Timestamp, DeviceId, Store, NewCommit,
    CommitNumber,
};
use nos_txn::errors::TxnError;
use nos_txn::plan::{
    ModificationTarget, PlanFingerprint, PlanStep, Plan, compute_plan, prepare_plan,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------------------
// Modules YANG de test
// ---------------------------------------------------------------------------------------

const T_PLAN: &str = r#"
module t-plan {
  yang-version 1.1; namespace "urn:nos:test:plan"; prefix tp;
  container systeme { leaf nom { type string; } }
  list interface {
    key nom;
    leaf description { type string { length "0..80"; } }
    leaf nom { type string; }
    leaf mtu { type uint16 { range "68..9000"; } default 1500; }
    leaf actif { type boolean; }
    leaf-list etiquette { type string; }
  }
  list regle {
    key id; ordered-by user;
    leaf id { type uint32; }
    leaf action { type string; }
  }
  container sonde { presence "sonde active"; leaf seuil { type uint8; mandatory true; } }
}
"#;

const T_PLAN_AUG: &str = r#"
module t-plan-aug {
  yang-version 1.1; namespace "urn:nos:test:plan-aug"; prefix tpa;
  import t-plan { prefix tp; }
  augment "/tp:interface" { leaf couleur { type string; } }
}
"#;

const EXAMPLE_CONFIG: &str = r#"
module ex-conf {
  yang-version 1.1; namespace "urn:example:conf"; prefix ec;
  container conf {
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; default 1500; }
    }
  }
}
"#;

const NS: &str = "urn:nos:test:plan";
const NS_AUG: &str = "urn:nos:test:plan-aug";
const NC: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const YNS: &str = "urn:ietf:params:xml:ns:yang:1";

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect : le lint du workspace vise aussi les fichiers de tests)
// ---------------------------------------------------------------------------------------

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

fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut c = ContextBuilder::new();
    for m in modules {
        c = c.add_module_text(m, FormatSource::Yang).expected();
    }
    Arc::new(c.compile().expected())
}

/// Contexte `t-plan` + `t-plan-aug`.
fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| compile(&[T_PLAN, T_PLAN_AUG])).clone()
}

/// Contexte `t-plan` seul (empreinte de schéma différente de `ctx()`).
fn ctx_base() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| compile(&[T_PLAN])).clone()
}

fn ctx_example() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| compile(&[EXAMPLE_CONFIG])).clone()
}

fn p(text: &str) -> DataPath {
    DataPath::parse(text).expected()
}

/// Chemin de l'interface `n`.
fn i(n: &str) -> String {
    format!("/t-plan:interface[nom='{n}']")
}

/// Chemin de la feuille `f` de l'interface `n`.
fn l(n: &str, f: &str) -> String {
    format!("{}/{f}", i(n))
}

/// Chemin de la règle `k`.
fn r(k: u32) -> String {
    format!("/t-plan:regle[id='{k}']")
}

/// Constructeur d'arbre chaîné.
struct Ar(DataTree);

impl Ar {
    fn new(ctx: &Arc<YangContext>) -> Ar {
        Ar(DataTree::new(Arc::clone(ctx)))
    }

    /// Feuille (ou entrée de liste de feuilles) avec son texte.
    fn f(mut self, path: &str, text: &str) -> Ar {
        self.0.define_text(&p(path), text).expected();
        self
    }

    /// Entrée de liste ou conteneur à présence, sans contenu.
    fn e(mut self, path: &str) -> Ar {
        self.0.create(&p(path)).expected();
        self
    }

    fn end(self) -> DataTree {
        self.0
    }
}

/// La config enregistrée de départ : `eth0` (description, mtu, actif) et `eth1` (description).
fn base_a(ctx: &Arc<YangContext>) -> Ar {
    Ar::new(ctx)
        .f(&l("eth0", "description"), "ancienne")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
}

fn id() -> DeviceId {
    DeviceId::new("r1").expected()
}

fn stored(a: &DataTree, version: u64) -> ConfigStored {
    ConfigStored {
        tree: a.clone(),
        version: CommitNumber(version),
        fingerprint_schema: a.fingerprint_schema(),
    }
}

fn profile_yaml(
    target: &str,
    lock: bool,
    validate: bool,
    deletion: &str,
    mode: &str,
    op: &str,
) -> String {
    format!(
        r#"name: t-profil
brand: exemple
model: banc
family: test
support_level: communautaire
recognition:
  - "urn:ietf:params:netconf:base:*"
modules:
  departure: ["t-plan"]
target_datastore: {target}
acquire_lock: {lock}
validate_before_commit: {validate}
deletion: {deletion}
default_operation: {op}
defaults_mode: {mode}
read_filters:
  - '<systeme xmlns="urn:nos:test:plan"/>'
"#
    )
}

/// Capacités du `<hello>` de test.
fn capabilities(candidate: bool, validate: bool, writable_running: bool) -> Capabilities {
    let mut uris = vec![
        "urn:ietf:params:netconf:base:1.0".to_owned(),
        "urn:ietf:params:netconf:base:1.1".to_owned(),
    ];
    if candidate {
        uris.push("urn:ietf:params:netconf:capability:candidate:1.0".to_owned());
    }
    if validate {
        uris.push("urn:ietf:params:netconf:capability:validate:1.1".to_owned());
    }
    if writable_running {
        uris.push("urn:ietf:params:netconf:capability:writable-running:1.0".to_owned());
    }
    Capabilities::from_uris(&uris).expected()
}

fn settings(
    target: &str,
    lock: bool,
    validate: bool,
    deletion: &str,
    mode: &str,
    caps: &Capabilities,
) -> EffectiveSettings {
    let profile = DeviceProfile::from_yaml(&profile_yaml(
        target,
        lock,
        validate,
        deletion,
        mode,
        "merge",
    ))
    .expected();
    profile.effective_settings(caps).expected()
}

/// `candidate`, verrou, `validate` annoncé, suppression `delete`, mode `trim`.
fn reg_candidate() -> EffectiveSettings {
    settings(
        "candidate",
        true,
        true,
        "delete",
        "trim",
        &capabilities(true, true, false),
    )
}

/// `running` (le profil demande aussi `validate`, annoncé : il doit rester ignoré).
fn reg_running(lock: bool) -> EffectiveSettings {
    settings(
        "running",
        lock,
        true,
        "delete",
        "trim",
        &capabilities(false, true, true),
    )
}

fn calc(a: &DataTree, b: &DataTree, r: &EffectiveSettings) -> Result<Plan, TxnError> {
    compute_plan(&id(), &stored(a, 12), b, r)
}

fn plan(a: &DataTree, b: &DataTree, r: &EffectiveSettings) -> Plan {
    calc(a, b, r).expected()
}

fn error(r: Result<Plan, TxnError>) -> TxnError {
    match r {
        Ok(p) => panic!("plan inattendu : {p:?}"),
        Err(e) => e,
    }
}

fn xml(p: &Plan) -> String {
    match String::from_utf8(p.load.clone()) {
        Ok(s) => s,
        Err(e) => panic!("charge non UTF-8 : {e}"),
    }
}

fn pos(text: &str, pattern: &str) -> usize {
    match text.find(pattern) {
        Some(n) => n,
        None => panic!("« {pattern} » absent de {text}"),
    }
}

fn device_r1() -> Device {
    Device::new(
        "r1",
        "192.0.2.10",
        "t-profil",
        CredentialsSource::Environment {
            user: "NOS_TEST_U".to_owned(),
            password: "NOS_TEST_P".to_owned(),
        },
        "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
    )
    .expected()
}

fn add_r1(store: &Store) {
    Inventory::on(store)
        .add(
            device_r1(),
            &["t-profil".to_owned()],
            "testeur",
            Timestamp(1),
        )
        .expected();
}

fn lp(bytes: &[u8]) -> Vec<u8> {
    let mut v = (bytes.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(bytes);
    v
}

/// Implémentation de référence du format `v2` du §2.5 du contrat (suite d'octets puis SHA-256).
struct EntryV2<'a> {
    device: &'a str,
    version_base: u64,
    target: IdDatastore,
    default_operation: DefaultOperation,
    schema: [u8; 32],
    mode: DefaultMode,
    steps: &'a [PlanStep],
    load: &'a [u8],
}

fn fingerprint_v2(e: &EntryV2<'_>) -> String {
    let EntryV2 {
        device,
        version_base,
        target,
        default_operation,
        schema,
        mode,
        steps,
        load,
    } = *e;
    let mut s: Vec<u8> = b"nos-txn-plan-v2".to_vec();
    s.extend(lp(device.as_bytes()));
    s.extend(version_base.to_le_bytes());
    s.extend(lp(target.name().as_bytes()));
    s.extend(lp(default_operation.xml_name().as_bytes()));
    s.extend(lp(&schema));
    s.extend(lp(mode.parameter().as_bytes()));
    s.extend((steps.len() as u32).to_le_bytes());
    for e in steps {
        let (kind, datastore) = match e {
            PlanStep::LockAction(d) => (1u8, Some(*d)),
            PlanStep::Edit(d) => (2, Some(*d)),
            PlanStep::Validate(d) => (3, Some(*d)),
            PlanStep::ValidateCandidate => (4, None),
            PlanStep::Unlock(d) => (5, Some(*d)),
            PlanStep::CheckSync => (6, None),
        };
        s.push(kind);
        if let Some(d) = datastore {
            s.extend(lp(d.name().as_bytes()));
        }
    }
    s.extend(lp(load));
    let checksum = Sha256::digest(&s);
    checksum.iter().map(|o| format!("{o:02x}")).collect()
}

fn fingerprint_of_plan(p: &Plan) -> String {
    fingerprint_v2(&EntryV2 {
        device: p.device.as_str(),
        version_base: p.version_base.0,
        target: p.target,
        default_operation: p.default_operation,
        schema: p.fingerprint_schema.bytes(),
        mode: p.defaults_mode,
        steps: &p.steps,
        load: &p.load,
    })
}

// ---------------------------------------------------------------------------------------
// Plan vide
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-DRYRUN-01, BRIEF-SIG-1
#[test]
fn plan_empty_if_no_change() {
    let c = ctx();
    let a = base_a(&c).end();
    let r = reg_candidate();

    // B = A : aucune étape, natif vide, résumé « aucun changement ».
    let empty = plan(&a, &a.clone(), &r);
    assert!(empty.steps.is_empty());
    assert!(empty.load.is_empty());
    assert!(empty.native().is_empty());
    assert!(empty.is_empty());
    assert_eq!(empty.summary(), "aucun changement\n");

    // B ne diffère de A que par une valeur par défaut posée explicitement (mtu = 1500).
    let b = base_a(&c).f(&l("eth1", "mtu"), "1500").end();

    // Mode `Reduce` : la forme réduite retire le défaut des deux côtés, le plan est vide.
    let reduced = plan(&a, &b, &r);
    assert!(reduced.steps.is_empty());
    assert!(reduced.load.is_empty());
    let drift = compare(&a, &b, DefaultMode::Reduce).expected();
    assert_eq!(reduced.steps.is_empty(), drift.is_empty());

    // Mode `Explicit` : une feuille posée explicitement à son défaut est une vraie différence.
    let mut r_explicit = reg_candidate();
    r_explicit.defaults_mode = DefaultMode::Explicit;
    let explicit = plan(&a, &b, &r_explicit);
    assert!(!explicit.steps.is_empty());
    assert!(xml(&explicit).contains("<mtu>1500</mtu>"));
    let drift = compare(&a, &b, DefaultMode::Explicit).expected();
    assert_eq!(explicit.steps.is_empty(), drift.is_empty());

    // Mode `Explicit` : un défaut marqué (posé par le serveur) côté A n'est pas une différence.
    let mut has_brand = a.clone();
    has_brand
        .define_default(&p(&l("eth1", "mtu")), DataValue::Uint16(1500))
        .expected();
    let brand = plan(&has_brand, &a, &r_explicit);
    assert!(brand.steps.is_empty());
    assert!(brand.load.is_empty());
    let identical = plan(&a, &a.clone(), &r_explicit);
    assert!(identical.steps.is_empty());
}

// ---------------------------------------------------------------------------------------
// Octets du document edit-config
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1
#[test]
fn plan_leaf_modified() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(
        r#"<interface xmlns="{NS}"><nom>eth0</nom><description>nouvelle</description></interface>"#
    );
    assert_eq!(xml(&p), expected);
    let text = xml(&p);
    assert!(!text.contains("eth1"));
    assert!(!text.contains("<mtu>"));
    assert!(!text.contains("<actif>"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_leaf_added() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth1", "mtu"), "1400").end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(r#"<interface xmlns="{NS}"><nom>eth1</nom><mtu>1400</mtu></interface>"#);
    assert_eq!(xml(&p), expected);
    assert!(!xml(&p).contains("operation"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_leaf_deleted() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = Ar::new(&c)
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><description nc:operation="delete"/></interface>"#
    );
    assert_eq!(xml(&p), expected);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_list_entry_created() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c)
        .f(&l("lo1", "description"), "boucle")
        .f(&l("lo1", "mtu"), "1400")
        .f(&l("lo1", "actif"), "true")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(
        r#"<interface xmlns="{NS}"><nom>lo1</nom><description>boucle</description><mtu>1400</mtu><actif>true</actif></interface>"#
    );
    assert_eq!(xml(&p), expected);
    assert!(!xml(&p).contains("operation"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_list_entry_deleted() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = Ar::new(&c)
        .f(&l("eth0", "description"), "ancienne")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}" nc:operation="delete"><nom>eth1</nom></interface>"#
    );
    assert_eq!(xml(&p), expected);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_leaf_list() {
    let c = ctx();
    let a = Ar::new(&c)
        .f(&format!("{}/etiquette[.='x']", i("eth0")), "x")
        .f(&format!("{}/etiquette[.='y']", i("eth0")), "y")
        .end();
    let b = Ar::new(&c)
        .f(&format!("{}/etiquette[.='y']", i("eth0")), "y")
        .f(&format!("{}/etiquette[.='z']", i("eth0")), "z")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><etiquette nc:operation="delete">x</etiquette><etiquette>z</etiquette></interface>"#
    );
    assert_eq!(xml(&p), expected);
    assert!(!xml(&p).contains(">y<"));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn plan_user_order_insert() {
    let c = ctx();
    let a = Ar::new(&c).e(&r(1)).e(&r(2)).e(&r(3)).end();

    // L'entrée 3 passe avant l'entrée 1 : `before` et la clé de l'entrée 1, en forme XPath.
    let b = Ar::new(&c).e(&r(3)).e(&r(1)).e(&r(2)).end();
    let p = plan(&a, &b, &reg_candidate());
    let expected = format!(
        r#"<regle xmlns="{NS}" xmlns:yang="{YNS}" yang:insert="before" yang:key="[id='1']"><id>3</id></regle>"#
    );
    assert_eq!(xml(&p), expected);

    // L'entrée 1 passe en dernier : `last`, sans clé.
    let b2 = Ar::new(&c).e(&r(2)).e(&r(3)).e(&r(1)).end();
    let p2 = plan(&a, &b2, &reg_candidate());
    let attendu2 =
        format!(r#"<regle xmlns="{NS}" xmlns:yang="{YNS}" yang:insert="last"><id>1</id></regle>"#);
    assert_eq!(xml(&p2), attendu2);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_keys_first() {
    let c = ctx();
    // `description` est déclarée avant la clé `name` dans le module.
    let a = Ar::new(&c)
        .f(&l("eth2", "description"), "a")
        .f(&l("eth2", "mtu"), "1400")
        .f(&l("eth2", "actif"), "false")
        .end();
    let b = Ar::new(&c)
        .f(&l("eth2", "description"), "b")
        .f(&l("eth2", "mtu"), "1300")
        .f(&l("eth2", "actif"), "true")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    let text = xml(&p);
    let key = pos(&text, "<nom>eth2</nom>");
    assert!(key < pos(&text, "<description>b</description>"));
    assert!(key < pos(&text, "<mtu>1300</mtu>"));
    assert!(key < pos(&text, "<actif>true</actif>"));
    // Les autres enfants suivent dans l'ordre du schéma.
    assert!(pos(&text, "<description>") < pos(&text, "<mtu>"));
    assert!(pos(&text, "<mtu>") < pos(&text, "<actif>"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_ancestors_only() {
    let c = ctx();
    let mut a = Ar::new(&c);
    for k in 0..100 {
        a = a.f(&l(&format!("if{k:03}"), "description"), "d");
    }
    let a = a.end();
    let mut b = a.clone();
    b.define_text(&p(&l("if042", "description")), "autre")
        .expected();
    let p = plan(&a, &b, &reg_candidate());
    let text = xml(&p);
    assert_eq!(text.matches("<interface").count(), 1);
    assert!(text.contains("<nom>if042</nom>"));
    assert!(!text.contains("if041"));
    assert!(!text.contains("if043"));
    assert!(text.len() < 300);
}

// exigence: RFC6241-7.2-MUST-1
#[test]
fn plan_namespaces() {
    let c = ctx();
    let color = |n: &str| format!("{}/t-plan-aug:couleur", i(n));
    let a = Ar::new(&c)
        .f(&l("eth0", "description"), "d")
        .f(&color("eth0"), "rouge")
        .end();
    let b = Ar::new(&c).f(&color("eth0"), "bleu").end();
    let p = plan(&a, &b, &reg_candidate());
    let text = xml(&p);
    // L'élément du module d'augmentation porte son espace de noms, pas celui du parent.
    assert!(text.contains(&format!(r#"<couleur xmlns="{NS_AUG}">bleu</couleur>"#)));
    assert!(!text.contains("<couleur>"));
    // Le premier niveau porte l'espace de noms du module de l'interface.
    assert!(text.starts_with(&format!(r#"<interface xmlns="{NS}""#)));
    // `nc` est lié à l'espace de noms de base de NETCONF, une seule fois, pour `operation`.
    assert_eq!(text.matches(&format!(r#"xmlns:nc="{NC}""#)).count(), 1);
    assert!(text.contains(r#"<description nc:operation="delete"/>"#));
    // Le document se relit avec le schéma et donne l'édition du plan.
    let reread_entry = decoder_edition_xml(&c, &p.load, &DecodingOptions::default()).expected();
    assert_eq!(reread_entry, p.revision_sent);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_deletion_per_profile() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = Ar::new(&c)
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
        .end();
    let caps = capabilities(true, true, false);

    let erase = plan(
        &a,
        &b,
        &settings("candidate", true, true, "delete", "trim", &caps),
    );
    let expected_delete = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><description nc:operation="delete"/></interface>"#
    );
    assert_eq!(xml(&erase), expected_delete);

    let removes = plan(
        &a,
        &b,
        &settings("candidate", true, true, "remove", "trim", &caps),
    );
    let expected_remove = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><description nc:operation="remove"/></interface>"#
    );
    assert_eq!(xml(&removes), expected_remove);
    assert!(!xml(&removes).contains("delete"));
    assert!(!xml(&erase).contains("remove"));
}

// ---------------------------------------------------------------------------------------
// Étapes selon les réglages
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2, NSO-TXN-HORSBANDE-01
#[test]
fn plan_candidate_steps() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    let p = plan(&a, &b, &reg_candidate());
    use PlanStep::*;
    use IdDatastore::Candidate;
    assert_eq!(
        p.steps,
        vec![
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            Validate(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ]
    );
    assert_eq!(p.target, Candidate);
    let text: Vec<String> = p.steps.iter().map(|e| e.to_string()).collect();
    assert_eq!(
        text.join(", "),
        "lock candidate, get-config running, edit-config candidate, validate candidate, commit, unlock candidate"
    );
}

// exigence: BRIEF-SIG-1, NSO-TXN-HORSBANDE-01
#[test]
fn plan_running_steps() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    use PlanStep::*;
    use IdDatastore::Running;

    // Sans verrou : le contrôle de synchro est en tête ; ni `commit` ni `validate`.
    let without = plan(&a, &b, &reg_running(false));
    assert_eq!(without.steps, vec![CheckSync, Edit(Running)]);
    assert_eq!(without.target, Running);

    // Avec verrou : `lock`, contrôle de synchro, `edit-config`, `unlock`.
    let with = plan(&a, &b, &reg_running(true));
    assert_eq!(
        with.steps,
        vec![
            LockAction(Running),
            CheckSync,
            Edit(Running),
            Unlock(Running)
        ]
    );
    assert!(!with.steps.contains(&ValidateCandidate));
    assert!(!with.steps.iter().any(|e| matches!(e, Validate(_))));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_without_validate_if_absent() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    // Le profil demande `validate`, la capacité n'est pas annoncée.
    let r = settings(
        "candidate",
        true,
        true,
        "delete",
        "trim",
        &capabilities(true, false, false),
    );
    let p = plan(&a, &b, &r);
    use PlanStep::*;
    use IdDatastore::Candidate;
    assert_eq!(
        p.steps,
        vec![
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ]
    );
    assert!(!p.steps.iter().any(|e| matches!(e, Validate(_))));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_without_lock_if_profile() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    let p = plan(&a, &b, &reg_running(false));
    use PlanStep::*;
    assert!(
        !p.steps
            .iter()
            .any(|e| matches!(e, LockAction(_) | Unlock(_)))
    );
    assert_eq!(
        p.steps,
        vec![CheckSync, Edit(IdDatastore::Running)]
    );
}

// exigence: RFC6241-7.5-MUST-4
#[test]
fn plan_candidate_without_lock_denied() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    // `:candidate` annoncée, profil `candidate` sans verrou : refusé, avec ou sans `validate`.
    for validate in [true, false] {
        let r = settings(
            "candidate",
            false,
            validate,
            "delete",
            "trim",
            &capabilities(true, true, false),
        );
        let e = error(calc(&a, &b, &r));
        match e {
            TxnError::Device(inner) => {
                assert!(matches!(
                    *inner,
                    DeviceError::IncompatibleProfile { .. }
                ));
            }
            other => panic!("Equipement(ProfilIncompatible) attendu, obtenu {other:?}"),
        }
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_target_impossible() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();

    // Profil `candidate`, `<hello>` sans `:candidate` : les réglages eux-mêmes sont refusés (WP104),
    // il n'y a donc aucun plan.
    let profile = DeviceProfile::from_yaml(&profile_yaml(
        "candidate",
        true,
        true,
        "delete",
        "trim",
        "merge",
    ))
    .expected();
    let denial = profile.effective_settings(&capabilities(false, true, true));
    match denial {
        Ok(r) => panic!("réglages inattendus : {r:?}"),
        Err(e) => assert!(matches!(
            e.cause(),
            ConnectionError::IncompatibleProfile { .. }
        )),
    }

    // Une cible autre que `running` ou `candidate` est refusée par le plan lui-même.
    let mut r = reg_running(true);
    r.target = IdDatastore::Startup;
    let e = error(calc(&a, &b, &r));
    match e {
        TxnError::Device(inner) => {
            assert!(matches!(
                *inner,
                DeviceError::IncompatibleProfile { .. }
            ));
        }
        other => panic!("Equipement(ProfilIncompatible) attendu, obtenu {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Refus avant tout plan
// ---------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-6, RFC7950-8.1-MUST-7, RFC7950-7.6.5-MUST-3
#[test]
fn plan_target_invalid_denied() {
    let c = ctx();
    let a = base_a(&c).end();

    // Valeur hors plage (mtu = 10, plage 68..9000) : B ne peut pas être construite, l'erreur donne
    // le chemin ; aucun plan n'existe.
    let mut b = a.clone();
    match b.define_text(&p(&l("eth0", "mtu")), "10") {
        Err(DataError::InvalidValue { path, .. }) => {
            assert!(path.to_string().ends_with("/mtu"));
        }
        other => panic!("ValeurInvalide attendue, obtenu {other:?}"),
    }

    // Entrée de liste sans sa clé : refusée à la construction, avec le chemin.
    match b.define_text(&p("/t-plan:interface/description"), "sans clé") {
        Err(DataError::MissingKeys { path, .. })
        | Err(DataError::InvalidPredicate { path, .. }) => {
            assert!(path.to_string().contains("interface"));
        }
        other => panic!("clé manquante attendue, obtenu {other:?}"),
    }

    // Feuille `mandatory` absente : B se construit, `compute_plan` la refuse et donne le chemin.
    let invalid = base_a(&c).e("/t-plan:sonde").end();
    let e = error(calc(&a, &invalid, &reg_candidate()));
    match e {
        TxnError::ValidationDenied(report) => {
            assert!(report.errors.iter().any(|x| {
                x.path.to_string().contains("sonde")
                    && matches!(&x.kind, ValidationKind::MissingMandatory { name } if name == "seuil")
            }));
        }
        other => panic!("ValidationRefusee attendue, obtenu {other:?}"),
    }

    // Même quand A et B sont égales : B invalide reste refusée (contrat, §2.4).
    let e = error(calc(&invalid, &invalid.clone(), &reg_candidate()));
    assert!(matches!(e, TxnError::ValidationDenied(_)));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_unknown_device() {
    let c = ctx();
    let store = Store::in_memory().expected();
    let inventory = Inventory::on(&store);
    let b = base_a(&c).end();
    let e = error(prepare_plan(
        &id(),
        ModificationTarget::Wanted(b),
        &inventory,
        &store,
        &c,
        &reg_candidate(),
    ));
    match e {
        TxnError::UnknownDevice { device } => assert_eq!(device, id()),
        other => panic!("EquipementInconnu attendu, obtenu {other:?}"),
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_never_synced() {
    let c = ctx();
    let store = Store::in_memory().expected();
    add_r1(&store);
    let inventory = Inventory::on(&store);
    let b = base_a(&c).end();
    let e = error(prepare_plan(
        &id(),
        ModificationTarget::Wanted(b),
        &inventory,
        &store,
        &c,
        &reg_candidate(),
    ));
    match e {
        TxnError::DeviceNotSynchronized { device } => assert_eq!(device, id()),
        other => panic!("EquipementNonSynchronise attendu, obtenu {other:?}"),
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_base_version() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    let r = reg_candidate();

    // `compute_plan` : la version de la copie fournie.
    let p7 = compute_plan(&id(), &stored(&a, 7), &b, &r).expected();
    let p12 = compute_plan(&id(), &stored(&a, 12), &b, &r).expected();
    assert_eq!(p7.version_base, CommitNumber(7));
    assert_eq!(p12.version_base, CommitNumber(12));
    assert_eq!(p7.device, id());
    assert_ne!(p7.fingerprint, p12.fingerprint);

    // `prepare_plan` : la version de la copie lue dans le magasin, pour une config voulue ou une
    // édition (même charge).
    let store = Store::in_memory().expected();
    add_r1(&store);
    let from_empty = diff(&DataTree::new(Arc::clone(&c)), &a).expected();
    store
        .validate_commit(NewCommit {
            author: "testeur".to_owned(),
            message: "copie".to_owned(),
            timestamp: Timestamp(2),
            changes: vec![DeviceChange::Config {
                device: id(),
                base: None,
                difference: from_empty,
            }],
        })
        .expected();
    let copy = store.read_config(&id(), &c).expected().expected();
    let inventory = Inventory::on(&store);

    let by_tree = prepare_plan(
        &id(),
        ModificationTarget::Wanted(b.clone()),
        &inventory,
        &store,
        &c,
        &r,
    )
    .expected();
    assert_eq!(by_tree.version_base, copy.version);

    let mut e = Edition::new_value(Arc::clone(&c));
    e.add(
        &p(&l("eth0", "description")),
        None,
        Some(DataValue::Chain("nouvelle".to_owned())),
        None,
    )
    .expected();
    let by_edition = prepare_plan(
        &id(),
        ModificationTarget::Edition(e),
        &inventory,
        &store,
        &c,
        &r,
    )
    .expected();
    assert_eq!(by_edition.version_base, copy.version);
    assert_eq!(by_edition.load, by_tree.load);
    assert_eq!(by_edition.fingerprint, by_tree.fingerprint);
}

// ---------------------------------------------------------------------------------------
// Empreinte
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1
#[test]
fn plan_fingerprint() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "aaa").end();
    let r = reg_candidate();

    // Deux plans identiques : même empreinte, identifiants différents (l'`id` n'entre pas).
    let p1 = plan(&a, &b, &r);
    let p2 = plan(&a, &b, &r);
    assert_eq!(p1.fingerprint, p2.fingerprint);
    assert_ne!(p1.id, p2.id);

    // Un octet de différence dans la charge.
    let b_other = base_a(&c).f(&l("eth0", "description"), "aab").end();
    let p3 = plan(&a, &b_other, &r);
    assert_eq!(p3.load.len(), p1.load.len());
    assert_eq!(p3.steps, p1.steps);
    assert_ne!(p3.load, p1.load);
    assert_ne!(p3.fingerprint, p1.fingerprint);

    // Seul le schéma diffère (mêmes octets) : A et B sont construites sur un autre contexte.
    let cb = ctx_base();
    let a_base = base_a(&cb).end();
    let b_base = base_a(&cb).f(&l("eth0", "description"), "aaa").end();
    let p_schema = plan(&a_base, &b_base, &r);
    assert_eq!(p_schema.load, p1.load);
    assert_eq!(p_schema.steps, p1.steps);
    assert_ne!(p_schema.fingerprint_schema, p1.fingerprint_schema);
    assert_ne!(p_schema.fingerprint, p1.fingerprint);

    // Seul `defaults_mode` diffère (même normalisation, mêmes octets).
    let mut r_mode = reg_candidate();
    r_mode.defaults_mode = DefaultMode::ReportAll;
    let p_mode = plan(&a, &b, &r_mode);
    assert_eq!(p_mode.load, p1.load);
    assert_eq!(p_mode.steps, p1.steps);
    assert_eq!(p_mode.defaults_mode, DefaultMode::ReportAll);
    assert_ne!(p_mode.fingerprint, p1.fingerprint);

    // Seul `default-operation` diffère.
    let mut r_op = reg_candidate();
    r_op.default_operation = DefaultOperation::Replacement;
    let p_op = plan(&a, &b, &r_op);
    assert_eq!(p_op.load, p1.load);
    assert_eq!(p_op.steps, p1.steps);
    assert_eq!(p_op.default_operation, DefaultOperation::Replacement);
    assert_ne!(p_op.fingerprint, p1.fingerprint);

    // La version de base et l'équipement comptent aussi.
    let p_version = compute_plan(&id(), &stored(&a, 13), &b, &r).expected();
    assert_ne!(p_version.fingerprint, p1.fingerprint);
    let other_id = DeviceId::new("r2").expected();
    let p_device = compute_plan(&other_id, &stored(&a, 12), &b, &r).expected();
    assert_ne!(p_device.fingerprint, p1.fingerprint);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_fingerprint_vector_v2() {
    use PlanStep::*;
    use IdDatastore::{Candidate, Running};

    // Vecteur fixe : le format `v2` du §2.5 du contrat, calculé hors du code (SHA-256 de la suite
    // d'octets). Si le format change, ces constantes cessent d'être égales.
    let load = br#"<conf xmlns="urn:example:conf"><interface><nom>eth0</nom><description>nouvelle</description></interface></conf>"#;
    let complete = fingerprint_v2(&EntryV2 {
        device: "r1",
        version_base: 12,
        target: Candidate,
        default_operation: DefaultOperation::Merge,
        schema: [0xAB; 32],
        mode: DefaultMode::Reduce,
        steps: &[
            LockAction(Candidate),
            CheckSync,
            Edit(Candidate),
            Validate(Candidate),
            ValidateCandidate,
            Unlock(Candidate),
        ],
        load,
    });
    assert_eq!(
        complete,
        "ccdb4b9b67ce6441282d540f6f8060330a4fed823d8bad038a36779971d4a497"
    );
    let empty = fingerprint_v2(&EntryV2 {
        device: "r1",
        version_base: 12,
        target: Running,
        default_operation: DefaultOperation::Merge,
        schema: [0xCD; 32],
        mode: DefaultMode::Explicit,
        steps: &[CheckSync, Edit(Running)],
        load: b"",
    });
    assert_eq!(
        empty,
        "bd044db46899190d2b0fb08c146b0e58777c4193b1b92e528ea83d2631892de4"
    );

    // Le plan calculé a exactement l'empreinte du format `v2` appliqué à ses propres champs.
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").end();
    for r in [reg_candidate(), reg_running(false), reg_running(true)] {
        let p = plan(&a, &b, &r);
        let hex = p.fingerprint.to_string();
        assert_eq!(hex, fingerprint_of_plan(&p));
        assert_eq!(p.fingerprint_schema, a.fingerprint_schema());
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|cur_path| cur_path.is_ascii_digit() || ('a'..='f').contains(&cur_path))
        );
        // `Display` puis `FromStr` redonnent la même empreinte (majuscules acceptées).
        assert_eq!(hex.parse::<PlanFingerprint>().expected(), p.fingerprint);
        assert_eq!(
            hex.to_uppercase().parse::<PlanFingerprint>().expected(),
            p.fingerprint
        );
    }
    // Un plan vide a aussi une empreinte, calculée sur des étapes et une charge vides.
    let p_empty = plan(&a, &a.clone(), &reg_candidate());
    assert_eq!(p_empty.fingerprint.to_string(), fingerprint_of_plan(&p_empty));
    // Texte mal formé : erreur typée.
    let refused_items = [
        "ab".repeat(31),
        "zz".repeat(32),
        "ab".repeat(33),
        String::new(),
    ];
    for text in &refused_items {
        assert!(matches!(
            text.parse::<PlanFingerprint>(),
            Err(TxnError::InvalidFingerprint { .. })
        ));
    }
}

// ---------------------------------------------------------------------------------------
// Affichage et contenu du plan
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1
#[test]
fn plan_debug_without_configuration() {
    let c = ctx();
    let a = Ar::new(&c)
        .f(&l("eth0", "description"), "SECRET-ancien-7QX")
        .end();
    let b = Ar::new(&c)
        .f(&l("eth0", "description"), "SECRET-nouveau-9ZK")
        .f(&l("lo-SECRET-42", "description"), "SECRET-boucle")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    for text in [format!("{p:?}"), format!("{p:#?}")] {
        assert!(!text.contains("SECRET"));
        assert!(!text.contains("<description>"));
        assert!(!text.contains("<interface"));
        assert!(!text.contains("xmlns"));
        // Les octets de la charge ne sont pas listés (« <i » = 60, 105).
        assert!(!text.contains("60, 105"));
        // Seule la taille de la charge est montrée.
        assert!(text.contains(&format!("octets_charge: {}", p.load.len())));
    }
}

// exigence: NSO-TXN-DRYRUN-02, NSO-TXN-DRYRUN-03
#[test]
fn plan_display_text() {
    let c = ctx_example();
    let cur_path = |s: &str| format!("/ex-conf:conf/interface[nom='{s}']");
    let a = Ar::new(&c)
        .f(&format!("{}/description", cur_path("eth0")), "ancienne")
        .end();
    let b = Ar::new(&c)
        .f(&format!("{}/description", cur_path("eth0")), "nouvelle")
        .f(&format!("{}/mtu", cur_path("lo1")), "1400")
        .end();
    let r = reg_candidate();
    let p = plan(&a, &b, &r);

    // Le natif de l'exemple du §2.6.
    let native = r#"<conf xmlns="urn:example:conf"><interface><nom>eth0</nom><description>nouvelle</description></interface><interface><nom>lo1</nom><mtu>1400</mtu></interface></conf>"#;
    assert_eq!(xml(&p), native);

    let summary = p.summary();
    let lines: Vec<&str> = summary.lines().collect();
    assert!(lines.contains(&format!("- {}/description = ancienne", cur_path("eth0")).as_str()));
    assert!(lines.contains(&format!("+ {}/description = nouvelle", cur_path("eth0")).as_str()));
    assert!(lines.contains(&format!("+ {}/mtu = 1400", cur_path("lo1")).as_str()));

    let expected = format!(
        "équipement : r1\nversion de base : 12\nempreinte : {}\nétapes : lock candidate, get-config running, edit-config candidate, validate candidate, commit, unlock candidate\n\nchangements :\n{}\nnatif :\n{}\n",
        p.fingerprint, summary, native
    );
    assert_eq!(p.display(), expected);

    // Plan vide : `étapes : none_one`, `none change`, pas de section `native`.
    let empty = plan(&a, &a.clone(), &r);
    let text = empty.display();
    let expected_empty = format!(
        "équipement : r1\nversion de base : 12\nempreinte : {}\nétapes : aucune\n\nchangements :\naucun changement\n",
        empty.fingerprint
    );
    assert_eq!(text.trim_end(), expected_empty.trim_end());
    assert!(!text.contains("natif"));
}

// exigence: NSO-TXN-DRYRUN-02
#[test]
fn plan_readable_summary() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("lo1", "description"), "boucle")
        .f(&l("lo1", "mtu"), "1400")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    let summary = p.summary();
    assert!(summary.ends_with('\n'));
    let lines: Vec<&str> = summary.lines().collect();
    assert!(lines.contains(&format!("- {} = ancienne", l("eth0", "description")).as_str()));
    assert!(lines.contains(&format!("+ {} = nouvelle", l("eth0", "description")).as_str()));
    assert!(lines.contains(&format!("+ {} = boucle", l("lo1", "description")).as_str()));
    assert!(lines.contains(&format!("+ {} = 1400", l("lo1", "mtu")).as_str()));
    // Chaque ligne est un `+`, un `-` ou un `>` ; rien sur ce qui ne change pas.
    assert!(
        lines
            .iter()
            .all(|x| x.starts_with("+ ") || x.starts_with("- ") || x.starts_with("> "))
    );
    assert!(!summary.contains("eth1"));
    assert!(!summary.contains(&l("eth0", "mtu")));
}

// exigence: NSO-TXN-DRYRUN-03, NSO-TXN-DRYRUN-04, BRIEF-SIG-1
#[test]
fn plan_native_identical_to_bytes() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("lo1", "mtu"), "1400")
        .end();
    let p = plan(&a, &b, &reg_candidate());
    assert!(!p.load.is_empty());
    assert_eq!(p.native(), p.load.as_slice());

    // Le texte « natif » de l'affichage est la charge, octet pour octet, plus un `\n`.
    let text = p.display();
    let (_, native) = match text.split_once("\nnatif :\n") {
        Some(x) => x,
        None => panic!("section natif absente de {text}"),
    };
    let mut expected = p.load.clone();
    expected.push(b'\n');
    assert_eq!(native.as_bytes(), expected.as_slice());

    // La charge est l'encodage compact, sans enveloppe, de l'édition du plan.
    let encoded = encoder_edition_xml(&p.revision_sent, &EncodingOptions::default()).expected();
    assert_eq!(encoded.as_bytes(), p.load.as_slice());
    assert!(!p.load.starts_with(b"<?xml"));
    assert!(!xml(&p).contains("<config"));
    assert!(!xml(&p).contains('\n'));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_deterministic() {
    let c = ctx();
    let a = base_a(&c).end();
    let b = base_a(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("lo1", "mtu"), "1400")
        .end();
    let r = reg_candidate();
    let first = plan(&a, &b, &r);
    for _ in 0..10 {
        let other = plan(&a, &b, &r);
        assert_eq!(other.load, first.load);
        assert_eq!(other.steps, first.steps);
        assert_eq!(other.fingerprint, first.fingerprint);
        assert_eq!(other.revision_sent, first.revision_sent);
        assert_eq!(other.difference, first.difference);
    }

    // B construite dans deux ordres d'insertion : mêmes octets, même empreinte.
    let b1 = Ar::new(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
        .f(&l("lo1", "mtu"), "1400")
        .f(&l("lo1", "description"), "boucle")
        .end();
    let b2 = Ar::new(&c)
        .f(&l("lo1", "description"), "boucle")
        .f(&l("lo1", "mtu"), "1400")
        .f(&l("eth1", "description"), "lien")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "description"), "nouvelle")
        .end();
    let p1 = plan(&a, &b1, &r);
    let p2 = plan(&a, &b2, &r);
    assert_eq!(p1.load, p2.load);
    assert_eq!(p1.fingerprint, p2.fingerprint);
    assert_eq!(p1.steps, p2.steps);
}
