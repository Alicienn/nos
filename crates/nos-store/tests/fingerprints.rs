//! Tests d'acceptation (WP212T) : empreintes de branche et `branches_different` de `nos-store`.
//!
//! Les signatures et les règles viennent du contrat J2 `WP202-contrat-j2-store.md` (§3) et des
//! signatures de `crates/nos-store/src/fingerprints.rs` ; là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir le rapport). Le format `nos-branch-v1` est recalculé
//! ici avec `sha2` pour ancrer les empreintes de référence.
//!
//! Le module YANG de test est celui de la spec, plus une feuille `ttl` avec une valeur par défaut
//! (pour tester la marque « défaut » : une marque se pose seulement sur une vraie valeur par
//! défaut). La feuille `ttl` n'entre dans aucun vecteur de référence.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_data::tree::{DataTree, Position};
use nos_data::path::{DataPath, Predicate};
use nos_data::diff::diff;
use nos_data::errors::DataError;
use nos_data::value::DataValue;
use nos_store::fingerprints::{BranchFingerprint, branches_different, fingerprint_tree};
use nos_store::errors::StorageError;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Snapshot, Store, NewCommit,
    CommitNumber, StoreOptions,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use sha2::{Digest, Sha256};

const EXAMPLE_ST: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
      leaf ttl { type uint8; default 64; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

/// Même module avec une révision : une autre empreinte de schéma.
const EXAMPLE_ST_REVISION: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  revision 2026-11-10;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
      leaf ttl { type uint8; default 64; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn compile(text: &str) -> Arc<YangContext> {
    let b = succeeded(
        ContextBuilder::new().add_module_text(text, FormatSource::Yang),
        "module de test",
    );
    Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(EXAMPLE_ST)))
}

fn ctx_revision() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(EXAMPLE_ST_REVISION)))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn id(name: &str) -> DeviceId {
    succeeded(DeviceId::new(name), name)
}

fn n(x: u64) -> CommitNumber {
    CommitNumber(x)
}

const CONF: &str = "/ex-st:conf";

fn iface(name: &str) -> String {
    format!("/ex-st:conf/interface[name='{name}']")
}

fn leaf(name: &str, f: &str) -> String {
    format!("{}/{f}", iface(name))
}

/// Définit une feuille (crée les parents).
fn def(a: &mut DataTree, path: &str, value: &str) {
    succeeded(a.define_text(&cur_path(path), value), path);
}

/// Config de test : interfaces `(name, description, mtu)` ; une chaîne vide veut dire « absente ».
/// Les feuilles sont posées dans l'ordre donné.
fn cfg(interfaces: &[(&str, &str, &str)]) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (name, description, mtu) in interfaces {
        succeeded(a.create(&cur_path(&iface(name))), "créer l'interface");
        if !description.is_empty() {
            def(&mut a, &leaf(name, "description"), description);
        }
        if !mtu.is_empty() {
            def(&mut a, &leaf(name, "mtu"), mtu);
        }
    }
    a
}

fn fp(a: &DataTree, path: &str) -> Option<BranchFingerprint> {
    fingerprint_tree(a, &cur_path(path))
}

fn root(a: &DataTree) -> Option<BranchFingerprint> {
    fingerprint_tree(a, &DataPath::root())
}

/// Empreinte qui doit exister.
fn exists(e: Option<BranchFingerprint>, what: &str) -> BranchFingerprint {
    match e {
        Some(v) => v,
        None => panic!("empreinte absente : {what}"),
    }
}

// --- le format `nos-branch-v1`, recalculé -----------------------------------------------------

fn sequence(label: u8, name: &str, value: &str, children: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nos-branche-v1");
    h.update([label]);
    h.update((name.len() as u32).to_be_bytes());
    h.update(name.as_bytes());
    h.update((value.len() as u32).to_be_bytes());
    h.update(value.as_bytes());
    h.update((children.len() as u32).to_be_bytes());
    for e in children {
        h.update(e);
    }
    h.finalize().into()
}

fn hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|o| format!("{o:02x}")).collect()
}

/// Dossier temporaire unique, supprimé à la fin du test (même en cas d'échec).
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let number_value = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "nos-store-wp212t-emp-{}-{number_value}-{name}",
            std::process::id()
        ));
        succeeded(std::fs::create_dir_all(&path), "création du dossier");
        Folder(path)
    }

    fn base(&self) -> PathBuf {
        self.0.join("base.redb")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Écrit un commit de `r1` qui amène sa config à `target` ; `current` = (version, arbre) actuels.
fn write_r1(store: &Store, current: &mut (Option<u64>, DataTree), target: &DataTree) {
    let mut changes = Vec::new();
    if current.0.is_none() {
        changes.push(DeviceChange::Record {
            device: id("r1"),
            record: Some(b"fiche r1".to_vec()),
        });
    }
    changes.push(DeviceChange::Config {
        device: id("r1"),
        base: current.0.map(CommitNumber),
        difference: succeeded(diff(&current.1, target), "différence"),
    });
    let number_value = succeeded(
        store.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "test".to_owned(),
            timestamp: Timestamp(1_000 + current.0.unwrap_or(0)),
            changes,
        }),
        "valider_commit",
    );
    *current = (Some(number_value.0), target.clone());
}

fn empty() -> DataTree {
    DataTree::new(ctx())
}

// ---------------------------------------------------------------------------------------------
// empreinte_arbre : ce qui compte et ce qui ne compte pas
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_same_content_different_orders() {
    let mut a = DataTree::new(ctx());
    succeeded(a.create(&cur_path(&iface("eth0"))), "eth0");
    def(&mut a, &leaf("eth0", "description"), "coeur");
    def(&mut a, &leaf("eth0", "mtu"), "1500");
    def(&mut a, &leaf("eth1", "mtu"), "9000");
    def(&mut a, &leaf("eth1", "description"), "bord");
    def(&mut a, "/ex-st:conf/tag[.='x']", "x");
    def(&mut a, "/ex-st:conf/tag[.='y']", "y");

    // Même contenu, inséré dans l'ordre inverse, feuilles comprises.
    let mut b = DataTree::new(ctx());
    def(&mut b, "/ex-st:conf/tag[.='y']", "y");
    def(&mut b, "/ex-st:conf/tag[.='x']", "x");
    def(&mut b, &leaf("eth1", "description"), "bord");
    def(&mut b, &leaf("eth1", "mtu"), "9000");
    def(&mut b, &leaf("eth0", "mtu"), "1500");
    def(&mut b, &leaf("eth0", "description"), "coeur");

    assert!(root(&a).is_some());
    assert_eq!(root(&a), root(&b));
    assert_eq!(fp(&a, CONF), fp(&b, CONF));
    assert!(fp(&a, CONF).is_some());
    assert_eq!(fp(&a, &iface("eth0")), fp(&b, &iface("eth0")));
    assert!(fp(&a, &iface("eth0")).is_some());
    assert_eq!(fp(&a, &iface("eth1")), fp(&b, &iface("eth1")));
    assert_eq!(
        fp(&a, "/ex-st:conf/tag[.='x']"),
        fp(&b, "/ex-st:conf/tag[.='x']")
    );
    assert!(fp(&a, "/ex-st:conf/tag[.='x']").is_some());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn fingerprint_change_local() {
    let prior = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let mut after = prior.clone();
    def(&mut after, &leaf("eth0", "description"), "a2");

    // La feuille, ses ancêtres et la racine changent.
    for path in [
        leaf("eth0", "description"),
        iface("eth0"),
        CONF.to_owned(),
    ] {
        let e1 = exists(fp(&prior, &path), &path);
        let e2 = exists(fp(&after, &path), &path);
        assert_ne!(e1, e2, "{path} aurait dû changer");
    }
    assert_ne!(
        exists(root(&prior), "racine"),
        exists(root(&after), "racine")
    );
    // Les branches sœurs ne changent pas.
    for path in [
        leaf("eth0", "mtu"),
        leaf("eth0", "name"),
        iface("eth1"),
        leaf("eth1", "description"),
    ] {
        let e1 = exists(fp(&prior, &path), &path);
        let e2 = exists(fp(&after, &path), &path);
        assert_eq!(e1, e2, "{path} n'aurait pas dû changer");
    }
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_depends_on_node_name() {
    // Même valeur « 5 » dans deux feuilles de noms différents : empreintes différentes.
    let mut a = cfg(&[("eth0", "", "")]);
    def(&mut a, &leaf("eth0", "description"), "5");
    let mut b = cfg(&[("eth0", "", "")]);
    def(&mut b, &leaf("eth0", "mtu"), "5");
    let dx = exists(fp(&a, &leaf("eth0", "description")), "description");
    let mb = exists(fp(&b, &leaf("eth0", "mtu")), "mtu");
    assert_ne!(dx, mb);
    assert_ne!(
        exists(fp(&a, &iface("eth0")), "entrée a"),
        exists(fp(&b, &iface("eth0")), "entrée b")
    );
    // Le chemin n'entre pas dans l'empreinte : deux feuilles de même nom, même valeur et même
    // schéma, à deux endroits, ont la même empreinte.
    let c = cfg(&[("eth0", "x", ""), ("eth1", "x", "")]);
    assert_eq!(
        fp(&c, &leaf("eth0", "description")),
        fp(&c, &leaf("eth1", "description"))
    );
    assert!(fp(&c, &leaf("eth0", "description")).is_some());
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_list_ordered_by_user() {
    let mut a = DataTree::new(ctx());
    succeeded(a.create(&cur_path("/ex-st:conf/regle[id='1']")), "règle 1");
    succeeded(a.create(&cur_path("/ex-st:conf/regle[id='2']")), "règle 2");
    let mut b = a.clone();
    // On échange les deux entrées : la 2 passe en tête.
    succeeded(
        b.place(&cur_path("/ex-st:conf/regle[id='2']"), Position::First),
        "placer",
    );
    assert_ne!(fp(&a, CONF), fp(&b, CONF));
    assert!(fp(&a, CONF).is_some() && fp(&b, CONF).is_some());
    assert_ne!(root(&a), root(&b));
    // Le contenu de chaque entrée n'a pas changé, seule leur position.
    assert_eq!(
        fp(&a, "/ex-st:conf/regle[id='1']"),
        fp(&b, "/ex-st:conf/regle[id='1']")
    );
    assert!(fp(&a, "/ex-st:conf/regle[id='1']").is_some());
    // Une troisième entrée créée dans l'ordre inverse donne aussi l'ordre inverse.
    let mut c = DataTree::new(ctx());
    succeeded(c.create(&cur_path("/ex-st:conf/regle[id='2']")), "règle 2");
    succeeded(c.create(&cur_path("/ex-st:conf/regle[id='1']")), "règle 1");
    assert_eq!(fp(&b, CONF), fp(&c, CONF));
    assert_ne!(fp(&a, CONF), fp(&c, CONF));
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_list_ordered_by_system() {
    let a = cfg(&[("eth0", "a", ""), ("eth1", "b", ""), ("eth2", "c", "")]);
    let b = cfg(&[("eth2", "c", ""), ("eth0", "a", ""), ("eth1", "b", "")]);
    let c = cfg(&[("eth1", "b", ""), ("eth2", "c", ""), ("eth0", "a", "")]);
    assert!(fp(&a, CONF).is_some());
    assert_eq!(fp(&a, CONF), fp(&b, CONF));
    assert_eq!(fp(&a, CONF), fp(&c, CONF));
    assert_eq!(root(&a), root(&b));
    // Une entrée de moins ou une description de plus : l'empreinte change.
    let d = cfg(&[("eth0", "a", ""), ("eth1", "b", "")]);
    assert_ne!(fp(&a, CONF), fp(&d, CONF));
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_path_absent() {
    let a = cfg(&[("eth0", "a", "")]);
    // Chemins valides mais absents : `None`, pas d'erreur.
    assert_eq!(fp(&a, &iface("eth9")), None);
    assert_eq!(fp(&a, &leaf("eth0", "mtu")), None);
    assert_eq!(fp(&a, "/ex-st:conf/tag[.='zzz']"), None);
    assert_eq!(fp(&a, "/ex-st:conf/regle[id='7']"), None);
    // L'arbre vide n'a pas de conteneur `conf`, mais il a une racine.
    assert_eq!(fp(&empty(), CONF), None);
    assert!(root(&empty()).is_some());
    // Même réponse par le magasin : `Ok(None)` pour une branche absente (le schéma est connu).
    let store = succeeded(Store::in_memory(), "magasin");
    let mut current = (None, empty());
    write_r1(&store, &mut current, &a);
    let schema = ctx();
    for path in [iface("eth9"), leaf("eth0", "mtu")] {
        let r = store.fingerprint_branch(&id("r1"), n(1), &cur_path(&path), &schema);
        assert!(matches!(r, Ok(None)), "{path} : {r:?}");
    }
    let present = store.fingerprint_branch(&id("r1"), n(1), &cur_path(&iface("eth0")), &schema);
    assert!(matches!(present, Ok(Some(_))));
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_path_outside_schema() {
    let a = cfg(&[("eth0", "a", "")]);
    // Hors schéma (nom inconnu, clé manquante, liste sans prédicat) : `None` pour la fonction pure.
    assert_eq!(fp(&a, "/ex-st:inconnu"), None);
    assert_eq!(fp(&a, &leaf("eth0", "inconnue")), None);
    assert_eq!(fp(&a, "/ex-st:conf/interface"), None);
    assert_eq!(fp(&a, "/ex-st:conf/interface[autre='x']"), None);
    // Par le magasin, c'est `InvalidPath` (le schéma est connu : on distingue).
    let store = succeeded(Store::in_memory(), "magasin");
    let mut current = (None, empty());
    write_r1(&store, &mut current, &a);
    let schema = ctx();
    for path in [
        "/ex-st:inconnu",
        "/ex-st:conf/interface",
        "/ex-st:conf/interface[autre='x']",
    ] {
        let r = store.fingerprint_branch(&id("r1"), n(1), &cur_path(path), &schema);
        assert!(
            matches!(r, Err(StorageError::InvalidPath { .. })),
            "{path} : {r:?}"
        );
    }
    // Le chemin vide est toujours valide.
    let root_m = store.fingerprint_branch(&id("r1"), n(1), &DataPath::root(), &schema);
    assert!(matches!(root_m, Ok(Some(_))));
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_text_format() {
    let a = cfg(&[("eth0", "a", "1500")]);
    let e = exists(root(&a), "racine");
    let text = e.to_string();
    assert_eq!(text.len(), 64);
    assert!(
        text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    // Aller-retour exact.
    let reread_entry: BranchFingerprint = succeeded(text.parse(), "relecture");
    assert_eq!(reread_entry, e);
    // Les majuscules sont acceptées ; on relit les mêmes octets.
    let uppercase_chars: BranchFingerprint = succeeded(text.to_ascii_uppercase().parse(), "majuscules");
    assert_eq!(uppercase_chars, e);
    // Octets connus.
    let b = BranchFingerprint::from_bytes([0xAB; 32]);
    assert_eq!(b.to_string(), "ab".repeat(32));
    assert_eq!(b.bytes(), &[0xAB; 32]);
    // Refus : 63 chiffres, 65 chiffres, `g`, texte vide, espace final, préfixe, retour à la ligne.
    let refused_items = [
        "a".repeat(63),
        "a".repeat(65),
        format!("{}g", "a".repeat(63)),
        String::new(),
        format!("{} ", "a".repeat(64)),
        format!(" {}", "a".repeat(64)),
        format!("0x{}", "a".repeat(62)),
        format!("{}\n", "a".repeat(64)),
    ];
    for t in &refused_items {
        let r = t.parse::<BranchFingerprint>();
        assert!(
            matches!(&r, Err(StorageError::UnknownFingerprintFormat { text, .. }) if text == t),
            "{t:?} : {r:?}"
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn fingerprint_reference_vector() {
    // Arbre fixe : `conf` contient `interface[name='eth0']` avec `mtu` = 1500.
    let a = cfg(&[("eth0", "", "1500")]);
    // 1. L'octet-suite du contrat (§3.2), recalculée ici.
    let mtu = sequence(0x03, "ex-st:mtu", "1500", &[]);
    let name = sequence(0x03, "ex-st:name", "eth0", &[]);
    let entry = sequence(0x02, "ex-st:interface", "", &[name, mtu]);
    let conf = sequence(0x01, "ex-st:conf", "", &[entry]);
    let computed_root = sequence(0x00, "", "", &[conf]);
    let tag = sequence(0x04, "ex-st:tag", "bonjour", &[]);
    let flag = sequence(0x03, "ex-st:flag", "", &[]);
    let tree_empty = sequence(0x00, "", "", &[]);
    // 2. Elle donne les empreintes de la proposition (ancre du format : une dérive de l'algorithme
    //    change toutes les empreintes d'un coup).
    assert_eq!(
        hex(&mtu),
        "001964c53b6513553333ba22204bc101ab5f0b8a082545ba1f081f5aa208a796"
    );
    assert_eq!(
        hex(&name),
        "a2ef2fa3fa2c680f794b0900c3dfbd8325cc33e584b7b11b2bbba2f529d892a2"
    );
    assert_eq!(
        hex(&entry),
        "023ee270084b53439f5b301c58ca2cc96d2d8124e67b6841f1a4d4d27d619d90"
    );
    assert_eq!(
        hex(&conf),
        "56994d2bfde283190603c87603514f8c73676c2e8fe559f819bb0e1afad30fdb"
    );
    assert_eq!(
        hex(&tag),
        "8ce8beebaa8545e574ad38f02d6c2037770101cbe68ac58828c27aa01a130424"
    );
    assert_eq!(
        hex(&flag),
        "644b2454a32728d60fc15076260006df2c52e6c0674088da752582631b6749a1"
    );
    assert_eq!(
        hex(&computed_root),
        "22bf58a52cafde14c67f0d738e8b5ce23bcb014d427c9952ca42e890b928b44e"
    );
    assert_eq!(
        hex(&tree_empty),
        "1fbdfb5cbede99bf072ecf30603967c295d7ece41f91726ac7406dd15efca09a"
    );
    // 3. Le code rend ces mêmes empreintes.
    let lu = |t: &DataTree, c: &str| exists(fp(t, c), c).to_string();
    assert_eq!(lu(&a, &leaf("eth0", "mtu")), hex(&mtu));
    assert_eq!(lu(&a, &leaf("eth0", "name")), hex(&name));
    assert_eq!(lu(&a, &iface("eth0")), hex(&entry));
    assert_eq!(lu(&a, CONF), hex(&conf));
    assert_eq!(
        exists(root(&a), "racine").to_string(),
        hex(&computed_root)
    );
    assert_eq!(
        exists(root(&empty()), "racine vide").to_string(),
        hex(&tree_empty)
    );
    // Entrée de liste de feuilles (étiquette 0x04).
    let mut with_tag = empty();
    def(&mut with_tag, "/ex-st:conf/tag[.='bonjour']", "bonjour");
    assert_eq!(lu(&with_tag, "/ex-st:conf/tag[.='bonjour']"), hex(&tag));
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_value_modified() {
    let a = cfg(&[("eth0", "", "1500")]);
    let mut b = a.clone();
    def(&mut b, &leaf("eth0", "mtu"), "1501");
    let mut c = b.clone();
    def(&mut c, &leaf("eth0", "mtu"), "1500");
    for path in [leaf("eth0", "mtu"), iface("eth0"), CONF.to_owned()] {
        let e_a = exists(fp(&a, &path), &path);
        let e_b = exists(fp(&b, &path), &path);
        let e_c = exists(fp(&c, &path), &path);
        assert_ne!(e_a, e_b, "{path} : 1500 puis 1501");
        assert_eq!(e_a, e_c, "{path} : retour à 1500");
    }
    assert_ne!(root(&a), root(&b));
    assert_eq!(root(&a), root(&c));
    assert!(root(&a).is_some());
}

// exigence: BRIEF-TECH-8
#[test]
fn fingerprint_stable_after_reopening() {
    let folder = Folder::new("reouverture");
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let schema = ctx();
    let paths = [
        DataPath::root(),
        cur_path(CONF),
        cur_path(&iface("eth0")),
        cur_path(&leaf("eth0", "mtu")),
    ];
    let store = succeeded(
        Store::open(&folder.base(), StoreOptions::default()),
        "ouverture",
    );
    let mut current = (None, empty());
    write_r1(&store, &mut current, &a);
    let mut prior = Vec::new();
    for c in &paths {
        let e = succeeded(
            store.fingerprint_branch(&id("r1"), n(1), c, &schema),
            "empreinte_branche",
        );
        // Le magasin rend la même chose que la fonction pure sur l'arbre écrit.
        assert_eq!(e, fingerprint_tree(&a, c), "{c}");
        assert!(e.is_some());
        prior.push(e);
    }
    drop(store);
    let store = succeeded(
        Store::open(&folder.base(), StoreOptions::default()),
        "réouverture",
    );
    for (c, e) in paths.iter().zip(&prior) {
        let after = succeeded(
            store.fingerprint_branch(&id("r1"), n(1), c, &schema),
            "empreinte_branche",
        );
        assert_eq!(&after, e, "{c}");
    }
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn fingerprint_past_version_from_snapshot() {
    let store = succeeded(Store::in_memory(), "magasin");
    let v1 = cfg(&[("eth0", "a", "1500")]);
    let mut v2 = v1.clone();
    def(&mut v2, &leaf("eth0", "mtu"), "1501");
    let mut v3 = v2.clone();
    def(&mut v3, &leaf("eth1", "mtu"), "9000");
    let mut current = (None, empty());
    write_r1(&store, &mut current, &v1);
    // Instantané pris après le commit 1 : il ne verra jamais les suivants.
    let vue1 = succeeded(store.reading(), "instantané 1");
    write_r1(&store, &mut current, &v2);
    write_r1(&store, &mut current, &v3);
    let view = succeeded(store.reading(), "instantané");
    let schema = ctx();
    let mtu = cur_path(&leaf("eth0", "mtu"));
    let read = |v: &Snapshot<'_>, number: u64, c: &DataPath| {
        succeeded(
            v.fingerprint_branch(&id("r1"), n(number), c, &schema),
            "empreinte_branche",
        )
    };
    // L'empreinte à la version 1 est celle de la version 1, pas de l'actuelle.
    assert_eq!(read(&view, 1, &mtu), fp(&v1, &leaf("eth0", "mtu")));
    assert_eq!(read(&view, 2, &mtu), fp(&v2, &leaf("eth0", "mtu")));
    assert_eq!(read(&view, 3, &mtu), fp(&v3, &leaf("eth0", "mtu")));
    assert_ne!(read(&view, 1, &mtu), read(&view, 3, &mtu));
    assert!(read(&view, 1, &mtu).is_some());
    // Même sens que `read_version` : l'état juste après le commit, même s'il ne touche pas la
    // branche (le commit 3 ne touche pas `eth0/mtu`).
    assert_eq!(read(&view, 3, &mtu), read(&view, 2, &mtu));
    // Une branche qui n'existait pas encore : `Ok(None)`.
    let eth1 = cur_path(&iface("eth1"));
    assert_eq!(read(&view, 1, &eth1), None);
    assert_eq!(read(&view, 2, &eth1), None);
    assert!(read(&view, 3, &eth1).is_some());
    // Racine : change à chaque commit qui touche la config.
    let r = DataPath::root();
    assert_ne!(read(&view, 1, &r), read(&view, 2, &r));
    assert_ne!(read(&view, 2, &r), read(&view, 3, &r));
    // Version inconnue : `UnknownCommit`, même pour un équipement inconnu.
    for (e, number) in [("r1", 0u64), ("r1", 4), ("r9", 0), ("r9", 4)] {
        let rr = view.fingerprint_branch(&id(e), n(number), &mtu, &schema);
        assert!(
            matches!(&rr, Err(StorageError::UnknownCommit { number_value }) if *number_value == n(number)),
            "{e} {number} : {rr:?}"
        );
    }
    // Équipement inconnu : `Ok(None)` ; chemin hors schéma : `InvalidPath` avant ce contrôle.
    let unknown = view.fingerprint_branch(&id("r9"), n(1), &mtu, &schema);
    assert!(matches!(unknown, Ok(None)));
    let out = view.fingerprint_branch(&id("r9"), n(1), &cur_path("/ex-st:inconnu"), &schema);
    assert!(matches!(out, Err(StorageError::InvalidPath { .. })));
    // L'instantané 1 est figé : il répond pour la version 1 comme `view`, et ne connaît pas la 2.
    assert_eq!(read(&vue1, 1, &mtu), read(&view, 1, &mtu));
    let future = vue1.fingerprint_branch(&id("r1"), n(2), &mtu, &schema);
    assert!(matches!(future, Err(StorageError::UnknownCommit { .. })));
    // Le magasin répond comme l'instantané.
    let m1 = succeeded(
        store.fingerprint_branch(&id("r1"), n(1), &mtu, &schema),
        "magasin",
    );
    assert_eq!(m1, fp(&v1, &leaf("eth0", "mtu")));
}

// exigence: BRIEF-SIG-3
#[test]
fn fingerprint_ignores_default_brand() {
    let path = leaf("eth0", "ttl");
    // `ttl` vaut 64 : marqué « défaut » d'un côté, valeur explicite de l'autre.
    let mut brand = cfg(&[("eth0", "a", "")]);
    succeeded(
        brand.define_default(&cur_path(&path), DataValue::Uint8(64)),
        "marque défaut",
    );
    let mut ordinary = cfg(&[("eth0", "a", "")]);
    def(&mut ordinary, &path, "64");
    assert!(brand.obtain(&cur_path(&path)).is_some_and(|v| v.is_default()));
    assert!(
        ordinary
            .obtain(&cur_path(&path))
            .is_some_and(|v| !v.is_default())
    );
    // Même empreinte pour le nœud, son entrée, `conf` et la racine.
    assert!(fp(&brand, &path).is_some());
    assert_eq!(fp(&brand, &path), fp(&ordinary, &path));
    assert_eq!(
        fp(&brand, &iface("eth0")),
        fp(&ordinary, &iface("eth0"))
    );
    assert_eq!(fp(&brand, CONF), fp(&ordinary, CONF));
    assert_eq!(root(&brand), root(&ordinary));
    // Mais la valeur compte : 65 donne une autre empreinte.
    let mut other = cfg(&[("eth0", "a", "")]);
    def(&mut other, &path, "65");
    assert_ne!(fp(&brand, &path), fp(&other, &path));
}

// ---------------------------------------------------------------------------------------------
// branches_differentes
// ---------------------------------------------------------------------------------------------

fn is_sorted_without_duplicate(v: &[DataPath]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_different_exact() {
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", ""), ("eth2", "c", "")]);
    // Trois différences : description de eth0 changée, mtu de eth1 créée, entrée eth2 supprimée.
    let b = cfg(&[("eth0", "a2", "1500"), ("eth1", "b", "9000")]);
    let expected = succeeded(diff(&a, &b), "différence").touched_paths();
    let lu = succeeded(
        branches_different(&a, &b, &DataPath::root()),
        "branches_different",
    );
    assert_eq!(lu, expected);
    assert!(is_sorted_without_duplicate(&lu));
    assert!(lu.len() >= 3);
    for path in [
        leaf("eth0", "description"),
        leaf("eth1", "mtu"),
        iface("eth2"),
    ] {
        assert!(lu.contains(&cur_path(&path)), "{path} manque dans {lu:?}");
    }
    // Rien d'autre : eth0/mtu n'a pas changé.
    assert!(!lu.contains(&cur_path(&leaf("eth0", "mtu"))));
    // Dans l'autre sens, mêmes chemins (la différence est symétrique en chemins).
    let inverse = succeeded(
        branches_different(&b, &a, &DataPath::root()),
        "branches_different",
    );
    assert_eq!(
        inverse,
        succeeded(diff(&b, &a), "différence").touched_paths()
    );
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_different_identical() {
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let b = cfg(&[("eth1", "b", ""), ("eth0", "a", "1500")]);
    let l = succeeded(
        branches_different(&a, &b, &DataPath::root()),
        "branches_different",
    );
    assert!(l.is_empty());
    let l = succeeded(
        branches_different(&a, &a.clone(), &cur_path(&iface("eth0"))),
        "branches_different",
    );
    assert!(l.is_empty());
    let l = succeeded(
        branches_different(&empty(), &empty(), &DataPath::root()),
        "branches_different",
    );
    assert!(l.is_empty());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_different_sub_tree() {
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let b = cfg(&[("eth0", "a2", "1500"), ("eth1", "b", "9000")]);
    let everything = succeeded(diff(&a, &b), "différence").touched_paths();
    // Seulement les différences sous `sub`.
    for sub in [iface("eth0"), iface("eth1"), leaf("eth0", "description")] {
        let s = cur_path(&sub);
        let expected: Vec<DataPath> = everything
            .iter()
            .filter(|c| s.is_prefix_of(c))
            .cloned()
            .collect();
        let lu = succeeded(branches_different(&a, &b, &s), "branches_different");
        assert_eq!(lu, expected, "sous = {sub}");
        assert!(!lu.is_empty());
        assert!(lu.iter().all(|c| s.is_prefix_of(c)));
    }
    let eth0 = succeeded(
        branches_different(&a, &b, &cur_path(&iface("eth0"))),
        "branches_different",
    );
    assert!(eth0.contains(&cur_path(&leaf("eth0", "description"))));
    assert!(!eth0.contains(&cur_path(&leaf("eth1", "mtu"))));
    // Une branche qui n'a pas changé : liste vide.
    let nothing = succeeded(
        branches_different(&a, &b, &cur_path(&leaf("eth0", "mtu"))),
        "branches_different",
    );
    assert!(nothing.is_empty());
    let nothing = succeeded(
        branches_different(&a, &b, &cur_path(&iface("eth9"))),
        "branches_different",
    );
    assert!(nothing.is_empty());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_different_ancestor() {
    // Contrat §3.3, règle 6 : un changement plus haut que `sub` est rendu sous la forme de `sub`
    // lui-même, et seulement si l'empreinte de `sub` diffère.
    let sub = cur_path(&leaf("eth0", "description"));
    // Suppression de l'entrée qui contient `sub` : `sub` a disparu.
    let a = cfg(&[("eth0", "a", ""), ("eth1", "b", "")]);
    let b = cfg(&[("eth1", "b", "")]);
    let l = succeeded(branches_different(&a, &b, &sub), "branches_different");
    assert_eq!(l, vec![sub.clone()]);
    // Création de l'entrée qui contient `sub`.
    let l = succeeded(branches_different(&b, &a, &sub), "branches_different");
    assert_eq!(l, vec![sub.clone()]);
    // Déplacement d'un ancêtre dans une liste `ordered-by user` : le contenu de `sub` ne change
    // pas, donc rien n'est rendu.
    let mut c = DataTree::new(ctx());
    succeeded(c.create(&cur_path("/ex-st:conf/regle[id='1']")), "règle 1");
    succeeded(c.create(&cur_path("/ex-st:conf/regle[id='2']")), "règle 2");
    let mut d = c.clone();
    succeeded(
        d.place(
            &cur_path("/ex-st:conf/regle[id='2']"),
            Position::Before(Predicate::Keys(vec![("id".to_owned(), "1".to_owned())])),
        ),
        "placer",
    );
    let key = cur_path("/ex-st:conf/regle[id='1']/id");
    let l = succeeded(branches_different(&c, &d, &key), "branches_different");
    assert!(l.is_empty(), "{l:?}");
    // Mais la liste entière a bien changé.
    let l = succeeded(
        branches_different(&c, &d, &cur_path(CONF)),
        "branches_different",
    );
    assert!(!l.is_empty());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_different_schemas_differ() {
    let a = DataTree::new(ctx());
    let b = DataTree::new(ctx_revision());
    assert_ne!(ctx().fingerprint(), ctx_revision().fingerprint());
    // Pas de `panic` : `Data(SchemaDifferent)`.
    let r = branches_different(&a, &b, &DataPath::root());
    assert!(matches!(
        r,
        Err(StorageError::Data(
            DataError::SchemaDifferent { .. }
        ))
    ));
    // Avec du contenu des deux côtés, et un `sub` quelconque.
    let mut a2 = DataTree::new(ctx());
    def(&mut a2, &leaf("eth0", "mtu"), "1500");
    let mut b2 = DataTree::new(ctx_revision());
    def(&mut b2, &leaf("eth0", "mtu"), "1500");
    let r = branches_different(&a2, &b2, &cur_path(CONF));
    assert!(matches!(
        r,
        Err(StorageError::Data(
            DataError::SchemaDifferent { .. }
        ))
    ));
    // Le contrôle de schéma passe avant celui du chemin `sub`.
    let r = branches_different(&a2, &b2, &cur_path("/ex-st:inconnu"));
    assert!(matches!(
        r,
        Err(StorageError::Data(
            DataError::SchemaDifferent { .. }
        ))
    ));
    // Même schéma, `sub` hors schéma : `InvalidPath`.
    let r = branches_different(&a2, &a2.clone(), &cur_path("/ex-st:inconnu"));
    assert!(matches!(r, Err(StorageError::InvalidPath { .. })));
}
