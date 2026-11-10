//! Tests d'acceptation verrouillés (WP123T) : calcul du plan d'une transaction pour un équipement
//! (`nos-txn::plan`, contrat WP106).
//!
//! Aucun réseau, aucun banc : le plan ne se connecte pas. Le module de test `t-plan` (avec son
//! augmentation `t-plan-aug`) et le module `ex-conf` de l'exemple d'affichage sont inventés et écrits
//! ci-dessous. Les réglages effectifs sont construits par l'API de `nos-connect` (profil YAML et
//! capacités du `<hello>` écrits dans ce fichier). Les octets attendus suivent la sortie canonique
//! du codec XML de `nos-data` (contrat WP102) : compact, sans enveloppe, `xmlns` sur les éléments de
//! premier niveau, `nc` et `yang` déclarés là où un descendant en a besoin.
//!
//! Choix de ce fichier là où la spec du paquet et le contrat divergent : le contrat l'emporte
//! (`ControlerSynchro`, cible `candidate` sans verrou refusée, empreinte `v2`, `Plan::afficher`).
//! Une valeur hors plage (`mtu` = 10) ou une entrée sans clé ne peut pas être construite dans un
//! `ArbreDonnees` (invariants I1 et I2 de `nos-data`) : le refus a lieu à la construction de B, avant
//! tout plan ; seule une feuille `mandatory` absente atteint `calculer_plan` (voir `plan_cible_invalide_refusee`).

use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::Capacites;
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{
    OptionsDecodage, OptionsEncodage, decoder_edition_xml, encoder_edition_xml,
};
use nos_data::defauts::ModeDefauts;
use nos_data::diff::diff;
use nos_data::erreurs::{ErreurDonnees, GenreValidation};
use nos_data::fusion::{Edition, OperationParDefaut};
use nos_data::valeur::Valeur;
use nos_devices::ecarts::comparer;
use nos_devices::erreurs::ErreurEquipement;
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_store::moteur::{
    ChangementEquipement, ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit,
    NumeroCommit,
};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::{
    CibleModification, EmpreintePlan, EtapePlan, Plan, calculer_plan, preparer_plan,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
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

const EX_CONF: &str = r#"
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

trait Attendu<T> {
    fn attendu(self) -> T;
}

impl<T, E: Debug> Attendu<T> for Result<T, E> {
    fn attendu(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

impl<T> Attendu<T> for Option<T> {
    fn attendu(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
    let mut c = ConstructeurContexte::nouveau();
    for m in modules {
        c = c.ajouter_module_texte(m, FormatSource::Yang).attendu();
    }
    Arc::new(c.compiler().attendu())
}

/// Contexte `t-plan` + `t-plan-aug`.
fn ctx() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| compiler(&[T_PLAN, T_PLAN_AUG])).clone()
}

/// Contexte `t-plan` seul (empreinte de schéma différente de `ctx()`).
fn ctx_base() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| compiler(&[T_PLAN])).clone()
}

fn ctx_ex() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| compiler(&[EX_CONF])).clone()
}

fn p(texte: &str) -> CheminDonnees {
    CheminDonnees::analyser(texte).attendu()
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
struct Ar(ArbreDonnees);

impl Ar {
    fn nouveau(ctx: &Arc<ContexteYang>) -> Ar {
        Ar(ArbreDonnees::nouveau(Arc::clone(ctx)))
    }

    /// Feuille (ou entrée de liste de feuilles) avec son texte.
    fn f(mut self, chemin: &str, texte: &str) -> Ar {
        self.0.definir_texte(&p(chemin), texte).attendu();
        self
    }

    /// Entrée de liste ou conteneur à présence, sans contenu.
    fn e(mut self, chemin: &str) -> Ar {
        self.0.creer(&p(chemin)).attendu();
        self
    }

    fn fin(self) -> ArbreDonnees {
        self.0
    }
}

/// La config enregistrée de départ : `eth0` (description, mtu, actif) et `eth1` (description).
fn base_a(ctx: &Arc<ContexteYang>) -> Ar {
    Ar::nouveau(ctx)
        .f(&l("eth0", "description"), "ancienne")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
}

fn id() -> IdEquipement {
    IdEquipement::nouveau("r1").attendu()
}

fn stockee(a: &ArbreDonnees, version: u64) -> ConfigStockee {
    ConfigStockee {
        arbre: a.clone(),
        version: NumeroCommit(version),
        empreinte_schema: a.empreinte_schema(),
    }
}

fn profil_yaml(
    cible: &str,
    verrou: bool,
    valider: bool,
    suppression: &str,
    mode: &str,
    op: &str,
) -> String {
    format!(
        r#"nom: t-profil
marque: exemple
modele: banc
famille: test
niveau_support: communautaire
reconnaissance:
  - "urn:ietf:params:netconf:base:*"
modules:
  depart: ["t-plan"]
datastore_cible: {cible}
verrouiller: {verrou}
valider_avant_commit: {valider}
suppression: {suppression}
operation_par_defaut: {op}
mode_defauts: {mode}
filtres_lecture:
  - '<systeme xmlns="urn:nos:test:plan"/>'
"#
    )
}

/// Capacités du `<hello>` de test.
fn capacites(candidate: bool, validate: bool, writable_running: bool) -> Capacites {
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
    Capacites::depuis_uris(&uris).attendu()
}

fn reglages(
    cible: &str,
    verrou: bool,
    valider: bool,
    suppression: &str,
    mode: &str,
    caps: &Capacites,
) -> ReglagesEffectifs {
    let profil = ProfilEquipement::depuis_yaml(&profil_yaml(
        cible,
        verrou,
        valider,
        suppression,
        mode,
        "merge",
    ))
    .attendu();
    profil.reglages_effectifs(caps).attendu()
}

/// `candidate`, verrou, `validate` annoncé, suppression `delete`, mode `trim`.
fn reg_candidate() -> ReglagesEffectifs {
    reglages(
        "candidate",
        true,
        true,
        "delete",
        "trim",
        &capacites(true, true, false),
    )
}

/// `running` (le profil demande aussi `validate`, annoncé : il doit rester ignoré).
fn reg_running(verrou: bool) -> ReglagesEffectifs {
    reglages(
        "running",
        verrou,
        true,
        "delete",
        "trim",
        &capacites(false, true, true),
    )
}

fn calc(a: &ArbreDonnees, b: &ArbreDonnees, r: &ReglagesEffectifs) -> Result<Plan, ErreurTxn> {
    calculer_plan(&id(), &stockee(a, 12), b, r)
}

fn plan(a: &ArbreDonnees, b: &ArbreDonnees, r: &ReglagesEffectifs) -> Plan {
    calc(a, b, r).attendu()
}

fn erreur(r: Result<Plan, ErreurTxn>) -> ErreurTxn {
    match r {
        Ok(p) => panic!("plan inattendu : {p:?}"),
        Err(e) => e,
    }
}

fn xml(p: &Plan) -> String {
    match String::from_utf8(p.charge.clone()) {
        Ok(s) => s,
        Err(e) => panic!("charge non UTF-8 : {e}"),
    }
}

fn pos(texte: &str, motif: &str) -> usize {
    match texte.find(motif) {
        Some(n) => n,
        None => panic!("« {motif} » absent de {texte}"),
    }
}

fn equipement_r1() -> Equipement {
    Equipement::nouveau(
        "r1",
        "192.0.2.10",
        "t-profil",
        SourceIdentifiants::Environnement {
            utilisateur: "NOS_TEST_U".to_owned(),
            mot_de_passe: "NOS_TEST_P".to_owned(),
        },
        "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ",
    )
    .attendu()
}

fn ajouter_r1(magasin: &Magasin) {
    Inventaire::sur(magasin)
        .ajouter(
            equipement_r1(),
            &["t-profil".to_owned()],
            "testeur",
            Horodatage(1),
        )
        .attendu();
}

fn lp(octets: &[u8]) -> Vec<u8> {
    let mut v = (octets.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(octets);
    v
}

/// Implémentation de référence du format `v2` du §2.5 du contrat (suite d'octets puis SHA-256).
struct EntreeV2<'a> {
    equipement: &'a str,
    version_base: u64,
    cible: IdDatastore,
    operation_defaut: OperationParDefaut,
    schema: [u8; 32],
    mode: ModeDefauts,
    etapes: &'a [EtapePlan],
    charge: &'a [u8],
}

fn empreinte_v2(e: &EntreeV2<'_>) -> String {
    let EntreeV2 {
        equipement,
        version_base,
        cible,
        operation_defaut,
        schema,
        mode,
        etapes,
        charge,
    } = *e;
    let mut s: Vec<u8> = b"nos-txn-plan-v2".to_vec();
    s.extend(lp(equipement.as_bytes()));
    s.extend(version_base.to_le_bytes());
    s.extend(lp(cible.nom().as_bytes()));
    s.extend(lp(operation_defaut.nom_xml().as_bytes()));
    s.extend(lp(&schema));
    s.extend(lp(mode.parametre().as_bytes()));
    s.extend((etapes.len() as u32).to_le_bytes());
    for e in etapes {
        let (genre, datastore) = match e {
            EtapePlan::Verrouiller(d) => (1u8, Some(*d)),
            EtapePlan::Editer(d) => (2, Some(*d)),
            EtapePlan::Valider(d) => (3, Some(*d)),
            EtapePlan::ValiderCandidat => (4, None),
            EtapePlan::Deverrouiller(d) => (5, Some(*d)),
            EtapePlan::ControlerSynchro => (6, None),
        };
        s.push(genre);
        if let Some(d) = datastore {
            s.extend(lp(d.nom().as_bytes()));
        }
    }
    s.extend(lp(charge));
    let somme = Sha256::digest(&s);
    somme.iter().map(|o| format!("{o:02x}")).collect()
}

fn empreinte_du_plan(p: &Plan) -> String {
    empreinte_v2(&EntreeV2 {
        equipement: p.equipement.as_str(),
        version_base: p.version_base.0,
        cible: p.cible,
        operation_defaut: p.operation_defaut,
        schema: p.empreinte_schema.octets(),
        mode: p.mode_defauts,
        etapes: &p.etapes,
        charge: &p.charge,
    })
}

// ---------------------------------------------------------------------------------------
// Plan vide
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-DRYRUN-01, BRIEF-SIG-1
#[test]
fn plan_vide_si_aucun_changement() {
    let c = ctx();
    let a = base_a(&c).fin();
    let r = reg_candidate();

    // B = A : aucune étape, natif vide, résumé « aucun changement ».
    let vide = plan(&a, &a.clone(), &r);
    assert!(vide.etapes.is_empty());
    assert!(vide.charge.is_empty());
    assert!(vide.natif().is_empty());
    assert!(vide.est_vide());
    assert_eq!(vide.resume(), "aucun changement\n");

    // B ne diffère de A que par une valeur par défaut posée explicitement (mtu = 1500).
    let b = base_a(&c).f(&l("eth1", "mtu"), "1500").fin();

    // Mode `Reduire` : la forme réduite retire le défaut des deux côtés, le plan est vide.
    let reduit = plan(&a, &b, &r);
    assert!(reduit.etapes.is_empty());
    assert!(reduit.charge.is_empty());
    let ecart = comparer(&a, &b, ModeDefauts::Reduire).attendu();
    assert_eq!(reduit.etapes.is_empty(), ecart.est_vide());

    // Mode `Explicite` : une feuille posée explicitement à son défaut est une vraie différence.
    let mut r_explicite = reg_candidate();
    r_explicite.mode_defauts = ModeDefauts::Explicite;
    let explicite = plan(&a, &b, &r_explicite);
    assert!(!explicite.etapes.is_empty());
    assert!(xml(&explicite).contains("<mtu>1500</mtu>"));
    let ecart = comparer(&a, &b, ModeDefauts::Explicite).attendu();
    assert_eq!(explicite.etapes.is_empty(), ecart.est_vide());

    // Mode `Explicite` : un défaut marqué (posé par le serveur) côté A n'est pas une différence.
    let mut a_marque = a.clone();
    a_marque
        .definir_defaut(&p(&l("eth1", "mtu")), Valeur::Uint16(1500))
        .attendu();
    let marque = plan(&a_marque, &a, &r_explicite);
    assert!(marque.etapes.is_empty());
    assert!(marque.charge.is_empty());
    let identique = plan(&a, &a.clone(), &r_explicite);
    assert!(identique.etapes.is_empty());
}

// ---------------------------------------------------------------------------------------
// Octets du document edit-config
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1
#[test]
fn plan_feuille_modifiee() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(
        r#"<interface xmlns="{NS}"><nom>eth0</nom><description>nouvelle</description></interface>"#
    );
    assert_eq!(xml(&p), attendu);
    let texte = xml(&p);
    assert!(!texte.contains("eth1"));
    assert!(!texte.contains("<mtu>"));
    assert!(!texte.contains("<actif>"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_feuille_ajoutee() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth1", "mtu"), "1400").fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(r#"<interface xmlns="{NS}"><nom>eth1</nom><mtu>1400</mtu></interface>"#);
    assert_eq!(xml(&p), attendu);
    assert!(!xml(&p).contains("operation"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_feuille_supprimee() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = Ar::nouveau(&c)
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><description nc:operation="delete"/></interface>"#
    );
    assert_eq!(xml(&p), attendu);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_entree_de_liste_creee() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c)
        .f(&l("lo1", "description"), "boucle")
        .f(&l("lo1", "mtu"), "1400")
        .f(&l("lo1", "actif"), "true")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(
        r#"<interface xmlns="{NS}"><nom>lo1</nom><description>boucle</description><mtu>1400</mtu><actif>true</actif></interface>"#
    );
    assert_eq!(xml(&p), attendu);
    assert!(!xml(&p).contains("operation"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_entree_de_liste_supprimee() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = Ar::nouveau(&c)
        .f(&l("eth0", "description"), "ancienne")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}" nc:operation="delete"><nom>eth1</nom></interface>"#
    );
    assert_eq!(xml(&p), attendu);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_leaf_list() {
    let c = ctx();
    let a = Ar::nouveau(&c)
        .f(&format!("{}/etiquette[.='x']", i("eth0")), "x")
        .f(&format!("{}/etiquette[.='y']", i("eth0")), "y")
        .fin();
    let b = Ar::nouveau(&c)
        .f(&format!("{}/etiquette[.='y']", i("eth0")), "y")
        .f(&format!("{}/etiquette[.='z']", i("eth0")), "z")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><etiquette nc:operation="delete">x</etiquette><etiquette>z</etiquette></interface>"#
    );
    assert_eq!(xml(&p), attendu);
    assert!(!xml(&p).contains(">y<"));
}

// exigence: RFC7950-7.8.6-MUST-1
#[test]
fn plan_ordre_utilisateur_insert() {
    let c = ctx();
    let a = Ar::nouveau(&c).e(&r(1)).e(&r(2)).e(&r(3)).fin();

    // L'entrée 3 passe avant l'entrée 1 : `before` et la clé de l'entrée 1, en forme XPath.
    let b = Ar::nouveau(&c).e(&r(3)).e(&r(1)).e(&r(2)).fin();
    let p = plan(&a, &b, &reg_candidate());
    let attendu = format!(
        r#"<regle xmlns="{NS}" xmlns:yang="{YNS}" yang:insert="before" yang:key="[id='1']"><id>3</id></regle>"#
    );
    assert_eq!(xml(&p), attendu);

    // L'entrée 1 passe en dernier : `last`, sans clé.
    let b2 = Ar::nouveau(&c).e(&r(2)).e(&r(3)).e(&r(1)).fin();
    let p2 = plan(&a, &b2, &reg_candidate());
    let attendu2 =
        format!(r#"<regle xmlns="{NS}" xmlns:yang="{YNS}" yang:insert="last"><id>1</id></regle>"#);
    assert_eq!(xml(&p2), attendu2);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_cles_en_premier() {
    let c = ctx();
    // `description` est déclarée avant la clé `nom` dans le module.
    let a = Ar::nouveau(&c)
        .f(&l("eth2", "description"), "a")
        .f(&l("eth2", "mtu"), "1400")
        .f(&l("eth2", "actif"), "false")
        .fin();
    let b = Ar::nouveau(&c)
        .f(&l("eth2", "description"), "b")
        .f(&l("eth2", "mtu"), "1300")
        .f(&l("eth2", "actif"), "true")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    let texte = xml(&p);
    let cle = pos(&texte, "<nom>eth2</nom>");
    assert!(cle < pos(&texte, "<description>b</description>"));
    assert!(cle < pos(&texte, "<mtu>1300</mtu>"));
    assert!(cle < pos(&texte, "<actif>true</actif>"));
    // Les autres enfants suivent dans l'ordre du schéma.
    assert!(pos(&texte, "<description>") < pos(&texte, "<mtu>"));
    assert!(pos(&texte, "<mtu>") < pos(&texte, "<actif>"));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_ancetres_seulement() {
    let c = ctx();
    let mut a = Ar::nouveau(&c);
    for k in 0..100 {
        a = a.f(&l(&format!("if{k:03}"), "description"), "d");
    }
    let a = a.fin();
    let mut b = a.clone();
    b.definir_texte(&p(&l("if042", "description")), "autre")
        .attendu();
    let p = plan(&a, &b, &reg_candidate());
    let texte = xml(&p);
    assert_eq!(texte.matches("<interface").count(), 1);
    assert!(texte.contains("<nom>if042</nom>"));
    assert!(!texte.contains("if041"));
    assert!(!texte.contains("if043"));
    assert!(texte.len() < 300);
}

// exigence: RFC6241-7.2-MUST-1
#[test]
fn plan_espaces_de_noms() {
    let c = ctx();
    let couleur = |n: &str| format!("{}/t-plan-aug:couleur", i(n));
    let a = Ar::nouveau(&c)
        .f(&l("eth0", "description"), "d")
        .f(&couleur("eth0"), "rouge")
        .fin();
    let b = Ar::nouveau(&c).f(&couleur("eth0"), "bleu").fin();
    let p = plan(&a, &b, &reg_candidate());
    let texte = xml(&p);
    // L'élément du module d'augmentation porte son espace de noms, pas celui du parent.
    assert!(texte.contains(&format!(r#"<couleur xmlns="{NS_AUG}">bleu</couleur>"#)));
    assert!(!texte.contains("<couleur>"));
    // Le premier niveau porte l'espace de noms du module de l'interface.
    assert!(texte.starts_with(&format!(r#"<interface xmlns="{NS}""#)));
    // `nc` est lié à l'espace de noms de base de NETCONF, une seule fois, pour `operation`.
    assert_eq!(texte.matches(&format!(r#"xmlns:nc="{NC}""#)).count(), 1);
    assert!(texte.contains(r#"<description nc:operation="delete"/>"#));
    // Le document se relit avec le schéma et donne l'édition du plan.
    let relue = decoder_edition_xml(&c, &p.charge, &OptionsDecodage::default()).attendu();
    assert_eq!(relue, p.edition_envoyee);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_suppression_selon_profil() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = Ar::nouveau(&c)
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
        .fin();
    let caps = capacites(true, true, false);

    let efface = plan(
        &a,
        &b,
        &reglages("candidate", true, true, "delete", "trim", &caps),
    );
    let attendu_delete = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><description nc:operation="delete"/></interface>"#
    );
    assert_eq!(xml(&efface), attendu_delete);

    let retire = plan(
        &a,
        &b,
        &reglages("candidate", true, true, "remove", "trim", &caps),
    );
    let attendu_remove = format!(
        r#"<interface xmlns="{NS}" xmlns:nc="{NC}"><nom>eth0</nom><description nc:operation="remove"/></interface>"#
    );
    assert_eq!(xml(&retire), attendu_remove);
    assert!(!xml(&retire).contains("delete"));
    assert!(!xml(&efface).contains("remove"));
}

// ---------------------------------------------------------------------------------------
// Étapes selon les réglages
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2, NSO-TXN-HORSBANDE-01
#[test]
fn plan_etapes_candidate() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    let p = plan(&a, &b, &reg_candidate());
    use EtapePlan::*;
    use IdDatastore::Candidate;
    assert_eq!(
        p.etapes,
        vec![
            Verrouiller(Candidate),
            ControlerSynchro,
            Editer(Candidate),
            Valider(Candidate),
            ValiderCandidat,
            Deverrouiller(Candidate),
        ]
    );
    assert_eq!(p.cible, Candidate);
    let texte: Vec<String> = p.etapes.iter().map(|e| e.to_string()).collect();
    assert_eq!(
        texte.join(", "),
        "lock candidate, get-config running, edit-config candidate, validate candidate, commit, unlock candidate"
    );
}

// exigence: BRIEF-SIG-1, NSO-TXN-HORSBANDE-01
#[test]
fn plan_etapes_running() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    use EtapePlan::*;
    use IdDatastore::Running;

    // Sans verrou : le contrôle de synchro est en tête ; ni `commit` ni `validate`.
    let sans = plan(&a, &b, &reg_running(false));
    assert_eq!(sans.etapes, vec![ControlerSynchro, Editer(Running)]);
    assert_eq!(sans.cible, Running);

    // Avec verrou : `lock`, contrôle de synchro, `edit-config`, `unlock`.
    let avec = plan(&a, &b, &reg_running(true));
    assert_eq!(
        avec.etapes,
        vec![
            Verrouiller(Running),
            ControlerSynchro,
            Editer(Running),
            Deverrouiller(Running)
        ]
    );
    assert!(!avec.etapes.contains(&ValiderCandidat));
    assert!(!avec.etapes.iter().any(|e| matches!(e, Valider(_))));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_sans_validate_si_absent() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    // Le profil demande `validate`, la capacité n'est pas annoncée.
    let r = reglages(
        "candidate",
        true,
        true,
        "delete",
        "trim",
        &capacites(true, false, false),
    );
    let p = plan(&a, &b, &r);
    use EtapePlan::*;
    use IdDatastore::Candidate;
    assert_eq!(
        p.etapes,
        vec![
            Verrouiller(Candidate),
            ControlerSynchro,
            Editer(Candidate),
            ValiderCandidat,
            Deverrouiller(Candidate),
        ]
    );
    assert!(!p.etapes.iter().any(|e| matches!(e, Valider(_))));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_sans_verrou_si_profil() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    let p = plan(&a, &b, &reg_running(false));
    use EtapePlan::*;
    assert!(
        !p.etapes
            .iter()
            .any(|e| matches!(e, Verrouiller(_) | Deverrouiller(_)))
    );
    assert_eq!(
        p.etapes,
        vec![ControlerSynchro, Editer(IdDatastore::Running)]
    );
}

// exigence: RFC6241-7.5-MUST-4
#[test]
fn plan_candidate_sans_verrou_refusee() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    // `:candidate` annoncée, profil `candidate` sans verrou : refusé, avec ou sans `validate`.
    for valider in [true, false] {
        let r = reglages(
            "candidate",
            false,
            valider,
            "delete",
            "trim",
            &capacites(true, true, false),
        );
        let e = erreur(calc(&a, &b, &r));
        match e {
            ErreurTxn::Equipement(inner) => {
                assert!(matches!(
                    *inner,
                    ErreurEquipement::ProfilIncompatible { .. }
                ));
            }
            autre => panic!("Equipement(ProfilIncompatible) attendu, obtenu {autre:?}"),
        }
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_cible_impossible() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();

    // Profil `candidate`, `<hello>` sans `:candidate` : les réglages eux-mêmes sont refusés (WP104),
    // il n'y a donc aucun plan.
    let profil = ProfilEquipement::depuis_yaml(&profil_yaml(
        "candidate",
        true,
        true,
        "delete",
        "trim",
        "merge",
    ))
    .attendu();
    let refus = profil.reglages_effectifs(&capacites(false, true, true));
    match refus {
        Ok(r) => panic!("réglages inattendus : {r:?}"),
        Err(e) => assert!(matches!(
            e.cause(),
            ErreurConnexion::ProfilIncompatible { .. }
        )),
    }

    // Une cible autre que `running` ou `candidate` est refusée par le plan lui-même.
    let mut r = reg_running(true);
    r.cible = IdDatastore::Startup;
    let e = erreur(calc(&a, &b, &r));
    match e {
        ErreurTxn::Equipement(inner) => {
            assert!(matches!(
                *inner,
                ErreurEquipement::ProfilIncompatible { .. }
            ));
        }
        autre => panic!("Equipement(ProfilIncompatible) attendu, obtenu {autre:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Refus avant tout plan
// ---------------------------------------------------------------------------------------

// exigence: RFC7950-8.1-MUST-6, RFC7950-8.1-MUST-7, RFC7950-7.6.5-MUST-3
#[test]
fn plan_cible_invalide_refusee() {
    let c = ctx();
    let a = base_a(&c).fin();

    // Valeur hors plage (mtu = 10, plage 68..9000) : B ne peut pas être construite, l'erreur donne
    // le chemin ; aucun plan n'existe.
    let mut b = a.clone();
    match b.definir_texte(&p(&l("eth0", "mtu")), "10") {
        Err(ErreurDonnees::ValeurInvalide { chemin, .. }) => {
            assert!(chemin.to_string().ends_with("/mtu"));
        }
        autre => panic!("ValeurInvalide attendue, obtenu {autre:?}"),
    }

    // Entrée de liste sans sa clé : refusée à la construction, avec le chemin.
    match b.definir_texte(&p("/t-plan:interface/description"), "sans clé") {
        Err(ErreurDonnees::ClesManquantes { chemin, .. })
        | Err(ErreurDonnees::PredicatInvalide { chemin, .. }) => {
            assert!(chemin.to_string().contains("interface"));
        }
        autre => panic!("clé manquante attendue, obtenu {autre:?}"),
    }

    // Feuille `mandatory` absente : B se construit, `calculer_plan` la refuse et donne le chemin.
    let invalide = base_a(&c).e("/t-plan:sonde").fin();
    let e = erreur(calc(&a, &invalide, &reg_candidate()));
    match e {
        ErreurTxn::ValidationRefusee(rapport) => {
            assert!(rapport.erreurs.iter().any(|x| {
                x.chemin.to_string().contains("sonde")
                    && matches!(&x.genre, GenreValidation::ObligatoireManquant { nom } if nom == "seuil")
            }));
        }
        autre => panic!("ValidationRefusee attendue, obtenu {autre:?}"),
    }

    // Même quand A et B sont égales : B invalide reste refusée (contrat, §2.4).
    let e = erreur(calc(&invalide, &invalide.clone(), &reg_candidate()));
    assert!(matches!(e, ErreurTxn::ValidationRefusee(_)));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_equipement_inconnu() {
    let c = ctx();
    let magasin = Magasin::en_memoire().attendu();
    let inventaire = Inventaire::sur(&magasin);
    let b = base_a(&c).fin();
    let e = erreur(preparer_plan(
        &id(),
        CibleModification::Voulue(b),
        &inventaire,
        &magasin,
        &c,
        &reg_candidate(),
    ));
    match e {
        ErreurTxn::EquipementInconnu { equipement } => assert_eq!(equipement, id()),
        autre => panic!("EquipementInconnu attendu, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_jamais_synchronise() {
    let c = ctx();
    let magasin = Magasin::en_memoire().attendu();
    ajouter_r1(&magasin);
    let inventaire = Inventaire::sur(&magasin);
    let b = base_a(&c).fin();
    let e = erreur(preparer_plan(
        &id(),
        CibleModification::Voulue(b),
        &inventaire,
        &magasin,
        &c,
        &reg_candidate(),
    ));
    match e {
        ErreurTxn::EquipementNonSynchronise { equipement } => assert_eq!(equipement, id()),
        autre => panic!("EquipementNonSynchronise attendu, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_version_de_base() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    let r = reg_candidate();

    // `calculer_plan` : la version de la copie fournie.
    let p7 = calculer_plan(&id(), &stockee(&a, 7), &b, &r).attendu();
    let p12 = calculer_plan(&id(), &stockee(&a, 12), &b, &r).attendu();
    assert_eq!(p7.version_base, NumeroCommit(7));
    assert_eq!(p12.version_base, NumeroCommit(12));
    assert_eq!(p7.equipement, id());
    assert_ne!(p7.empreinte, p12.empreinte);

    // `preparer_plan` : la version de la copie lue dans le magasin, pour une config voulue ou une
    // édition (même charge).
    let magasin = Magasin::en_memoire().attendu();
    ajouter_r1(&magasin);
    let depuis_vide = diff(&ArbreDonnees::nouveau(Arc::clone(&c)), &a).attendu();
    magasin
        .valider_commit(NouveauCommit {
            auteur: "testeur".to_owned(),
            message: "copie".to_owned(),
            horodatage: Horodatage(2),
            changements: vec![ChangementEquipement::Config {
                equipement: id(),
                base: None,
                difference: depuis_vide,
            }],
        })
        .attendu();
    let copie = magasin.lire_config(&id(), &c).attendu().attendu();
    let inventaire = Inventaire::sur(&magasin);

    let par_arbre = preparer_plan(
        &id(),
        CibleModification::Voulue(b.clone()),
        &inventaire,
        &magasin,
        &c,
        &r,
    )
    .attendu();
    assert_eq!(par_arbre.version_base, copie.version);

    let mut e = Edition::nouvelle(Arc::clone(&c));
    e.ajouter(
        &p(&l("eth0", "description")),
        None,
        Some(Valeur::Chaine("nouvelle".to_owned())),
        None,
    )
    .attendu();
    let par_edition = preparer_plan(
        &id(),
        CibleModification::Edition(e),
        &inventaire,
        &magasin,
        &c,
        &r,
    )
    .attendu();
    assert_eq!(par_edition.version_base, copie.version);
    assert_eq!(par_edition.charge, par_arbre.charge);
    assert_eq!(par_edition.empreinte, par_arbre.empreinte);
}

// ---------------------------------------------------------------------------------------
// Empreinte
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1
#[test]
fn plan_empreinte() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "aaa").fin();
    let r = reg_candidate();

    // Deux plans identiques : même empreinte, identifiants différents (l'`id` n'entre pas).
    let p1 = plan(&a, &b, &r);
    let p2 = plan(&a, &b, &r);
    assert_eq!(p1.empreinte, p2.empreinte);
    assert_ne!(p1.id, p2.id);

    // Un octet de différence dans la charge.
    let b_autre = base_a(&c).f(&l("eth0", "description"), "aab").fin();
    let p3 = plan(&a, &b_autre, &r);
    assert_eq!(p3.charge.len(), p1.charge.len());
    assert_eq!(p3.etapes, p1.etapes);
    assert_ne!(p3.charge, p1.charge);
    assert_ne!(p3.empreinte, p1.empreinte);

    // Seul le schéma diffère (mêmes octets) : A et B sont construites sur un autre contexte.
    let cb = ctx_base();
    let a_base = base_a(&cb).fin();
    let b_base = base_a(&cb).f(&l("eth0", "description"), "aaa").fin();
    let p_schema = plan(&a_base, &b_base, &r);
    assert_eq!(p_schema.charge, p1.charge);
    assert_eq!(p_schema.etapes, p1.etapes);
    assert_ne!(p_schema.empreinte_schema, p1.empreinte_schema);
    assert_ne!(p_schema.empreinte, p1.empreinte);

    // Seul `mode_defauts` diffère (même normalisation, mêmes octets).
    let mut r_mode = reg_candidate();
    r_mode.mode_defauts = ModeDefauts::RapporterTout;
    let p_mode = plan(&a, &b, &r_mode);
    assert_eq!(p_mode.charge, p1.charge);
    assert_eq!(p_mode.etapes, p1.etapes);
    assert_eq!(p_mode.mode_defauts, ModeDefauts::RapporterTout);
    assert_ne!(p_mode.empreinte, p1.empreinte);

    // Seul `default-operation` diffère.
    let mut r_op = reg_candidate();
    r_op.operation_par_defaut = OperationParDefaut::Remplacement;
    let p_op = plan(&a, &b, &r_op);
    assert_eq!(p_op.charge, p1.charge);
    assert_eq!(p_op.etapes, p1.etapes);
    assert_eq!(p_op.operation_defaut, OperationParDefaut::Remplacement);
    assert_ne!(p_op.empreinte, p1.empreinte);

    // La version de base et l'équipement comptent aussi.
    let p_version = calculer_plan(&id(), &stockee(&a, 13), &b, &r).attendu();
    assert_ne!(p_version.empreinte, p1.empreinte);
    let autre_id = IdEquipement::nouveau("r2").attendu();
    let p_equipement = calculer_plan(&autre_id, &stockee(&a, 12), &b, &r).attendu();
    assert_ne!(p_equipement.empreinte, p1.empreinte);
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_empreinte_vecteur_v2() {
    use EtapePlan::*;
    use IdDatastore::{Candidate, Running};

    // Vecteur fixe : le format `v2` du §2.5 du contrat, calculé hors du code (SHA-256 de la suite
    // d'octets). Si le format change, ces constantes cessent d'être égales.
    let charge = br#"<conf xmlns="urn:example:conf"><interface><nom>eth0</nom><description>nouvelle</description></interface></conf>"#;
    let complet = empreinte_v2(&EntreeV2 {
        equipement: "r1",
        version_base: 12,
        cible: Candidate,
        operation_defaut: OperationParDefaut::Fusion,
        schema: [0xAB; 32],
        mode: ModeDefauts::Reduire,
        etapes: &[
            Verrouiller(Candidate),
            ControlerSynchro,
            Editer(Candidate),
            Valider(Candidate),
            ValiderCandidat,
            Deverrouiller(Candidate),
        ],
        charge,
    });
    assert_eq!(
        complet,
        "ccdb4b9b67ce6441282d540f6f8060330a4fed823d8bad038a36779971d4a497"
    );
    let vide = empreinte_v2(&EntreeV2 {
        equipement: "r1",
        version_base: 12,
        cible: Running,
        operation_defaut: OperationParDefaut::Fusion,
        schema: [0xCD; 32],
        mode: ModeDefauts::Explicite,
        etapes: &[ControlerSynchro, Editer(Running)],
        charge: b"",
    });
    assert_eq!(
        vide,
        "bd044db46899190d2b0fb08c146b0e58777c4193b1b92e528ea83d2631892de4"
    );

    // Le plan calculé a exactement l'empreinte du format `v2` appliqué à ses propres champs.
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c).f(&l("eth0", "description"), "nouvelle").fin();
    for r in [reg_candidate(), reg_running(false), reg_running(true)] {
        let p = plan(&a, &b, &r);
        let hex = p.empreinte.to_string();
        assert_eq!(hex, empreinte_du_plan(&p));
        assert_eq!(p.empreinte_schema, a.empreinte_schema());
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|ch| ch.is_ascii_digit() || ('a'..='f').contains(&ch))
        );
        // `Display` puis `FromStr` redonnent la même empreinte (majuscules acceptées).
        assert_eq!(hex.parse::<EmpreintePlan>().attendu(), p.empreinte);
        assert_eq!(
            hex.to_uppercase().parse::<EmpreintePlan>().attendu(),
            p.empreinte
        );
    }
    // Un plan vide a aussi une empreinte, calculée sur des étapes et une charge vides.
    let p_vide = plan(&a, &a.clone(), &reg_candidate());
    assert_eq!(p_vide.empreinte.to_string(), empreinte_du_plan(&p_vide));
    // Texte mal formé : erreur typée.
    let refuses = [
        "ab".repeat(31),
        "zz".repeat(32),
        "ab".repeat(33),
        String::new(),
    ];
    for texte in &refuses {
        assert!(matches!(
            texte.parse::<EmpreintePlan>(),
            Err(ErreurTxn::EmpreinteInvalide { .. })
        ));
    }
}

// ---------------------------------------------------------------------------------------
// Affichage et contenu du plan
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1
#[test]
fn plan_debug_sans_configuration() {
    let c = ctx();
    let a = Ar::nouveau(&c)
        .f(&l("eth0", "description"), "SECRET-ancien-7QX")
        .fin();
    let b = Ar::nouveau(&c)
        .f(&l("eth0", "description"), "SECRET-nouveau-9ZK")
        .f(&l("lo-SECRET-42", "description"), "SECRET-boucle")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    for texte in [format!("{p:?}"), format!("{p:#?}")] {
        assert!(!texte.contains("SECRET"));
        assert!(!texte.contains("<description>"));
        assert!(!texte.contains("<interface"));
        assert!(!texte.contains("xmlns"));
        // Les octets de la charge ne sont pas listés (« <i » = 60, 105).
        assert!(!texte.contains("60, 105"));
        // Seule la taille de la charge est montrée.
        assert!(texte.contains(&format!("octets_charge: {}", p.charge.len())));
    }
}

// exigence: NSO-TXN-DRYRUN-02, NSO-TXN-DRYRUN-03
#[test]
fn plan_afficher_texte() {
    let c = ctx_ex();
    let ch = |s: &str| format!("/ex-conf:conf/interface[nom='{s}']");
    let a = Ar::nouveau(&c)
        .f(&format!("{}/description", ch("eth0")), "ancienne")
        .fin();
    let b = Ar::nouveau(&c)
        .f(&format!("{}/description", ch("eth0")), "nouvelle")
        .f(&format!("{}/mtu", ch("lo1")), "1400")
        .fin();
    let r = reg_candidate();
    let p = plan(&a, &b, &r);

    // Le natif de l'exemple du §2.6.
    let natif = r#"<conf xmlns="urn:example:conf"><interface><nom>eth0</nom><description>nouvelle</description></interface><interface><nom>lo1</nom><mtu>1400</mtu></interface></conf>"#;
    assert_eq!(xml(&p), natif);

    let resume = p.resume();
    let lignes: Vec<&str> = resume.lines().collect();
    assert!(lignes.contains(&format!("- {}/description = ancienne", ch("eth0")).as_str()));
    assert!(lignes.contains(&format!("+ {}/description = nouvelle", ch("eth0")).as_str()));
    assert!(lignes.contains(&format!("+ {}/mtu = 1400", ch("lo1")).as_str()));

    let attendu = format!(
        "équipement : r1\nversion de base : 12\nempreinte : {}\nétapes : lock candidate, get-config running, edit-config candidate, validate candidate, commit, unlock candidate\n\nchangements :\n{}\nnatif :\n{}\n",
        p.empreinte, resume, natif
    );
    assert_eq!(p.afficher(), attendu);

    // Plan vide : `étapes : aucune`, `aucun changement`, pas de section `natif`.
    let vide = plan(&a, &a.clone(), &r);
    let texte = vide.afficher();
    let attendu_vide = format!(
        "équipement : r1\nversion de base : 12\nempreinte : {}\nétapes : aucune\n\nchangements :\naucun changement\n",
        vide.empreinte
    );
    assert_eq!(texte.trim_end(), attendu_vide.trim_end());
    assert!(!texte.contains("natif"));
}

// exigence: NSO-TXN-DRYRUN-02
#[test]
fn plan_resume_lisible() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("lo1", "description"), "boucle")
        .f(&l("lo1", "mtu"), "1400")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    let resume = p.resume();
    assert!(resume.ends_with('\n'));
    let lignes: Vec<&str> = resume.lines().collect();
    assert!(lignes.contains(&format!("- {} = ancienne", l("eth0", "description")).as_str()));
    assert!(lignes.contains(&format!("+ {} = nouvelle", l("eth0", "description")).as_str()));
    assert!(lignes.contains(&format!("+ {} = boucle", l("lo1", "description")).as_str()));
    assert!(lignes.contains(&format!("+ {} = 1400", l("lo1", "mtu")).as_str()));
    // Chaque ligne est un `+`, un `-` ou un `>` ; rien sur ce qui ne change pas.
    assert!(
        lignes
            .iter()
            .all(|x| x.starts_with("+ ") || x.starts_with("- ") || x.starts_with("> "))
    );
    assert!(!resume.contains("eth1"));
    assert!(!resume.contains(&l("eth0", "mtu")));
}

// exigence: NSO-TXN-DRYRUN-03, NSO-TXN-DRYRUN-04, BRIEF-SIG-1
#[test]
fn plan_natif_identique_aux_octets() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("lo1", "mtu"), "1400")
        .fin();
    let p = plan(&a, &b, &reg_candidate());
    assert!(!p.charge.is_empty());
    assert_eq!(p.natif(), p.charge.as_slice());

    // Le texte « natif » de l'affichage est la charge, octet pour octet, plus un `\n`.
    let texte = p.afficher();
    let (_, natif) = match texte.split_once("\nnatif :\n") {
        Some(x) => x,
        None => panic!("section natif absente de {texte}"),
    };
    let mut attendu = p.charge.clone();
    attendu.push(b'\n');
    assert_eq!(natif.as_bytes(), attendu.as_slice());

    // La charge est l'encodage compact, sans enveloppe, de l'édition du plan.
    let encodee = encoder_edition_xml(&p.edition_envoyee, &OptionsEncodage::default()).attendu();
    assert_eq!(encodee.as_bytes(), p.charge.as_slice());
    assert!(!p.charge.starts_with(b"<?xml"));
    assert!(!xml(&p).contains("<config"));
    assert!(!xml(&p).contains('\n'));
}

// exigence: BRIEF-SIG-1
#[test]
fn plan_deterministe() {
    let c = ctx();
    let a = base_a(&c).fin();
    let b = base_a(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("lo1", "mtu"), "1400")
        .fin();
    let r = reg_candidate();
    let premier = plan(&a, &b, &r);
    for _ in 0..10 {
        let autre = plan(&a, &b, &r);
        assert_eq!(autre.charge, premier.charge);
        assert_eq!(autre.etapes, premier.etapes);
        assert_eq!(autre.empreinte, premier.empreinte);
        assert_eq!(autre.edition_envoyee, premier.edition_envoyee);
        assert_eq!(autre.difference, premier.difference);
    }

    // B construite dans deux ordres d'insertion : mêmes octets, même empreinte.
    let b1 = Ar::nouveau(&c)
        .f(&l("eth0", "description"), "nouvelle")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth1", "description"), "lien")
        .f(&l("lo1", "mtu"), "1400")
        .f(&l("lo1", "description"), "boucle")
        .fin();
    let b2 = Ar::nouveau(&c)
        .f(&l("lo1", "description"), "boucle")
        .f(&l("lo1", "mtu"), "1400")
        .f(&l("eth1", "description"), "lien")
        .f(&l("eth0", "actif"), "true")
        .f(&l("eth0", "mtu"), "1400")
        .f(&l("eth0", "description"), "nouvelle")
        .fin();
    let p1 = plan(&a, &b1, &r);
    let p2 = plan(&a, &b2, &r);
    assert_eq!(p1.charge, p2.charge);
    assert_eq!(p1.empreinte, p2.empreinte);
    assert_eq!(p1.etapes, p2.etapes);
}
