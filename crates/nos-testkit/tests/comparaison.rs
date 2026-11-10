//!
//! Ils ne s'appuient que sur les signatures publiques du contrat `nos-testkit` (§9 et §13 :
//! chemins sans racine, appariement des frères par premier enfant feuille, échanges comparés
//! sur le champ `xml` seulement, clés YAML du rapport). Les fichiers d'exemple de
//! `tests/fixtures/comparaison/` sont factices, écrits pour ces tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use nos_testkit::comparaison::{
    Aspect, Capture, Cote, Difference, ErreurComparaison, Nature, RapportComparaison, RegleIgnorer,
    ReglesComparaison, canonicaliser, comparer_captures, comparer_xml,
};
use nos_testkit::scenario::{OptionsExecution, RapportScenario, Scenario, StatutEtape};
use nos_testkit::sim_netconf::{MessageJournal, Sens};
use nos_testkit::sim_store::{AttributXml, NoeudXml};
use proptest::prelude::*;
use yaml_serde::Value;

const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const EQ: &str = "sim-00001";
const RAISON_HORLOGE: &str = "valeur lue sur l'horloge, varie a chaque lecture";
const TOUS: [Aspect; 3] = [Aspect::Config, Aspect::Echanges, Aspect::Plan];

const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";
const LOCK: &str = "<lock><target><running/></target></lock>";
const GET_SCHEMA: &str = "<get-schema xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><identifier>mod-test</identifier></get-schema>";

// ---------------------------------------------------------------- outils

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("comparaison")
}

fn chemin_fixture(relatif: &str) -> String {
    fixtures().join(relatif).to_string_lossy().into_owned()
}

fn lire(chemin: &Path) -> String {
    match std::fs::read_to_string(chemin) {
        Ok(texte) => texte,
        Err(e) => panic!("lecture de {chemin:?} impossible : {e}"),
    }
}

fn xml(texte: &str) -> NoeudXml {
    match NoeudXml::analyser(texte) {
        Ok(noeud) => noeud,
        Err(e) => panic!("XML de test invalide ({e:?}) : {texte}"),
    }
}

fn regles_defaut() -> ReglesComparaison {
    ReglesComparaison::default()
}

fn regles_depuis(fichier: &str) -> ReglesComparaison {
    let texte = lire(&fixtures().join("regles").join(fichier));
    match ReglesComparaison::depuis_yaml(&texte) {
        Ok(regles) => regles,
        Err(e) => panic!("règles {fichier} refusées : {e:?}"),
    }
}

fn charger(relatif: &str) -> Capture {
    match Capture::charger(&fixtures().join(relatif)) {
        Ok(capture) => capture,
        Err(e) => panic!("capture {relatif} illisible : {e:?}"),
    }
}

fn tmp(nom: &str) -> PathBuf {
    let dossier =
        std::env::temp_dir().join(format!("nos-testkit-wp018t-{}-{nom}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dossier);
    dossier
}

fn nettoyer(dossier: &Path) {
    let _ = std::fs::remove_dir_all(dossier);
}

fn config_ifs(entrees: &[(&str, &str)]) -> NoeudXml {
    let corps: String = entrees
        .iter()
        .map(|(nom, mtu)| format!("<interface><name>{nom}</name><mtu>{mtu}</mtu></interface>"))
        .collect();
    xml(&format!(
        "<data xmlns=\"{NS_BASE}\"><interfaces xmlns=\"urn:exemple:test:ifs\">{corps}</interfaces></data>"
    ))
}

fn systeme(nom: &str, horloge: &str) -> NoeudXml {
    xml(&format!(
        "<data xmlns=\"{NS_BASE}\"><system xmlns=\"urn:exemple:test:sys\"><nom>{nom}</nom><horloge>{horloge}</horloge></system></data>"
    ))
}

fn diff(aspect: Aspect, chemin: &str, nature: Nature) -> Difference {
    Difference {
        aspect,
        equipement: EQ.to_string(),
        chemin: chemin.to_string(),
        nature,
    }
}

fn valeur(a: &str, b: &str) -> Nature {
    Nature::ValeurDifferente {
        a: a.to_string(),
        b: b.to_string(),
    }
}

fn trier(mut differences: Vec<Difference>) -> Vec<Difference> {
    differences.sort_by(|x, y| x.chemin.cmp(&y.chemin));
    differences
}

fn capture_config(noeud: NoeudXml) -> Capture {
    Capture {
        config: BTreeMap::from([(EQ.to_string(), noeud)]),
        ..Capture::default()
    }
}

fn capture_echanges(messages: Vec<MessageJournal>) -> Capture {
    Capture {
        echanges: BTreeMap::from([(EQ.to_string(), messages)]),
        ..Capture::default()
    }
}

fn message(sens: Sens, texte: &str) -> MessageJournal {
    MessageJournal {
        session_id: 1,
        sens,
        instant_ms: 0,
        xml: texte.to_string(),
        octets: Vec::new(),
    }
}

fn recu(texte: &str) -> MessageJournal {
    message(Sens::Recu, texte)
}

fn rpc(id: &str, corps: &str) -> String {
    format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{corps}</rpc>")
}

fn hello(capacite: &str) -> String {
    format!(
        "<hello xmlns=\"{NS_BASE}\"><capabilities><capability>{capacite}</capability></capabilities></hello>"
    )
}

fn nos_compare(arguments: &[String]) -> (i32, String) {
    let sortie = match Command::new(env!("CARGO_BIN_EXE_nos-compare"))
        .args(arguments)
        .output()
    {
        Ok(sortie) => sortie,
        Err(e) => panic!("lancement de nos-compare impossible : {e}"),
    };
    (
        sortie.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&sortie.stdout).into_owned(),
    )
}

fn s(texte: &str) -> String {
    texte.to_string()
}

fn yaml(texte: &str) -> Value {
    match yaml_serde::from_str::<Value>(texte) {
        Ok(valeur) => valeur,
        Err(e) => panic!("YAML illisible ({e}) :\n{texte}"),
    }
}

fn cle<'a>(valeur: &'a Value, nom: &str) -> &'a Value {
    match valeur.get(nom) {
        Some(trouve) => trouve,
        None => panic!("clé « {nom} » absente de {valeur:?}"),
    }
}

fn liste<'a>(valeur: &'a Value, nom: &str) -> &'a Vec<Value> {
    match cle(valeur, nom).as_sequence() {
        Some(elements) => elements,
        None => panic!("« {nom} » n'est pas une liste dans {valeur:?}"),
    }
}

fn texte_de(valeur: &Value) -> String {
    match valeur {
        Value::String(texte) => texte.clone(),
        Value::Number(nombre) => nombre.to_string(),
        Value::Bool(booleen) => booleen.to_string(),
        autre => panic!("valeur YAML inattendue : {autre:?}"),
    }
}

async fn jouer(fichier: &str, captures: &Path) -> RapportScenario {
    let scenario = match Scenario::charger(&fixtures().join(fichier)) {
        Ok(scenario) => scenario,
        Err(e) => panic!("scénario {fichier} illisible : {e:?}"),
    };
    let problemes = scenario.verifier();
    assert!(problemes.is_empty(), "problèmes : {problemes:?}");
    if let Err(e) = std::fs::create_dir_all(captures) {
        panic!("dossier de captures impossible : {e}");
    }
    let options = OptionsExecution {
        dossier_captures: captures.to_path_buf(),
        environnement: BTreeMap::new(),
        dossier_binaires: None,
    };
    match scenario.executer(&options).await {
        Ok(rapport) => rapport,
        Err(e) => panic!("exécution de {fichier} en erreur : {e:?}"),
    }
}

// ---------------------------------------------------------------- canonicaliser

// exigence: BRIEF-BANC-3
#[test]
fn canon_prefixes() {
    let avec_prefixe = xml(
        r#"<c:data xmlns:c="urn:exemple:test:ifs"><c:interface><c:name>e1</c:name></c:interface></c:data>"#,
    );
    let par_defaut =
        xml(r#"<data xmlns="urn:exemple:test:ifs"><interface><name>e1</name></interface></data>"#);
    let autre_espace = xml(
        r#"<data xmlns="urn:exemple:test:autre"><interface><name>e1</name></interface></data>"#,
    );
    let regles = regles_defaut();
    let canonique = canonicaliser(&avec_prefixe, &regles);
    assert_eq!(canonique, canonicaliser(&par_defaut, &regles));
    assert_eq!(
        canonique.espace_noms.as_deref(),
        Some("urn:exemple:test:ifs")
    );
    assert!(comparer_xml(Aspect::Config, EQ, &avec_prefixe, &par_defaut, &regles).is_empty());
    // Le même nom dans un autre espace de noms est bien un autre document.
    assert_ne!(canonique, canonicaliser(&autre_espace, &regles));
    assert!(!comparer_xml(Aspect::Config, EQ, &avec_prefixe, &autre_espace, &regles).is_empty());
}

// exigence: BRIEF-BANC-3
#[test]
fn canon_attributs_ordre() {
    let regles = regles_defaut();
    let a = xml(r#"<e id="1" k="2"/>"#);
    let b = xml(r#"<e k="2" id="1"/>"#);
    let autre_valeur = xml(r#"<e id="1" k="3"/>"#);
    let canonique = canonicaliser(&a, &regles);
    assert_eq!(canonique, canonicaliser(&b, &regles));
    assert_eq!(canonique.attributs.len(), 2);
    assert_eq!(canonique.attributs[0].nom, "id");
    assert_eq!(canonique.attributs[1].nom, "k");
    assert!(comparer_xml(Aspect::Config, EQ, &a, &b, &regles).is_empty());
    assert_ne!(canonique, canonicaliser(&autre_valeur, &regles));
    assert!(!comparer_xml(Aspect::Config, EQ, &a, &autre_valeur, &regles).is_empty());
}

// exigence: BRIEF-BANC-3
#[test]
fn canon_espaces() {
    let regles = regles_defaut();
    let indente = xml("<r>\n  <t>\n    x\n  </t>\n</r>");
    let compact = xml("<r><t>x</t></r>");
    let canonique = canonicaliser(&indente, &regles);
    assert_eq!(canonique, canonicaliser(&compact, &regles));
    assert_eq!(canonique.texte, None);
    assert_eq!(canonique.enfants.len(), 1);
    assert_eq!(canonique.enfants[0].texte.as_deref(), Some("x"));
    assert!(comparer_xml(Aspect::Config, EQ, &indente, &compact, &regles).is_empty());

    // Un espace au milieu d'un texte compte.
    let simple = xml("<r><t>a b</t></r>");
    let double = xml("<r><t>a  b</t></r>");
    assert_ne!(
        canonicaliser(&simple, &regles),
        canonicaliser(&double, &regles)
    );
    assert_eq!(
        comparer_xml(Aspect::Config, EQ, &simple, &double, &regles),
        vec![diff(Aspect::Config, "/t", valeur("a b", "a  b"))]
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn canon_freres_desordonnes() {
    let regles = regles_defaut();
    let a = config_ifs(&[("e1", "1500"), ("e2", "9000")]);
    let b = config_ifs(&[("e2", "9000"), ("e1", "1500")]);
    assert_eq!(canonicaliser(&a, &regles), canonicaliser(&b, &regles));
    assert!(comparer_xml(Aspect::Config, EQ, &a, &b, &regles).is_empty());
    assert!(comparer_xml(Aspect::Config, EQ, &b, &a, &regles).is_empty());
}

const ACL_A: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><acl xmlns="urn:exemple:test:acl"><regles><regle><nom>r1</nom><action>permit</action></regle><regle><nom>r2</nom><action>deny</action></regle></regles></acl></data>"#;
const ACL_B: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><acl xmlns="urn:exemple:test:acl"><regles><regle><nom>r2</nom><action>deny</action></regle><regle><nom>r1</nom><action>permit</action></regle></regles></acl></data>"#;

// exigence: BRIEF-BANC-3
#[test]
fn canon_listes_ordonnees() {
    let ordonnees = regles_depuis("ordonnees.yaml");
    assert_eq!(ordonnees.listes_ordonnees, vec!["/acl/regles".to_string()]);
    let a = xml(ACL_A);
    let b = xml(ACL_B);

    // Avec les règles par défaut, l'ordre ne compte pas.
    let defaut = regles_defaut();
    assert_eq!(canonicaliser(&a, &defaut), canonicaliser(&b, &defaut));
    assert!(comparer_xml(Aspect::Config, EQ, &a, &b, &defaut).is_empty());

    // Sous « /acl/regles », l'ordre compte : une seule différence, d'ordre.
    assert_ne!(canonicaliser(&a, &ordonnees), canonicaliser(&b, &ordonnees));
    let differences = comparer_xml(Aspect::Config, EQ, &a, &b, &ordonnees);
    assert_eq!(differences.len(), 1, "{differences:?}");
    assert_eq!(differences[0].aspect, Aspect::Config);
    assert_eq!(differences[0].equipement, EQ);
    assert_eq!(differences[0].nature, Nature::OrdreDifferent);
    // §14.3 : chemin de la liste ordonnée elle-même, sans prédicat.
    assert_eq!(differences[0].chemin, "/acl/regles");

    // Même ordre des deux côtés : rien à signaler.
    assert!(comparer_xml(Aspect::Config, EQ, &a, &a, &ordonnees).is_empty());
}

// exigence: BRIEF-BANC-3
#[test]
fn canon_message_id() {
    let regles = regles_defaut();
    let a = xml(&rpc("101", GET_CONFIG));
    let b = xml(&rpc("202", GET_CONFIG));
    let canonique = canonicaliser(&a, &regles);
    assert_eq!(canonique, canonicaliser(&b, &regles));
    assert!(canonique.attributs.is_empty());
    assert!(comparer_xml(Aspect::Echanges, EQ, &a, &b, &regles).is_empty());

    // Sans la règle sur les attributs, la différence réapparaît.
    let stricte = ReglesComparaison {
        attributs_ignores: Vec::new(),
        ..ReglesComparaison::default()
    };
    assert_ne!(canonicaliser(&a, &stricte), canonicaliser(&b, &stricte));
    assert!(!comparer_xml(Aspect::Echanges, EQ, &a, &b, &stricte).is_empty());
}

// ---------------------------------------------------------------- propriétés

fn noms() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["a", "b", "c"]).prop_map(|nom| nom.to_string())
}

fn espaces() -> impl Strategy<Value = Option<String>> {
    prop::option::of(prop::sample::select(vec!["urn:x", "urn:y"]).prop_map(|uri| uri.to_string()))
}

fn attributs() -> impl Strategy<Value = Vec<AttributXml>> {
    prop::collection::btree_map(
        prop::sample::select(vec!["id", "k"]),
        "[a-z0-9]{1,3}",
        0..=2,
    )
    .prop_map(|table| {
        table
            .into_iter()
            .map(|(nom, valeur)| AttributXml {
                espace_noms: None,
                nom: nom.to_string(),
                valeur,
            })
            .collect()
    })
}

fn textes() -> impl Strategy<Value = Option<String>> {
    prop::option::of("[ a-z0-9]{1,5}")
}

fn arbre() -> impl Strategy<Value = NoeudXml> {
    let feuille = (noms(), espaces(), attributs(), textes()).prop_map(
        |(nom, espace_noms, attributs, texte)| NoeudXml {
            espace_noms,
            nom,
            attributs,
            enfants: Vec::new(),
            texte,
        },
    );
    feuille.prop_recursive(3, 24, 3, |interne| {
        (
            noms(),
            espaces(),
            attributs(),
            prop::collection::vec(interne, 1..=3),
        )
            .prop_map(|(nom, espace_noms, attributs, enfants)| NoeudXml {
                espace_noms,
                nom,
                attributs,
                enfants,
                texte: None,
            })
    })
}

/// Deux arbres qui partagent la même racine (nom et espace de noms).
fn paire() -> impl Strategy<Value = (NoeudXml, NoeudXml)> {
    (arbre(), arbre()).prop_map(|(a, mut b)| {
        b.nom = a.nom.clone();
        b.espace_noms = a.espace_noms.clone();
        (a, b)
    })
}

/// Vue d'une différence : (chemin, nature, a, b), éventuellement vue de l'autre côté.
fn vue(d: &Difference, inverser: bool) -> (String, String, String, String) {
    let (nature, a, b) = match (&d.nature, inverser) {
        (Nature::AbsentDansA, false) | (Nature::AbsentDansB, true) => {
            ("absent_dans_a", String::new(), String::new())
        }
        (Nature::AbsentDansB, false) | (Nature::AbsentDansA, true) => {
            ("absent_dans_b", String::new(), String::new())
        }
        (Nature::ValeurDifferente { a, b }, false) => ("valeur", a.clone(), b.clone()),
        (Nature::ValeurDifferente { a, b }, true) => ("valeur", b.clone(), a.clone()),
        (Nature::OrdreDifferent, _) => ("ordre", String::new(), String::new()),
        (Nature::MessageEnTrop { .. }, _) => ("trop", String::new(), String::new()),
    };
    (d.chemin.clone(), nature.to_string(), a, b)
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 64, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-3
    #[test]
    fn prop_canon_idempotent(x in arbre()) {
        let regles = regles_defaut();
        let une_fois = canonicaliser(&x, &regles);
        let deux_fois = canonicaliser(&une_fois, &regles);
        prop_assert_eq!(une_fois, deux_fois);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn prop_comparer_soi_meme(x in arbre()) {
        let differences = comparer_xml(Aspect::Config, EQ, &x, &x, &regles_defaut());
        prop_assert!(differences.is_empty(), "{:?}", differences);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn prop_symetrie((a, b) in paire()) {
        let regles = regles_defaut();
        let mut aller: Vec<_> = comparer_xml(Aspect::Config, EQ, &a, &b, &regles)
            .iter()
            .map(|d| vue(d, false))
            .collect();
        let mut retour: Vec<_> = comparer_xml(Aspect::Config, EQ, &b, &a, &regles)
            .iter()
            .map(|d| vue(d, true))
            .collect();
        aller.sort();
        retour.sort();
        prop_assert_eq!(aller, retour);
    }
}

// ---------------------------------------------------------------- comparer_xml

// exigence: BRIEF-TEST-5
#[test]
fn diff_valeur() {
    let a = config_ifs(&[("e1", "1500"), ("e2", "1500")]);
    let b = config_ifs(&[("e1", "1500"), ("e2", "9000")]);
    let differences = comparer_xml(Aspect::Config, EQ, &a, &b, &regles_defaut());
    assert_eq!(
        differences,
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e2']/mtu",
            valeur("1500", "9000")
        )]
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn diff_absent() {
    let a = config_ifs(&[("e1", "1500"), ("e2", "1500")]);
    let b = xml(&format!(
        "<data xmlns=\"{NS_BASE}\"><interfaces xmlns=\"urn:exemple:test:ifs\">\
         <interface><name>e1</name><mtu>1500</mtu><description>lien</description></interface>\
         <interface><name>e2</name><mtu>1500</mtu></interface></interfaces></data>"
    ));
    let regles = regles_defaut();
    assert_eq!(
        comparer_xml(Aspect::Config, EQ, &a, &b, &regles),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e1']/description",
            Nature::AbsentDansA
        )]
    );
    assert_eq!(
        comparer_xml(Aspect::Config, EQ, &b, &a, &regles),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e1']/description",
            Nature::AbsentDansB
        )]
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn diff_entree_en_plus() {
    let a = config_ifs(&[("e1", "1500"), ("e2", "1500")]);
    let b = config_ifs(&[("e0", "1500"), ("e1", "1500"), ("e2", "1500")]);
    let regles = regles_defaut();
    // Une seule différence : pas de décalage sur e1 et e2.
    assert_eq!(
        comparer_xml(Aspect::Config, EQ, &a, &b, &regles),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e0']",
            Nature::AbsentDansA
        )]
    );
    assert_eq!(
        comparer_xml(Aspect::Config, EQ, &b, &a, &regles),
        vec![diff(
            Aspect::Config,
            "/interfaces/interface[name='e0']",
            Nature::AbsentDansB
        )]
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn diff_rang_sans_feuille() {
    let modele = |x1: &str, x2: &str| {
        xml(&format!(
            "<data xmlns=\"{NS_BASE}\"><liste xmlns=\"urn:exemple:test:rang\">\
             <entree><sous><x>{x1}</x></sous></entree>\
             <entree><sous><x>{x2}</x></sous></entree></liste></data>"
        ))
    };
    // Entrées sans enfant feuille : appariées par leur rang après tri canonique.
    let differences = comparer_xml(
        Aspect::Plan,
        EQ,
        &modele("1", "2"),
        &modele("1", "3"),
        &regles_defaut(),
    );
    assert_eq!(
        differences,
        vec![diff(
            Aspect::Plan,
            "/liste/entree[2]/sous/x",
            valeur("2", "3")
        )]
    );
}

// ---------------------------------------------------------------- règles

// exigence: BRIEF-TEST-5
#[test]
fn regle_ignorer() {
    let regles = regles_depuis("ignorer_horloge.yaml");
    let a = capture_config(systeme("r1", "10:00"));
    let b = capture_config(systeme("r1", "10:05"));
    let rapport = comparer_captures(&a, &b, &regles, &[Aspect::Config]);
    assert_eq!(rapport.differences, Vec::<Difference>::new());
    assert_eq!(rapport.ignorees.len(), 1, "{:?}", rapport.ignorees);
    assert_eq!(
        rapport.ignorees[0].0,
        diff(Aspect::Config, "/system/horloge", valeur("10:00", "10:05"))
    );
    assert!(
        rapport.ignorees[0].1.contains(RAISON_HORLOGE),
        "raison : {}",
        rapport.ignorees[0].1
    );
    assert!(rapport.est_identique());

    // Sans la règle, la même différence est signalée.
    let sans = comparer_captures(&a, &b, &regles_defaut(), &[Aspect::Config]);
    assert_eq!(sans.differences.len(), 1);
    assert!(sans.ignorees.is_empty());
    assert!(!sans.est_identique());
}

// exigence: BRIEF-TEST-5
#[test]
fn regle_sous_arborescence() {
    let modele = |fuseau: &str| {
        xml(&format!(
            "<data xmlns=\"{NS_BASE}\"><system xmlns=\"urn:exemple:test:sys\"><nom>r1</nom>\
             <horloge><heure>10:00</heure><fuseau>{fuseau}</fuseau></horloge></system></data>"
        ))
    };
    let regles = regles_depuis("ignorer_horloge.yaml");
    let rapport = comparer_captures(
        &capture_config(modele("UTC")),
        &capture_config(modele("CET")),
        &regles,
        &[Aspect::Config],
    );
    assert!(rapport.differences.is_empty(), "{:?}", rapport.differences);
    assert_eq!(rapport.ignorees.len(), 1);
    assert_eq!(
        rapport.ignorees[0].0,
        diff(
            Aspect::Config,
            "/system/horloge/fuseau",
            valeur("UTC", "CET")
        )
    );
    assert!(rapport.ignorees[0].1.contains(RAISON_HORLOGE));
}

// exigence: BRIEF-TEST-5
#[test]
fn regle_hors_chemin() {
    let regles = regles_depuis("ignorer_horloge.yaml");
    let rapport = comparer_captures(
        &capture_config(systeme("r1", "10:00")),
        &capture_config(systeme("r2", "10:05")),
        &regles,
        &[Aspect::Config],
    );
    assert_eq!(
        rapport.differences,
        vec![diff(Aspect::Config, "/system/nom", valeur("r1", "r2"))]
    );
    assert_eq!(rapport.ignorees.len(), 1);
    assert_eq!(rapport.ignorees[0].0.chemin, "/system/horloge");
    assert!(!rapport.est_identique());
}

// exigence: BRIEF-TEST-5
#[test]
fn regle_sans_raison() {
    let texte = lire(&fixtures().join("regles").join("sans_raison.yaml"));
    let resultat = ReglesComparaison::depuis_yaml(&texte);
    assert!(
        matches!(resultat, Err(ErreurComparaison::Regles { .. })),
        "{resultat:?}"
    );
    // Une règle sans raison ou sans décision, ou avec une raison vide, est refusée.
    for yaml_invalide in [
        "ignorer:\n  - {chemin: /system/horloge, raison: varie}\n",
        "ignorer:\n  - {chemin: /system/horloge, decision: validee}\n",
        "ignorer:\n  - {chemin: /system/horloge, raison: \"\", decision: validee}\n",
    ] {
        let r = ReglesComparaison::depuis_yaml(yaml_invalide);
        assert!(
            matches!(r, Err(ErreurComparaison::Regles { .. })),
            "{yaml_invalide} -> {r:?}"
        );
    }
    // Du YAML illisible est aussi une erreur de règles.
    let illisible = ReglesComparaison::depuis_yaml("ignorer: [");
    assert!(
        matches!(illisible, Err(ErreurComparaison::Regles { .. })),
        "{illisible:?}"
    );
}

// exigence: BRIEF-TEST-5
#[test]
fn regles_yaml_champs() {
    let complet = "ignorer:\n  - {chemin: /system/horloge, raison: varie, decision: validee}\n\
                   listes_ordonnees: [\"/acl/regles\"]\n\
                   attributs_ignores: [message-id, xmlns-test]\n\
                   operations_ignorees: [get-config]\n";
    let regles = match ReglesComparaison::depuis_yaml(complet) {
        Ok(regles) => regles,
        Err(e) => panic!("règles refusées : {e:?}"),
    };
    assert_eq!(
        regles,
        ReglesComparaison {
            ignorer: vec![RegleIgnorer {
                chemin: s("/system/horloge"),
                raison: s("varie"),
                decision: s("validee"),
            }],
            listes_ordonnees: vec![s("/acl/regles")],
            attributs_ignores: vec![s("message-id"), s("xmlns-test")],
            operations_ignorees: vec![s("get-config")],
        }
    );

    let fichier = regles_depuis("ignorer_horloge.yaml");
    assert_eq!(fichier.ignorer.len(), 1);
    assert_eq!(fichier.ignorer[0].chemin, "/system/horloge");
    assert_eq!(fichier.ignorer[0].raison, RAISON_HORLOGE);
    assert_eq!(
        fichier.ignorer[0].decision,
        "accepte pour les essais, sans effet sur la configuration"
    );
    assert_eq!(fichier.attributs_ignores, vec![s("message-id")]);
}

// exigence: BRIEF-BANC-3
#[test]
fn regles_defaut_neutres() {
    let regles = regles_defaut();
    assert_eq!(regles.attributs_ignores, vec![s("message-id")]);
    assert!(regles.ignorer.is_empty());
    assert!(regles.listes_ordonnees.is_empty());
    assert!(regles.operations_ignorees.is_empty());
}

// ---------------------------------------------------------------- captures : lecture et écriture

// exigence: BRIEF-BANC-3
#[test]
fn capture_charger() {
    let capture = charger("identiques/a");
    let equipements = vec![s("sim-00001"), s("sim-00002")];
    assert_eq!(
        capture.config.keys().cloned().collect::<Vec<_>>(),
        equipements
    );
    assert_eq!(
        capture.plan.keys().cloned().collect::<Vec<_>>(),
        equipements
    );
    assert_eq!(
        capture.echanges.keys().cloned().collect::<Vec<_>>(),
        equipements
    );

    let config = &capture.config["sim-00001"];
    assert_eq!(config.nom, "data");
    assert_eq!(config.espace_noms.as_deref(), Some(NS_BASE));
    assert_eq!(config.enfants.len(), 1);
    assert_eq!(config.enfants[0].nom, "interfaces");
    assert_eq!(config.enfants[0].enfants.len(), 2);
    assert_eq!(capture.config["sim-00002"].enfants[0].nom, "system");

    let plan = &capture.plan["sim-00001"];
    assert_eq!(plan.nom, "config");
    assert_eq!(plan.enfants[0].enfants.len(), 1);

    let echanges = &capture.echanges["sim-00001"];
    assert_eq!(echanges.len(), 3);
    assert_eq!(echanges[0].sens, Sens::Recu);
    assert!(echanges[0].xml.contains("<hello"));
    assert_eq!(echanges[1].sens, Sens::Recu);
    assert_eq!(echanges[1].session_id, 1);
    assert_eq!(echanges[1].instant_ms, 5);
    assert!(echanges[1].xml.contains("edit-config"));
    assert_eq!(echanges[2].sens, Sens::Envoye);
    assert!(echanges[2].xml.contains("rpc-reply"));
    assert_eq!(capture.echanges["sim-00002"].len(), 2);
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_invalide() {
    let resultat = Capture::charger(&fixtures().join("invalide"));
    assert!(
        matches!(
            resultat,
            Err(ErreurComparaison::Xml { ref chemin, .. })
                if chemin.ends_with("config/sim-00001.xml")
        ),
        "{resultat:?}"
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_journal_invalide() {
    let resultat = Capture::charger(&fixtures().join("invalide_journal"));
    assert!(
        matches!(
            resultat,
            Err(ErreurComparaison::Journal { ref chemin, .. })
                if chemin.ends_with("echanges/sim-00001.yaml")
        ),
        "{resultat:?}"
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_dossier_inexistant() {
    let resultat = Capture::charger(&fixtures().join("n_existe_pas"));
    assert!(
        matches!(
            resultat,
            Err(ErreurComparaison::Lecture { ref chemin, .. })
                if chemin.ends_with("n_existe_pas")
        ),
        "{resultat:?}"
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn capture_aller_retour() {
    let origine = charger("identiques/a");
    let racine = tmp("aller_retour");
    let destination = racine.join("sous").join("dossier");
    assert_eq!(origine.ecrire(&destination), Ok(()));
    assert!(destination.join("config").join("sim-00001.xml").is_file());
    assert!(destination.join("config").join("sim-00002.xml").is_file());
    assert!(destination.join("plan").join("sim-00001.xml").is_file());
    assert!(
        destination
            .join("echanges")
            .join("sim-00002.yaml")
            .is_file()
    );
    let relue = match Capture::charger(&destination) {
        Ok(capture) => capture,
        Err(e) => panic!("relecture impossible : {e:?}"),
    };
    assert_eq!(relue, origine);
    nettoyer(&racine);
}

// ---------------------------------------------------------------- captures : comparaison

// exigence: BRIEF-TEST-5
#[test]
fn captures_identiques() {
    let a = charger("identiques/a");
    let b = charger("identiques/b");
    let regles = regles_defaut();
    let rapport = comparer_captures(&a, &b, &regles, &TOUS);
    assert_eq!(rapport.aspects, TOUS.to_vec());
    assert_eq!(rapport.differences, Vec::<Difference>::new());
    assert!(rapport.ignorees.is_empty());
    assert!(rapport.est_identique());
    for aspect in TOUS {
        let seul = comparer_captures(&a, &b, &regles, &[aspect]);
        assert!(seul.est_identique(), "{aspect:?} : {:?}", seul.differences);
        assert_eq!(seul.aspects, vec![aspect]);
    }
}

// exigence: BRIEF-TEST-5
#[test]
fn captures_plan_different() {
    let a = charger("differents/a");
    let b = charger("differents/b");
    let rapport = comparer_captures(&a, &b, &regles_defaut(), &TOUS);
    assert_eq!(
        rapport.differences,
        vec![diff(
            Aspect::Plan,
            "/system/horloge",
            valeur("10:00", "10:05")
        )]
    );
    assert!(rapport.ignorees.is_empty());
    assert!(!rapport.est_identique());
}

// exigence: BRIEF-TEST-5
#[test]
fn captures_aspects_filtres() {
    let a = charger("differents/a");
    let b = charger("differents/b");
    let regles = regles_defaut();
    let config = comparer_captures(&a, &b, &regles, &[Aspect::Config]);
    assert_eq!(config.aspects, vec![Aspect::Config]);
    assert!(config.differences.is_empty());
    assert!(config.est_identique());
    let echanges = comparer_captures(&a, &b, &regles, &[Aspect::Echanges]);
    assert!(echanges.est_identique());
    let plan = comparer_captures(&a, &b, &regles, &[Aspect::Plan]);
    assert_eq!(plan.differences.len(), 1);
    assert!(!plan.est_identique());
}

// exigence: BRIEF-TEST-5
#[test]
fn captures_un_seul_cote() {
    let a = charger("un_seul_cote/a");
    let b = charger("un_seul_cote/b");
    let regles = regles_defaut();
    let rapport = comparer_captures(&a, &b, &regles, &[Aspect::Config]);
    assert_eq!(
        rapport.differences,
        vec![Difference {
            aspect: Aspect::Config,
            equipement: s("sim-00002"),
            chemin: s("/"),
            nature: Nature::AbsentDansB,
        }]
    );
    assert!(!rapport.est_identique());

    let inverse = comparer_captures(&b, &a, &regles, &[Aspect::Config]);
    assert_eq!(
        inverse.differences,
        vec![Difference {
            aspect: Aspect::Config,
            equipement: s("sim-00002"),
            chemin: s("/"),
            nature: Nature::AbsentDansA,
        }]
    );

    // §14.5 : une différence par aspect où l'équipement n'apparaît que d'un côté ;
    // ici sim-00002 n'existe que dans `config/`, donc une seule différence avec les trois aspects.
    let tous = comparer_captures(&a, &b, &regles, &TOUS);
    assert_eq!(
        tous.differences,
        vec![Difference {
            aspect: Aspect::Config,
            equipement: s("sim-00002"),
            chemin: s("/"),
            nature: Nature::AbsentDansB,
        }]
    );
}

// ---------------------------------------------------------------- échanges

// exigence: BRIEF-BANC-3
#[test]
fn echanges_ordre() {
    let a = capture_echanges(vec![recu(&rpc("1", GET_CONFIG)), recu(&rpc("2", LOCK))]);
    let b = capture_echanges(vec![recu(&rpc("1", LOCK)), recu(&rpc("2", GET_CONFIG))]);
    let rapport = comparer_captures(&a, &b, &regles_defaut(), &[Aspect::Echanges]);
    assert_eq!(
        trier(rapport.differences),
        vec![
            diff(Aspect::Echanges, "#1/get-config", Nature::AbsentDansB),
            diff(Aspect::Echanges, "#1/lock", Nature::AbsentDansA),
            diff(Aspect::Echanges, "#2/get-config", Nature::AbsentDansA),
            diff(Aspect::Echanges, "#2/lock", Nature::AbsentDansB),
        ]
    );

    // Dans le même ordre, plus rien.
    let meme = comparer_captures(&a, &a, &regles_defaut(), &[Aspect::Echanges]);
    assert!(meme.est_identique());
}

// exigence: BRIEF-BANC-3
#[test]
fn echanges_message_en_trop() {
    let a = capture_echanges(vec![recu(&rpc("1", GET_CONFIG))]);
    let b = capture_echanges(vec![recu(&rpc("1", GET_CONFIG)), recu(&rpc("2", LOCK))]);
    let regles = regles_defaut();

    let rapport = comparer_captures(&a, &b, &regles, &[Aspect::Echanges]);
    assert_eq!(rapport.differences.len(), 1, "{:?}", rapport.differences);
    let trop = &rapport.differences[0];
    assert_eq!(trop.aspect, Aspect::Echanges);
    assert_eq!(trop.equipement, EQ);
    // §14.4 : chemin `#<index + 1>`, sans suffixe.
    assert_eq!(trop.chemin, "#2");
    assert_eq!(
        trop.nature,
        Nature::MessageEnTrop {
            cote: Cote::B,
            index: 1
        }
    );

    let inverse = comparer_captures(&b, &a, &regles, &[Aspect::Echanges]);
    assert_eq!(inverse.differences.len(), 1);
    assert_eq!(inverse.differences[0].chemin, "#2");
    assert_eq!(
        inverse.differences[0].nature,
        Nature::MessageEnTrop {
            cote: Cote::A,
            index: 1
        }
    );

    // Deux messages en trop : une seule différence, au premier message en trop.
    let c = capture_echanges(vec![
        recu(&rpc("1", GET_CONFIG)),
        recu(&rpc("2", LOCK)),
        recu(&rpc("3", LOCK)),
    ]);
    let deux = comparer_captures(&a, &c, &regles, &[Aspect::Echanges]);
    assert_eq!(
        deux.differences,
        vec![diff(
            Aspect::Echanges,
            "#2",
            Nature::MessageEnTrop {
                cote: Cote::B,
                index: 1
            }
        )]
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn echanges_valeur_differente() {
    let edition = |operation: &str| {
        rpc(
            "1",
            &format!(
                "<edit-config><target><running/></target><default-operation>{operation}</default-operation></edit-config>"
            ),
        )
    };
    let a = capture_echanges(vec![recu(&edition("merge"))]);
    let b = capture_echanges(vec![recu(&edition("replace"))]);
    let rapport = comparer_captures(&a, &b, &regles_defaut(), &[Aspect::Echanges]);
    assert_eq!(
        rapport.differences,
        vec![diff(
            Aspect::Echanges,
            "#1/edit-config/default-operation",
            valeur("merge", "replace")
        )]
    );
}

// exigence: BRIEF-BANC-3
#[test]
fn echanges_sans_hello_ni_envoyes() {
    let a = capture_echanges(vec![
        recu(&hello("urn:ietf:params:netconf:base:1.1")),
        recu(&rpc("1", GET_CONFIG)),
        message(
            Sens::Envoye,
            &format!("<rpc-reply xmlns=\"{NS_BASE}\" message-id=\"1\"><data/></rpc-reply>"),
        ),
    ]);
    let b = capture_echanges(vec![
        recu(&hello("urn:ietf:params:netconf:base:1.0")),
        recu(&rpc("9", GET_CONFIG)),
        message(
            Sens::Envoye,
            &format!("<rpc-reply xmlns=\"{NS_BASE}\" message-id=\"9\"><ok/></rpc-reply>"),
        ),
        message(
            Sens::Envoye,
            &format!("<notification xmlns=\"{NS_BASE}\"/>"),
        ),
    ]);
    let rapport = comparer_captures(&a, &b, &regles_defaut(), &[Aspect::Echanges]);
    assert_eq!(rapport.differences, Vec::<Difference>::new());
    assert!(rapport.est_identique());
}

// exigence: BRIEF-BANC-3
#[test]
fn echanges_champs_hors_xml_ignores() {
    let texte = rpc("1", GET_CONFIG);
    let a = capture_echanges(vec![MessageJournal {
        session_id: 1,
        sens: Sens::Recu,
        instant_ms: 5,
        xml: texte.clone(),
        octets: b"\n#10\nabc\n##\n".to_vec(),
    }]);
    let b = capture_echanges(vec![MessageJournal {
        session_id: 42,
        sens: Sens::Recu,
        instant_ms: 99_000,
        xml: texte,
        octets: b"abc]]>]]>".to_vec(),
    }]);
    let rapport = comparer_captures(&a, &b, &regles_defaut(), &[Aspect::Echanges]);
    assert!(rapport.est_identique(), "{:?}", rapport.differences);
}

// exigence: BRIEF-BANC-3
#[test]
fn echanges_operations_ignorees() {
    let a = capture_echanges(vec![
        recu(&rpc("1", GET_CONFIG)),
        recu(&rpc("2", GET_SCHEMA)),
        recu(&rpc("3", LOCK)),
    ]);
    let b = capture_echanges(vec![recu(&rpc("1", GET_CONFIG)), recu(&rpc("2", LOCK))]);

    let regles = ReglesComparaison {
        operations_ignorees: vec![s("get-schema")],
        ..ReglesComparaison::default()
    };
    let rapport = comparer_captures(&a, &b, &regles, &[Aspect::Echanges]);
    assert_eq!(rapport.differences, Vec::<Difference>::new());
    assert!(rapport.est_identique());

    // Sans la règle, le message en plus compte.
    let sans = comparer_captures(&a, &b, &regles_defaut(), &[Aspect::Echanges]);
    assert!(!sans.est_identique());
}

// ---------------------------------------------------------------- rapport

fn rapport_exemple() -> RapportComparaison {
    RapportComparaison {
        aspects: vec![Aspect::Config, Aspect::Plan],
        differences: vec![
            diff(
                Aspect::Config,
                "/interfaces/interface[name='e2']/mtu",
                valeur("1500", "9000"),
            ),
            Difference {
                aspect: Aspect::Plan,
                equipement: s("sim-00002"),
                chemin: s("/system/nom"),
                nature: Nature::AbsentDansA,
            },
        ],
        ignorees: vec![(
            diff(Aspect::Config, "/system/horloge", valeur("10:00", "10:05")),
            s(RAISON_HORLOGE),
        )],
    }
}

// exigence: BRIEF-TEST-5
#[test]
fn rapport_texte_yaml() {
    let rapport = rapport_exemple();
    assert!(!rapport.est_identique());

    let texte = rapport.texte();
    assert!(
        texte.contains("/interfaces/interface[name='e2']/mtu"),
        "{texte}"
    );
    assert!(texte.contains("/system/nom"), "{texte}");
    assert!(texte.contains("/system/horloge"), "{texte}");
    assert!(texte.contains(RAISON_HORLOGE), "{texte}");

    let racine = yaml(&rapport.vers_yaml());
    assert_eq!(cle(&racine, "identique").as_bool(), Some(false));
    let aspects: Vec<String> = liste(&racine, "aspects").iter().map(texte_de).collect();
    assert_eq!(aspects, vec![s("config"), s("plan")]);

    let differences = liste(&racine, "differences");
    assert_eq!(differences.len(), 2);
    assert_eq!(texte_de(cle(&differences[0], "aspect")), "config");
    assert_eq!(texte_de(cle(&differences[0], "equipement")), "sim-00001");
    assert_eq!(
        texte_de(cle(&differences[0], "chemin")),
        "/interfaces/interface[name='e2']/mtu"
    );
    assert_eq!(
        texte_de(cle(&differences[0], "nature")),
        "valeur_differente"
    );
    assert_eq!(texte_de(cle(&differences[0], "a")), "1500");
    assert_eq!(texte_de(cle(&differences[0], "b")), "9000");
    assert_eq!(texte_de(cle(&differences[1], "aspect")), "plan");
    assert_eq!(texte_de(cle(&differences[1], "equipement")), "sim-00002");
    assert_eq!(texte_de(cle(&differences[1], "chemin")), "/system/nom");
    assert_eq!(texte_de(cle(&differences[1], "nature")), "absent_dans_a");

    let ignorees = liste(&racine, "ignorees");
    assert_eq!(ignorees.len(), 1);
    assert_eq!(texte_de(cle(&ignorees[0], "chemin")), "/system/horloge");
    assert_eq!(texte_de(cle(&ignorees[0], "nature")), "valeur_differente");
    assert_eq!(texte_de(cle(&ignorees[0], "raison")), RAISON_HORLOGE);
}

// exigence: BRIEF-TEST-5
#[test]
fn rapport_yaml_natures() {
    let rapport = RapportComparaison {
        aspects: vec![Aspect::Echanges, Aspect::Config],
        differences: vec![
            diff(Aspect::Config, "/a", Nature::AbsentDansB),
            diff(Aspect::Config, "/acl/regles", Nature::OrdreDifferent),
            diff(
                Aspect::Echanges,
                "#3",
                Nature::MessageEnTrop {
                    cote: Cote::B,
                    index: 2,
                },
            ),
            diff(
                Aspect::Echanges,
                "#2",
                Nature::MessageEnTrop {
                    cote: Cote::A,
                    index: 1,
                },
            ),
        ],
        ignorees: Vec::new(),
    };
    let racine = yaml(&rapport.vers_yaml());
    assert_eq!(cle(&racine, "identique").as_bool(), Some(false));
    let aspects: Vec<String> = liste(&racine, "aspects").iter().map(texte_de).collect();
    assert_eq!(aspects, vec![s("echanges"), s("config")]);
    let differences = liste(&racine, "differences");
    assert_eq!(differences.len(), 4);
    assert_eq!(texte_de(cle(&differences[0], "nature")), "absent_dans_b");
    assert_eq!(texte_de(cle(&differences[1], "nature")), "ordre_different");
    assert_eq!(texte_de(cle(&differences[2], "nature")), "message_en_trop");
    assert_eq!(texte_de(cle(&differences[2], "cote")), "b");
    assert_eq!(texte_de(cle(&differences[2], "index")), "2");
    assert_eq!(texte_de(cle(&differences[3], "cote")), "a");
    assert_eq!(texte_de(cle(&differences[3], "index")), "1");
    assert_eq!(liste(&racine, "ignorees").len(), 0);
}

// exigence: BRIEF-TEST-5
#[test]
fn rapport_identique_avec_ignorees() {
    let rapport = RapportComparaison {
        aspects: vec![Aspect::Config],
        differences: Vec::new(),
        ignorees: vec![(
            diff(Aspect::Config, "/system/horloge", valeur("10:00", "10:05")),
            s(RAISON_HORLOGE),
        )],
    };
    assert!(rapport.est_identique());
    let racine = yaml(&rapport.vers_yaml());
    assert_eq!(cle(&racine, "identique").as_bool(), Some(true));
    assert_eq!(liste(&racine, "differences").len(), 0);
    assert_eq!(liste(&racine, "ignorees").len(), 1);
    assert!(rapport.texte().contains(RAISON_HORLOGE));
    // Déterminisme : mêmes entrées, mêmes octets.
    assert_eq!(rapport.texte(), rapport.texte());
    assert_eq!(rapport.vers_yaml(), rapport.vers_yaml());
}

// ---------------------------------------------------------------- binaire nos-compare

// exigence: BRIEF-TEST-5
#[test]
fn binaire_codes() {
    let (code, _) = nos_compare(&[
        chemin_fixture("identiques/a"),
        chemin_fixture("identiques/b"),
    ]);
    assert_eq!(code, 0);

    let (code, sortie) = nos_compare(&[
        chemin_fixture("differents/a"),
        chemin_fixture("differents/b"),
    ]);
    assert_eq!(code, 1);
    assert!(sortie.contains("/system/horloge"), "sortie : {sortie}");

    let (code, _) = nos_compare(&[
        chemin_fixture("inexistant/a"),
        chemin_fixture("inexistant/b"),
    ]);
    assert_eq!(code, 2);
}

// exigence: BRIEF-TEST-5
#[test]
fn binaire_erreurs() {
    // Témoin : une comparaison correcte réussit.
    let (code, _) = nos_compare(&[
        chemin_fixture("identiques/a"),
        chemin_fixture("identiques/b"),
    ]);
    assert_eq!(code, 0);

    let invalide = chemin_fixture("invalide");
    let (code, _) = nos_compare(&[invalide.clone(), invalide]);
    assert_eq!(code, 2, "XML invalide");

    let (code, _) = nos_compare(&[
        chemin_fixture("identiques/a"),
        chemin_fixture("identiques/b"),
        s("--regles"),
        chemin_fixture("regles/sans_raison.yaml"),
    ]);
    assert_eq!(code, 2, "règles invalides");

    let (code, _) = nos_compare(&[]);
    assert_eq!(code, 2, "sans argument");

    let (code, _) = nos_compare(&[chemin_fixture("identiques/a")]);
    assert_eq!(code, 2, "un seul dossier");

    let (code, _) = nos_compare(&[
        chemin_fixture("identiques/a"),
        chemin_fixture("identiques/b"),
        s("--inconnue"),
    ]);
    assert_eq!(code, 2, "option inconnue");

    let (code, _) = nos_compare(&[
        chemin_fixture("identiques/a"),
        chemin_fixture("identiques/b"),
        s("--aspects"),
        s("nimporte"),
    ]);
    assert_eq!(code, 2, "aspect inconnu");
}

// exigence: BRIEF-TEST-5
#[test]
fn binaire_options() {
    let a = chemin_fixture("differents/a");
    let b = chemin_fixture("differents/b");

    let (code, _) = nos_compare(&[a.clone(), b.clone(), s("--aspects"), s("config")]);
    assert_eq!(code, 0, "--aspects config");
    let (code, _) = nos_compare(&[a.clone(), b.clone(), s("--aspects"), s("config,plan")]);
    assert_eq!(code, 1, "--aspects config,plan");

    let (code, sortie) = nos_compare(&[
        a.clone(),
        b.clone(),
        s("--regles"),
        chemin_fixture("regles/ignorer_horloge.yaml"),
    ]);
    assert_eq!(code, 0, "--regles");
    assert!(sortie.contains(RAISON_HORLOGE), "sortie : {sortie}");

    let racine = tmp("binaire_options");
    if let Err(e) = std::fs::create_dir_all(&racine) {
        panic!("dossier temporaire impossible : {e}");
    }
    let rapport_differents = racine.join("differents.yaml");
    let (code, _) = nos_compare(&[
        a,
        b,
        s("--rapport"),
        rapport_differents.to_string_lossy().into_owned(),
    ]);
    assert_eq!(code, 1, "--rapport sur des différences");
    let racine_yaml = yaml(&lire(&rapport_differents));
    assert_eq!(cle(&racine_yaml, "identique").as_bool(), Some(false));
    let differences = liste(&racine_yaml, "differences");
    assert_eq!(differences.len(), 1);
    assert_eq!(texte_de(cle(&differences[0], "aspect")), "plan");
    assert_eq!(texte_de(cle(&differences[0], "chemin")), "/system/horloge");

    let rapport_identiques = racine.join("identiques.yaml");
    let (code, _) = nos_compare(&[
        chemin_fixture("identiques/a"),
        chemin_fixture("identiques/b"),
        s("--rapport"),
        rapport_identiques.to_string_lossy().into_owned(),
    ]);
    assert_eq!(code, 0, "--rapport sur des captures identiques");
    let racine_identiques = yaml(&lire(&rapport_identiques));
    assert_eq!(cle(&racine_identiques, "identique").as_bool(), Some(true));
    nettoyer(&racine);
}

// ---------------------------------------------------------------- action « comparer » d'un scénario

// exigence: BRIEF-TEST-5, BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_comparer() {
    let captures = tmp("scenario_comparer");
    let rapport = jouer("scenario_comparer.yaml", &captures).await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(rapport.nom, "comparer_deux_simulateurs");
    assert_eq!(rapport.etapes.len(), 9);
    for etape in &rapport.etapes {
        assert_eq!(etape.statut, StatutEtape::Reussie, "étape {}", etape.nom);
    }
    assert_eq!(rapport.etapes[8].nom, "comparer_a_b");
    for fichier in [
        "a/config/sim-00001.xml",
        "b/config/sim-00001.xml",
        "a/echanges/sim-00001.yaml",
        "b/echanges/sim-00001.yaml",
    ] {
        assert!(captures.join(fichier).is_file(), "{fichier} absent");
    }
    nettoyer(&captures);
}

// exigence: BRIEF-TEST-5, BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_comparer_ecart_attendu() {
    let captures = tmp("scenario_comparer_ecart");
    let rapport = jouer("scenario_comparer_ecart.yaml", &captures).await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(rapport.etapes.len(), 9);
    for etape in &rapport.etapes {
        assert_eq!(etape.statut, StatutEtape::Reussie, "étape {}", etape.nom);
    }
    // Les deux configurations capturées diffèrent bien.
    let a = lire(&captures.join("a").join("config").join("sim-00001.xml"));
    let b = lire(&captures.join("b").join("config").join("sim-00001.xml"));
    assert!(a.contains("9000"), "{a}");
    assert!(b.contains("1400"), "{b}");
    nettoyer(&captures);
}

// exigence: BRIEF-TEST-5, BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_comparer_ecart_refuse() {
    let captures = tmp("scenario_comparer_refuse");
    let rapport = jouer("scenario_comparer_ecart_refuse.yaml", &captures).await;
    assert!(!rapport.reussi);
    assert_eq!(rapport.etapes.len(), 9);
    for etape in &rapport.etapes[..8] {
        assert_eq!(etape.statut, StatutEtape::Reussie, "étape {}", etape.nom);
    }
    assert_eq!(rapport.etapes[8].nom, "comparer_a_b");
    // §14.2 : attente non satisfaite = Echouee avec un message non vide.
    assert!(
        matches!(&rapport.etapes[8].statut, StatutEtape::Echouee(m) if !m.trim().is_empty()),
        "{:?}",
        rapport.etapes[8].statut
    );
    nettoyer(&captures);
}
