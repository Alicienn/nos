//! Tests d'acceptation de la YANG library (RFC 8525 et RFC 7895), des modules annoncés dans le
//! `<hello>` et des jeux de modules (WP111T, contrat WP101).
//!
//! Les documents et les modules viennent de `tests/fixtures/bibliotheque/` ; tous sont inventés
//! à partir de la structure décrite par les RFC.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use nos_yang::bibliotheque::{
    Conformite, EntreeModule, FormatBibliotheque, IdentifiantBibliotheque, JeuDeModules,
    RepertoireModules, SourceModules,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use nos_yang::erreurs::ErreurYang;
use proptest::prelude::*;

const RUNNING: &str = "ietf-datastores:running";
const OPERATIONAL: &str = "ietf-datastores:operational";

/// Extraction qui échoue le test avec un message clair (les aides hors `#[test]` n'ont pas droit à `unwrap`).
trait Attendu<T> {
    fn attendu(self) -> T;
}

impl<T, E: std::fmt::Debug> Attendu<T> for Result<T, E> {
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

// ---------------------------------------------------------------------------------------------
// Aides
// ---------------------------------------------------------------------------------------------

fn dossier() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("bibliotheque")
}

fn dossier_modules() -> PathBuf {
    dossier().join("modules")
}

fn lire(fichier: &str) -> Vec<u8> {
    fs::read(dossier().join(fichier)).attendu()
}

fn lire_texte(fichier: &str) -> String {
    fs::read_to_string(dossier().join(fichier)).attendu()
}

fn lignes(fichier: &str) -> Vec<String> {
    lire_texte(fichier)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn jeu_depuis(fichier: &str, datastore: &str) -> Result<JeuDeModules, ErreurYang> {
    JeuDeModules::depuis_bibliotheque_xml(&lire(fichier), datastore)
}

fn jeu_simple() -> JeuDeModules {
    jeu_depuis("yl-8525-simple.xml", RUNNING).attendu()
}

/// Erreur d'un résultat qui doit échouer.
fn echec<T>(r: Result<T, ErreurYang>) -> ErreurYang {
    match r {
        Ok(_) => panic!("une erreur était attendue"),
        Err(e) => e,
    }
}

/// Raison d'une `BibliothequeInvalide`.
fn raison_invalide(e: ErreurYang) -> String {
    match e {
        ErreurYang::BibliothequeInvalide { raison } => raison,
        autre => panic!("BibliothequeInvalide attendue, obtenu {autre:?}"),
    }
}

fn noms(jeu: &JeuDeModules) -> Vec<&str> {
    jeu.entrees().iter().map(|e| e.nom.as_str()).collect()
}

fn texte(valeurs: &[&str]) -> Vec<String> {
    valeurs.iter().map(|v| (*v).to_owned()).collect()
}

fn attendue(
    nom: &str,
    revision: &str,
    espace: &str,
    conformite: Conformite,
    fonctionnalites: &[&str],
    deviations: &[&str],
    sous_modules: &[(&str, &str)],
) -> EntreeModule {
    EntreeModule {
        nom: nom.to_owned(),
        revision: Some(revision.to_owned()),
        espace_de_noms: Some(espace.to_owned()),
        conformite,
        fonctionnalites: texte(fonctionnalites),
        deviations: texte(deviations),
        sous_modules: sous_modules
            .iter()
            .map(|(n, r)| ((*n).to_owned(), Some((*r).to_owned())))
            .collect(),
        emplacements: Vec::new(),
    }
}

/// Les trois entrées de `yl-8525-simple.xml` et de `yl-7895-simple.xml`.
fn entrees_attendues_simple() -> Vec<EntreeModule> {
    vec![
        attendue(
            "ex-biblio",
            "2024-04-01",
            "urn:ex:biblio",
            Conformite::Implemente,
            &["option-a"],
            &["ex-biblio-dev"],
            &[("ex-biblio-sous", "2024-04-01")],
        ),
        attendue(
            "ex-biblio-dev",
            "2024-04-02",
            "urn:ex:biblio-dev",
            Conformite::Implemente,
            &[],
            &[],
            &[],
        ),
        attendue(
            "ex-biblio-types",
            "2024-01-01",
            "urn:ex:biblio-types",
            Conformite::ImportSeulement,
            &[],
            &[],
            &[],
        ),
    ]
}

fn repertoire() -> RepertoireModules {
    RepertoireModules::nouveau(dossier_modules())
}

fn compiler(jeu: &JeuDeModules) -> ContexteYang {
    ConstructeurContexte::depuis_jeu(jeu, &repertoire())
        .attendu()
        .compiler()
        .attendu()
}

fn existe(ctx: &ContexteYang, chemin: &str) -> bool {
    ctx.noeud(chemin).is_ok()
}

/// Document RFC 8525 construit pour B23 : les fragments sont placés dans l'ordre donné.
fn document_ordonne(ordre_modules: [usize; 3], ordre_blocs: [usize; 4]) -> String {
    let modules = [
        "<module><deviation>ex-biblio-dev</deviation><feature>option-a</feature>\
         <namespace>urn:ex:biblio</namespace><revision>2024-04-01</revision>\
         <submodule><revision>2024-04-01</revision><name>ex-biblio-sous</name></submodule>\
         <name>ex-biblio</name></module>",
        "<module><namespace>urn:ex:biblio-dev</namespace><revision>2024-04-02</revision>\
         <name>ex-biblio-dev</name></module>",
        "<import-only-module><namespace>urn:ex:biblio-types</namespace>\
         <revision>2024-01-01</revision><name>ex-biblio-types</name></import-only-module>",
    ];
    let contenu_module_set: String = ordre_modules.iter().map(|i| modules[*i]).collect();
    let blocs = [
        format!("<module-set><name>commun</name>{contenu_module_set}</module-set>"),
        "<schema><module-set>commun</module-set><name>sch</name></schema>".to_owned(),
        "<datastore><schema>sch</schema>\
         <name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:candidate</name>\
         </datastore>\
         <datastore><schema>sch</schema>\
         <name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:running</name>\
         </datastore>"
            .to_owned(),
        "<content-id>c-001</content-id>".to_owned(),
    ];
    let corps: String = ordre_blocs.iter().map(|i| blocs[*i].as_str()).collect();
    format!(
        "<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">{corps}</yang-library>"
    )
}

// ---------------------------------------------------------------------------------------------
// B01 à B06 : lecture
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b01_lire_8525_simple() {
    let jeu = jeu_depuis("yl-8525-simple.xml", RUNNING).attendu();
    assert_eq!(jeu.entrees(), entrees_attendues_simple().as_slice());
    assert_eq!(jeu.identifiant_contenu(), Some("c-001"));
    assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc8525));
}

// exigence: BRIEF-TEST-3
#[test]
fn b01_candidate_donne_le_meme_jeu_que_running() {
    let running = jeu_depuis("yl-8525-simple.xml", RUNNING).attendu();
    let candidate = jeu_depuis("yl-8525-simple.xml", "ietf-datastores:candidate").attendu();
    assert_eq!(running, candidate);
}

// exigence: BRIEF-TEST-3
#[test]
fn b01_emplacements_location() {
    let xml = "<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">\
        <module-set><name>m</name>\
        <module><name>ex-loc</name><revision>2024-01-01</revision>\
        <namespace>urn:ex:loc</namespace>\
        <location>https://exemple.invalid/b</location>\
        <location>https://exemple.invalid/a</location></module>\
        </module-set>\
        <schema><name>s</name><module-set>m</module-set></schema>\
        <datastore><name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:running</name>\
        <schema>s</schema></datastore>\
        <content-id>c-loc</content-id></yang-library>";
    let jeu = JeuDeModules::depuis_bibliotheque_xml(xml.as_bytes(), RUNNING).attendu();
    assert_eq!(jeu.entrees().len(), 1);
    assert_eq!(
        jeu.entrees()[0].emplacements,
        texte(&["https://exemple.invalid/a", "https://exemple.invalid/b"])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b02_schema_du_datastore_running() {
    let jeu = jeu_depuis("yl-8525-multi.xml", RUNNING).attendu();
    assert_eq!(
        noms(&jeu),
        ["ex-biblio", "ex-biblio-dev", "ex-biblio-types"]
    );
    assert_eq!(jeu.identifiant_contenu(), Some("c-002"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b02_schema_du_datastore_operational_est_une_union() {
    let jeu = jeu_depuis("yl-8525-multi.xml", OPERATIONAL).attendu();
    assert_eq!(
        noms(&jeu),
        [
            "ex-biblio",
            "ex-biblio-dev",
            "ex-biblio-etat",
            "ex-biblio-types"
        ]
    );
    let etat = jeu
        .entrees()
        .iter()
        .find(|e| e.nom == "ex-biblio-etat")
        .attendu();
    assert_eq!(etat.conformite, Conformite::Implemente);
    assert_eq!(etat.revision.as_deref(), Some("2024-04-01"));
    assert_eq!(etat.espace_de_noms.as_deref(), Some("urn:ex:biblio-etat"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b03_datastore_absent() {
    let e = echec(jeu_depuis("yl-8525-simple.xml", OPERATIONAL));
    let raison = raison_invalide(e);
    assert!(
        raison.contains("operational"),
        "la raison doit nommer le datastore : {raison}"
    );
}

// exigence: RFC7895-2.1.2-MUST-1, RFC7895-2.2-MUST-1
#[test]
fn b04_lire_7895() {
    let jeu = jeu_depuis("yl-7895-simple.xml", RUNNING).attendu();
    assert_eq!(jeu.entrees(), entrees_attendues_simple().as_slice());
    assert_eq!(
        jeu.entrees()[0].sous_modules,
        vec![("ex-biblio-sous".to_owned(), Some("2024-04-01".to_owned()))]
    );
    assert_eq!(jeu.identifiant_contenu(), Some("m-042"));
    assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc7895));
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn b04_datastore_ignore_pour_7895() {
    let a = jeu_depuis("yl-7895-simple.xml", RUNNING).attendu();
    let b = jeu_depuis("yl-7895-simple.xml", OPERATIONAL).attendu();
    let c = jeu_depuis("yl-7895-simple.xml", "n-importe-quoi").attendu();
    assert_eq!(a, b);
    assert_eq!(a, c);
}

// exigence: RFC7895-2.2-MUST-1
#[test]
fn b04_module_de_deviation_present_dans_le_jeu() {
    let jeu = jeu_depuis("yl-7895-simple.xml", RUNNING).attendu();
    let principal = &jeu.entrees()[0];
    assert_eq!(principal.deviations, texte(&["ex-biblio-dev"]));
    let dev = jeu
        .entrees()
        .iter()
        .find(|e| e.nom == "ex-biblio-dev")
        .attendu();
    assert_eq!(dev.conformite, Conformite::Implemente);
    assert_eq!(dev.revision.as_deref(), Some("2024-04-02"));
}

// exigence: RFC7895-2.2-MUST-1
#[test]
fn b04_conformance_type_import_et_implement() {
    let jeu = jeu_depuis("yl-7895-simple.xml", RUNNING).attendu();
    let conformites: Vec<Conformite> = jeu.entrees().iter().map(|e| e.conformite).collect();
    assert_eq!(
        conformites,
        [
            Conformite::Implemente,
            Conformite::Implemente,
            Conformite::ImportSeulement
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b05_deux_formats_8525_prioritaire() {
    let jeu = jeu_depuis("yl-deux-formats.xml", RUNNING).attendu();
    assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc8525));
    assert_eq!(jeu.identifiant_contenu(), Some("c-A"));
    assert_eq!(noms(&jeu), ["ex-version-a"]);
}

// exigence: BRIEF-TEST-3
#[test]
fn b06_racines_acceptees() {
    let doc = lire_texte("yl-8525-simple.xml");
    let en_data = format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{doc}</data>");
    let en_reply = format!(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"7\">\
         <data>{doc}</data></rpc-reply>"
    );
    let direct = JeuDeModules::depuis_bibliotheque_xml(doc.as_bytes(), RUNNING).attendu();
    let via_data = JeuDeModules::depuis_bibliotheque_xml(en_data.as_bytes(), RUNNING).attendu();
    let via_reply = JeuDeModules::depuis_bibliotheque_xml(en_reply.as_bytes(), RUNNING).attendu();
    assert_eq!(direct, via_data);
    assert_eq!(direct, via_reply);
    assert_eq!(direct.entrees(), entrees_attendues_simple().as_slice());
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn b06_racine_modules_state_dans_un_rpc_reply() {
    let doc = lire_texte("yl-7895-simple.xml");
    let en_reply = format!(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"8\">\
         <data>{doc}</data></rpc-reply>"
    );
    let direct = JeuDeModules::depuis_bibliotheque_xml(doc.as_bytes(), RUNNING).attendu();
    let via_reply = JeuDeModules::depuis_bibliotheque_xml(en_reply.as_bytes(), RUNNING).attendu();
    assert_eq!(direct, via_reply);
    assert_eq!(direct.identifiant_contenu(), Some("m-042"));
}

// ---------------------------------------------------------------------------------------------
// B07 à B11 : erreurs de lecture
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b07_espace_de_noms_verifie() {
    let raison = raison_invalide(echec(jeu_depuis("yl-erreur-espace.xml", RUNNING)));
    assert!(raison.contains("namespace"), "{raison}");
}

// exigence: BRIEF-TEST-3
#[test]
fn b08_champ_obligatoire() {
    let raison = raison_invalide(echec(jeu_depuis("yl-erreur-sans-ns.xml", RUNNING)));
    assert!(raison.contains("namespace"), "{raison}");
    assert!(raison.contains("ex-biblio"), "{raison}");
}

// exigence: RFC7895-2.2-MUST-1
#[test]
fn b08_conformance_type_obligatoire_en_7895() {
    let xml = "<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">\
        <module-set-id>m-1</module-set-id>\
        <module><name>ex-biblio</name><revision>2024-04-01</revision>\
        <namespace>urn:ex:biblio</namespace></module></modules-state>";
    let raison = raison_invalide(echec(JeuDeModules::depuis_bibliotheque_xml(
        xml.as_bytes(),
        RUNNING,
    )));
    assert!(raison.contains("conformance-type"), "{raison}");
    assert!(raison.contains("ex-biblio"), "{raison}");
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn b08_module_set_id_obligatoire_en_7895() {
    let xml = "<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">\
        <module><name>ex-biblio</name><revision>2024-04-01</revision>\
        <namespace>urn:ex:biblio</namespace>\
        <conformance-type>implement</conformance-type></module></modules-state>";
    let raison = raison_invalide(echec(JeuDeModules::depuis_bibliotheque_xml(
        xml.as_bytes(),
        RUNNING,
    )));
    assert!(raison.contains("module-set-id"), "{raison}");
}

// exigence: BRIEF-TEST-3
#[test]
fn b09_schema_inconnu() {
    let raison = raison_invalide(echec(jeu_depuis("yl-erreur-schema.xml", RUNNING)));
    assert!(raison.contains("sch-fantome"), "{raison}");
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b10_deux_revisions() {
    let e = echec(jeu_depuis("yl-erreur-deux-revisions.xml", RUNNING));
    match e {
        ErreurYang::RevisionEnConflit { nom, revisions } => {
            assert_eq!(nom, "ex-biblio");
            assert_eq!(revisions, texte(&["2024-04-01", "2024-05-01"]));
        }
        autre => panic!("RevisionEnConflit attendue, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b11_xml_mal_forme() {
    let e = echec(jeu_depuis("yl-erreur-mal-forme.xml", RUNNING));
    assert!(
        matches!(e, ErreurYang::BibliothequeInvalide { .. }),
        "{e:?}"
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b11_doctype_refuse_sans_developper_l_entite() {
    let e = echec(jeu_depuis("yl-erreur-doctype.xml", RUNNING));
    let raison = raison_invalide(e);
    assert!(raison.contains("DOCTYPE"), "{raison}");
    assert!(
        !raison.contains("entite-developpee-boum"),
        "l'entité ne doit jamais être développée : {raison}"
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b11_entrees_degenerees_sans_panique() {
    for octets in [
        Vec::new(),
        vec![0xff, 0xfe, 0x00],
        b"<".to_vec(),
        b"<yang-library".to_vec(),
        b"pas du xml".to_vec(),
        b"<autre-racine/>".to_vec(),
    ] {
        let e = echec(JeuDeModules::depuis_bibliotheque_xml(&octets, RUNNING));
        assert!(
            matches!(e, ErreurYang::BibliothequeInvalide { .. }),
            "{octets:?} : {e:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// B12 à B14 : capacités du hello
// ---------------------------------------------------------------------------------------------

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_capacites_modules_1_0() {
    let jeu = JeuDeModules::depuis_capacites(&lignes("hello-capacites.txt")).attendu();
    let mut v10 =
        EntreeModule::nouvelle("ex-biblio-v10", Some("2023-05-05"), Conformite::Implemente);
    v10.espace_de_noms = Some("urn:ex:biblio-v10".to_owned());
    v10.fonctionnalites = texte(&["f1", "f2"]);
    v10.deviations = texte(&["ex-biblio-dev"]);
    let mut types = EntreeModule::nouvelle(
        "ex-biblio-types",
        Some("2024-01-01"),
        Conformite::Implemente,
    );
    types.espace_de_noms = Some("urn:ex:biblio-types".to_owned());
    // Les entrées sont triées par nom : `ex-biblio-types` avant `ex-biblio-v10`.
    assert_eq!(jeu.entrees(), [types, v10].as_slice());
    assert_eq!(jeu.format_source(), None);
    assert_eq!(jeu.identifiant_contenu(), None);
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_capacites_sans_module_ignorees() {
    let jeu = JeuDeModules::depuis_capacites(&texte(&[
        "urn:ietf:params:netconf:base:1.1",
        "urn:ietf:params:netconf:capability:candidate:1.0",
        "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=m-042",
    ]))
    .attendu();
    assert!(jeu.entrees().is_empty());
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_valeurs_decodees_du_pourcentage() {
    let jeu = JeuDeModules::depuis_capacites(&texte(&[
        "urn:ex:pct?module=ex%2Dpct&revision=2024-02-02&features=a%2Db,c&unknown=zzz",
    ]))
    .attendu();
    assert_eq!(jeu.entrees().len(), 1);
    let e = &jeu.entrees()[0];
    assert_eq!(e.nom, "ex-pct");
    assert_eq!(e.fonctionnalites, texte(&["a-b", "c"]));
    assert_eq!(e.revision.as_deref(), Some("2024-02-02"));
    assert_eq!(e.espace_de_noms.as_deref(), Some("urn:ex:pct"));
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_revision_et_listes_vides() {
    let jeu = JeuDeModules::depuis_capacites(&texte(&[
        "urn:ex:vide?module=ex-vide&revision=&features=&deviations=",
    ]))
    .attendu();
    let e = &jeu.entrees()[0];
    assert_eq!(e.revision, None);
    assert!(e.fonctionnalites.is_empty());
    assert!(e.deviations.is_empty());
    assert_eq!(e.conformite, Conformite::Implemente);
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_espace_de_noms_vide_refuse() {
    for capacite in ["?module=ex-vide&revision=2024-01-01", "?module=ex-vide"] {
        let e = echec(JeuDeModules::depuis_capacites(&texte(&[capacite])));
        assert!(
            matches!(e, ErreurYang::BibliothequeInvalide { .. }),
            "{capacite} : {e:?}"
        );
    }
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_erreurs_de_capacites() {
    for capacite in [
        "urn:ex:x?module=&revision=2024-01-01",
        "urn:ex:x?module=a&module=b",
        "urn:ex:x?module=a%zz",
    ] {
        let e = echec(JeuDeModules::depuis_capacites(&texte(&[capacite])));
        assert!(
            matches!(e, ErreurYang::BibliothequeInvalide { .. }),
            "{capacite} : {e:?}"
        );
    }
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_meme_module_deux_fois_fusionne_deux_revisions_en_conflit() {
    let jeu = JeuDeModules::depuis_capacites(&texte(&[
        "urn:ex:m?module=ex-m&revision=2024-01-01&features=a",
        "urn:ex:m?module=ex-m&revision=2024-01-01&features=b",
    ]))
    .attendu();
    assert_eq!(jeu.entrees().len(), 1);
    assert_eq!(jeu.entrees()[0].fonctionnalites, texte(&["a", "b"]));

    let e = echec(JeuDeModules::depuis_capacites(&texte(&[
        "urn:ex:m?module=ex-m&revision=2024-01-01",
        "urn:ex:m?module=ex-m&revision=2024-02-02",
    ])));
    match e {
        ErreurYang::RevisionEnConflit { nom, revisions } => {
            assert_eq!(nom, "ex-m");
            assert_eq!(revisions, texte(&["2024-01-01", "2024-02-02"]));
        }
        autre => panic!("RevisionEnConflit attendue, obtenu {autre:?}"),
    }
}

// exigence: RFC7950-5.6.4-MUST-2, RFC7950-5.6.4-MUST-3, RFC7950-5.6.4-MUST-4
#[test]
fn b13_identifiant_rfc7895() {
    let id = IdentifiantBibliotheque::depuis_capacites(&lignes("hello-capacites.txt")).attendu();
    assert_eq!(
        id,
        Some(IdentifiantBibliotheque::Rfc7895 {
            revision: "2016-06-21".to_owned(),
            module_set_id: "m-042".to_owned(),
        })
    );
}

// exigence: RFC7950-5.6.4-MUST-2, RFC7950-5.6.4-MUST-3, RFC7950-5.6.4-MUST-4
#[test]
fn b13_identifiant_rfc8525() {
    let id = IdentifiantBibliotheque::depuis_capacites(&lignes("hello-yl11.txt")).attendu();
    assert_eq!(
        id,
        Some(IdentifiantBibliotheque::Rfc8525 {
            revision: "2019-01-04".to_owned(),
            content_id: "c-001".to_owned(),
        })
    );
}

// exigence: RFC7950-5.6.4-MUST-2
#[test]
fn b13_sans_capacite_yang_library() {
    let id =
        IdentifiantBibliotheque::depuis_capacites(&texte(&["urn:ietf:params:netconf:base:1.1"]))
            .attendu();
    assert_eq!(id, None);
}

// exigence: RFC7950-5.6.4-MUST-2
#[test]
fn b13_rfc8525_prioritaire_quand_les_deux_sont_annoncees() {
    let mut caps = lignes("hello-capacites.txt");
    caps.extend(lignes("hello-yl11.txt"));
    let id = IdentifiantBibliotheque::depuis_capacites(&caps).attendu();
    assert_eq!(
        id,
        Some(IdentifiantBibliotheque::Rfc8525 {
            revision: "2019-01-04".to_owned(),
            content_id: "c-001".to_owned(),
        })
    );
}

// exigence: RFC7950-5.6.4-MUST-2
#[test]
fn b13_version_inconnue_ignoree() {
    let id = IdentifiantBibliotheque::depuis_capacites(&texte(&[
        "urn:ietf:params:netconf:capability:yang-library:2.0?revision=2030-01-01&content-id=x",
    ]))
    .attendu();
    assert_eq!(id, None);
}

// exigence: RFC7950-5.6.4-MUST-3, RFC7950-5.6.4-MUST-4
#[test]
fn b14_identifiant_incomplet() {
    let e = echec(IdentifiantBibliotheque::depuis_capacites(&lignes(
        "hello-yl-incomplet.txt",
    )));
    let raison = raison_invalide(e);
    assert!(raison.contains("module-set-id"), "{raison}");
}

// exigence: RFC7950-5.6.4-MUST-3
#[test]
fn b14_revision_obligatoire() {
    let e = echec(IdentifiantBibliotheque::depuis_capacites(&texte(&[
        "urn:ietf:params:netconf:capability:yang-library:1.0?module-set-id=m-1",
    ])));
    let raison = raison_invalide(e);
    assert!(raison.contains("revision"), "{raison}");
}

// exigence: RFC7950-5.6.4-MUST-4
#[test]
fn b14_content_id_obligatoire_en_1_1() {
    let e = echec(IdentifiantBibliotheque::depuis_capacites(&texte(&[
        "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04",
    ])));
    let raison = raison_invalide(e);
    assert!(raison.contains("content-id"), "{raison}");
}

// exigence: RFC7950-5.6.4-MUST-4
#[test]
fn b14_parametre_vide_refuse() {
    let e = echec(IdentifiantBibliotheque::depuis_capacites(&texte(&[
        "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=",
    ])));
    let raison = raison_invalide(e);
    assert!(raison.contains("module-set-id"), "{raison}");
}

// ---------------------------------------------------------------------------------------------
// B15, B16 : opérations sur les jeux
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b15_completer_avec_union_triee() {
    let mut jeu = jeu_simple();
    let caps = JeuDeModules::depuis_capacites(&lignes("hello-capacites.txt")).attendu();
    jeu.completer_avec(&caps).attendu();

    assert_eq!(
        noms(&jeu),
        [
            "ex-biblio",
            "ex-biblio-dev",
            "ex-biblio-types",
            "ex-biblio-v10"
        ]
    );
    // Même module à la même révision : une seule entrée, `Implemente` l'emporte.
    let types = jeu
        .entrees()
        .iter()
        .find(|e| e.nom == "ex-biblio-types")
        .attendu();
    assert_eq!(types.conformite, Conformite::Implemente);
    assert_eq!(types.revision.as_deref(), Some("2024-01-01"));
    // Les entrées propres au premier jeu sont inchangées.
    assert_eq!(jeu.entrees()[0], entrees_attendues_simple()[0]);
    // Ce que l'équipement a annoncé est conservé.
    assert_eq!(jeu.identifiant_contenu(), Some("c-001"));
    assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc8525));
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b15_completer_avec_revisions_implementees_en_conflit() {
    let mut jeu = jeu_simple();
    let avant = jeu.clone();
    let autre = JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
        "ex-biblio",
        Some("2024-05-01"),
        Conformite::Implemente,
    )])
    .attendu();
    let e = echec(jeu.completer_avec(&autre));
    match e {
        ErreurYang::RevisionEnConflit { nom, revisions } => {
            assert_eq!(nom, "ex-biblio");
            assert_eq!(revisions, texte(&["2024-04-01", "2024-05-01"]));
        }
        autre => panic!("RevisionEnConflit attendue, obtenu {autre:?}"),
    }
    assert_eq!(jeu, avant, "en cas d'erreur le jeu reste inchangé");
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b15_completer_avec_revision_importee_gardee_a_cote() {
    let mut jeu = jeu_simple();
    let autre = JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
        "ex-biblio",
        Some("2024-05-01"),
        Conformite::ImportSeulement,
    )])
    .attendu();
    jeu.completer_avec(&autre).attendu();
    let revisions: Vec<(&str, Option<&str>)> = jeu
        .entrees()
        .iter()
        .map(|e| (e.nom.as_str(), e.revision.as_deref()))
        .collect();
    assert_eq!(
        revisions,
        [
            ("ex-biblio", Some("2024-04-01")),
            ("ex-biblio", Some("2024-05-01")),
            ("ex-biblio-dev", Some("2024-04-02")),
            ("ex-biblio-types", Some("2024-01-01")),
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b15_completer_avec_reunit_les_listes() {
    let mut a = EntreeModule::nouvelle("ex-m", Some("2024-01-01"), Conformite::Implemente);
    a.fonctionnalites = texte(&["x", "y"]);
    a.deviations = texte(&["d1"]);
    let mut b = EntreeModule::nouvelle("ex-m", Some("2024-01-01"), Conformite::Implemente);
    b.fonctionnalites = texte(&["y", "z"]);
    b.deviations = texte(&["d2"]);
    let mut jeu = JeuDeModules::depuis_entrees(vec![a]).attendu();
    jeu.completer_avec(&JeuDeModules::depuis_entrees(vec![b]).attendu())
        .attendu();
    assert_eq!(jeu.entrees().len(), 1);
    assert_eq!(jeu.entrees()[0].fonctionnalites, texte(&["x", "y", "z"]));
    assert_eq!(jeu.entrees()[0].deviations, texte(&["d1", "d2"]));
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_retenir() {
    let mut jeu = jeu_simple();
    jeu.retenir(|e| !e.nom.ends_with("-dev"));
    assert_eq!(noms(&jeu), ["ex-biblio", "ex-biblio-types"]);
    assert_eq!(jeu.entrees()[0], entrees_attendues_simple()[0]);
    assert_eq!(jeu.entrees()[1], entrees_attendues_simple()[2]);
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_retenir_tout_et_rien() {
    let mut tout = jeu_simple();
    tout.retenir(|_| true);
    assert_eq!(tout.entrees(), entrees_attendues_simple().as_slice());
    let mut rien = jeu_simple();
    rien.retenir(|_| false);
    assert!(rien.entrees().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_depuis_entrees_trie_et_normalise() {
    let mut a = EntreeModule::nouvelle("zz", Some("2024-01-01"), Conformite::Implemente);
    a.fonctionnalites = texte(&["b", "a", "b"]);
    let b = EntreeModule::nouvelle("aa", Some("2024-03-03"), Conformite::ImportSeulement);
    let c = EntreeModule::nouvelle("aa", None, Conformite::ImportSeulement);
    let jeu = JeuDeModules::depuis_entrees(vec![a, b, c]).attendu();
    let ordre: Vec<(&str, Option<&str>)> = jeu
        .entrees()
        .iter()
        .map(|e| (e.nom.as_str(), e.revision.as_deref()))
        .collect();
    assert_eq!(
        ordre,
        [
            ("aa", None),
            ("aa", Some("2024-03-03")),
            ("zz", Some("2024-01-01"))
        ]
    );
    assert_eq!(jeu.entrees()[2].fonctionnalites, texte(&["a", "b"]));
    assert_eq!(jeu.identifiant_contenu(), None);
    assert_eq!(jeu.format_source(), None);
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b16_depuis_entrees_refuse_deux_revisions_implementees() {
    let e = echec(JeuDeModules::depuis_entrees(vec![
        EntreeModule::nouvelle("m", Some("2024-01-01"), Conformite::Implemente),
        EntreeModule::nouvelle("m", Some("2024-02-02"), Conformite::Implemente),
    ]));
    match e {
        ErreurYang::RevisionEnConflit { nom, revisions } => {
            assert_eq!(nom, "m");
            assert_eq!(revisions, texte(&["2024-01-01", "2024-02-02"]));
        }
        autre => panic!("RevisionEnConflit attendue, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_depuis_entrees_refuse_les_invariants_violes() {
    let mut importe_avec_option =
        EntreeModule::nouvelle("m", Some("2024-01-01"), Conformite::ImportSeulement);
    importe_avec_option.fonctionnalites = texte(&["f"]);
    let mut importe_avec_deviation =
        EntreeModule::nouvelle("m", Some("2024-01-01"), Conformite::ImportSeulement);
    importe_avec_deviation.deviations = texte(&["d"]);
    for entrees in [
        vec![importe_avec_option],
        vec![importe_avec_deviation],
        vec![
            EntreeModule::nouvelle("m", Some("2024-01-01"), Conformite::Implemente),
            EntreeModule::nouvelle("m", Some("2024-01-01"), Conformite::Implemente),
        ],
        vec![EntreeModule::nouvelle("", None, Conformite::Implemente)],
    ] {
        let e = echec(JeuDeModules::depuis_entrees(entrees.clone()));
        assert!(
            matches!(e, ErreurYang::BibliothequeInvalide { .. }),
            "{entrees:?} : {e:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// B17 à B20 : construction d'un contexte depuis un jeu
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b17_compiler_depuis_jeu_fonctionnalites_et_deviations() {
    let ctx = compiler(&jeu_simple());
    // Fonctionnalité activée par le jeu : le nœud existe.
    assert!(existe(&ctx, "/ex-biblio:racine/noeud-a"));
    // Fonctionnalité non activée : le nœud n'existe pas.
    let e = echec(ctx.noeud("/ex-biblio:racine/noeud-b").map(|_| ()));
    assert!(matches!(e, ErreurYang::NoeudIntrouvable { .. }), "{e:?}");
    // Déviation `not-supported` appliquée : le nœud n'existe pas.
    let e = echec(ctx.noeud("/ex-biblio:racine/supprime").map(|_| ()));
    assert!(matches!(e, ErreurYang::NoeudIntrouvable { .. }), "{e:?}");
    // Un nœud sans condition ni déviation existe, ainsi que celui du sous-module.
    assert!(existe(&ctx, "/ex-biblio:racine/toujours"));
    assert!(existe(&ctx, "/ex-biblio:racine-sous/valeur-sous"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_modules_du_contexte() {
    let ctx = compiler(&jeu_simple());
    let types = ctx.module("ex-biblio-types").attendu();
    assert!(!types.implemente);
    let principal = ctx.module("ex-biblio").attendu();
    assert!(principal.implemente);
    assert_eq!(principal.revision.as_deref(), Some("2024-04-01"));
    assert_eq!(principal.fonctionnalites_actives, texte(&["option-a"]));
    assert_eq!(principal.deviations, texte(&["ex-biblio-dev"]));
    assert_eq!(
        principal.sous_modules,
        vec![("ex-biblio-sous".to_owned(), Some("2024-04-01".to_owned()))]
    );
    let dev = ctx.module("ex-biblio-dev").attendu();
    assert!(dev.implemente);
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_aucune_fonctionnalite_devinee() {
    let mut entree = jeu_simple().entrees()[0].clone();
    entree.fonctionnalites.clear();
    let mut entrees = jeu_simple().entrees().to_vec();
    entrees[0] = entree;
    let jeu = JeuDeModules::depuis_entrees(entrees).attendu();
    let ctx = compiler(&jeu);
    assert!(!existe(&ctx, "/ex-biblio:racine/noeud-a"));
    assert!(!existe(&ctx, "/ex-biblio:racine/noeud-b"));
    assert!(existe(&ctx, "/ex-biblio:racine/toujours"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_modules_yang_1_0_et_fonctionnalites() {
    let mut v10 =
        EntreeModule::nouvelle("ex-biblio-v10", Some("2023-05-05"), Conformite::Implemente);
    v10.fonctionnalites = texte(&["f1"]);
    let jeu = JeuDeModules::depuis_entrees(vec![v10]).attendu();
    let ctx = compiler(&jeu);
    assert!(existe(&ctx, "/ex-biblio-v10:racine-v10/toujours-v10"));
    assert!(existe(&ctx, "/ex-biblio-v10:racine-v10/par-f1"));
    assert!(!existe(&ctx, "/ex-biblio-v10:racine-v10/par-f2"));
}

// exigence: BRIEF-TEST-3, RFC7895-2.2-MUST-1
#[test]
fn b17_deviation_citee_mais_absente_du_jeu() {
    let caps = JeuDeModules::depuis_capacites(&lignes("hello-capacites.txt")).attendu();
    let e = echec(ConstructeurContexte::depuis_jeu(&caps, &repertoire()));
    let raison = raison_invalide(e);
    assert!(raison.contains("ex-biblio-dev"), "{raison}");
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_jeu_multi_operational_compile_avec_le_module_d_etat() {
    let jeu = jeu_depuis("yl-8525-multi.xml", OPERATIONAL).attendu();
    let ctx = compiler(&jeu);
    assert!(existe(&ctx, "/ex-biblio-etat:etat/compteur"));
    assert!(existe(&ctx, "/ex-biblio:racine/noeud-a"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b18_module_introuvable() {
    let jeu = JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
        "ex-absent",
        Some("2024-01-01"),
        Conformite::Implemente,
    )])
    .attendu();
    let e = echec(ConstructeurContexte::depuis_jeu(&jeu, &repertoire()));
    assert_eq!(
        e,
        ErreurYang::ModuleIntrouvable {
            nom: "ex-absent".to_owned(),
            revision: Some("2024-01-01".to_owned()),
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b18_revision_absente_du_repertoire() {
    let jeu = JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
        "ex-biblio-types",
        Some("2030-01-01"),
        Conformite::ImportSeulement,
    )])
    .attendu();
    let e = echec(ConstructeurContexte::depuis_jeu(&jeu, &repertoire()));
    assert_eq!(
        e,
        ErreurYang::ModuleIntrouvable {
            nom: "ex-biblio-types".to_owned(),
            revision: Some("2030-01-01".to_owned()),
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_repertoire_sans_revision_dans_le_nom() {
    let (texte_module, format) = repertoire()
        .texte_module("ex-biblio-v10", Some("2023-05-05"))
        .attendu()
        .attendu();
    assert_eq!(format, FormatSource::Yang);
    assert!(texte_module.contains("module ex-biblio-v10"));
    assert!(texte_module.contains("revision 2023-05-05"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_repertoire_mauvaise_revision_sans_revision_dans_le_nom() {
    let r = repertoire()
        .texte_module("ex-biblio-v10", Some("2023-05-06"))
        .attendu();
    assert_eq!(r, None);
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_repertoire_revision_dans_le_nom_et_plus_recente() {
    let (t, f) = repertoire()
        .texte_module("ex-biblio", Some("2024-04-01"))
        .attendu()
        .attendu();
    assert_eq!(f, FormatSource::Yang);
    assert!(t.contains("module ex-biblio {"));
    let (t2, _) = repertoire()
        .texte_module("ex-biblio", None)
        .attendu()
        .attendu();
    assert_eq!(t, t2);
    let (t3, _) = repertoire()
        .texte_module("ex-biblio-v10", None)
        .attendu()
        .attendu();
    assert!(t3.contains("module ex-biblio-v10"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_repertoire_refuse_les_noms_dangereux() {
    for (nom, revision) in [
        ("../ex-biblio", Some("2024-04-01")),
        ("ex-biblio/../ex-biblio", None),
        ("", None),
        ("ex biblio", None),
        ("ex-biblio", Some("2024-4-1")),
        ("ex-biblio", Some("../x")),
    ] {
        let r = repertoire().texte_module(nom, revision).attendu();
        assert_eq!(r, None, "{nom:?} {revision:?}");
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_repertoire_module_absent() {
    let r = repertoire().texte_module("ex-absent", None).attendu();
    assert_eq!(r, None);
}

/// Source en mémoire qui compte les appels.
struct SourceComptee {
    table: HashMap<String, String>,
    appels: Mutex<Vec<(String, Option<String>)>>,
}

impl SourceComptee {
    fn nouvelle() -> SourceComptee {
        let mut table = HashMap::new();
        for entree in fs::read_dir(dossier_modules()).attendu() {
            let chemin = entree.attendu().path();
            let fichier = chemin.file_name().attendu().to_string_lossy().into_owned();
            let nom = fichier
                .split(['@', '.'])
                .next()
                .unwrap_or_default()
                .to_owned();
            table.insert(nom, fs::read_to_string(&chemin).attendu());
        }
        SourceComptee {
            table,
            appels: Mutex::new(Vec::new()),
        }
    }

    fn appels(&self) -> Vec<(String, Option<String>)> {
        self.appels.lock().attendu().clone()
    }
}

impl SourceModules for SourceComptee {
    fn texte_module(
        &self,
        nom: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, ErreurYang> {
        self.appels
            .lock()
            .attendu()
            .push((nom.to_owned(), revision.map(str::to_owned)));
        Ok(self.table.get(nom).map(|t| (t.clone(), FormatSource::Yang)))
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b20_source_personnalisee_une_demande_par_module() {
    let jeu = jeu_simple();
    let source = SourceComptee::nouvelle();
    let constructeur = ConstructeurContexte::depuis_jeu(&jeu, &source).attendu();
    let appels = source.appels();

    for e in jeu.entrees() {
        let demandes = appels
            .iter()
            .filter(|(n, r)| n == &e.nom && r == &e.revision)
            .count();
        assert_eq!(
            demandes, 1,
            "{} doit être demandé exactement une fois",
            e.nom
        );
    }
    // Chaque nom n'est demandé qu'une fois, sous-module compris.
    let mut par_nom: HashMap<&str, usize> = HashMap::new();
    for (n, _) in &appels {
        *par_nom.entry(n.as_str()).or_default() += 1;
    }
    for (nom, n) in &par_nom {
        assert!(*n <= 1, "{nom} demandé {n} fois");
    }
    for nom in par_nom.keys() {
        assert!(
            [
                "ex-biblio",
                "ex-biblio-dev",
                "ex-biblio-types",
                "ex-biblio-sous"
            ]
            .contains(nom),
            "demande inattendue : {nom}"
        );
    }
    // Le résultat est utilisable.
    let ctx = constructeur.compiler().attendu();
    assert!(existe(&ctx, "/ex-biblio:racine/noeud-a"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b20_source_sans_module_donne_module_introuvable() {
    let jeu = jeu_simple();
    let mut source = SourceComptee::nouvelle();
    source.table.remove("ex-biblio-types");
    let e = echec(ConstructeurContexte::depuis_jeu(&jeu, &source));
    assert_eq!(
        e,
        ErreurYang::ModuleIntrouvable {
            nom: "ex-biblio-types".to_owned(),
            revision: Some("2024-01-01".to_owned()),
        }
    );
}

// ---------------------------------------------------------------------------------------------
// B21 à B24 : génération de la YANG library et empreinte
// ---------------------------------------------------------------------------------------------

// exigence: RFC8525-3-MUST-1
#[test]
fn b21_bibliotheque_aller_retour() {
    let ctx = compiler(&jeu_simple());
    let xml = ctx.bibliotheque_xml();
    let relu = JeuDeModules::depuis_bibliotheque_xml(xml.as_bytes(), RUNNING).attendu();
    assert_eq!(relu, ctx.bibliotheque());
    assert_eq!(
        relu.identifiant_contenu(),
        Some(ctx.empreinte().to_string().as_str())
    );
    assert_eq!(relu.format_source(), Some(FormatBibliotheque::Rfc8525));
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b21_forme_du_document() {
    let ctx = compiler(&jeu_simple());
    let xml = ctx.bibliotheque_xml();
    assert!(
        xml.starts_with("<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">"),
        "{xml}"
    );
    assert!(xml.ends_with("</yang-library>"), "{xml}");
    assert!(
        xml.contains(&format!("<content-id>{}</content-id>", ctx.empreinte())),
        "{xml}"
    );
    assert_eq!(xml, ctx.bibliotheque_xml(), "sortie déterministe");
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b21_bibliotheque_du_contexte() {
    let ctx = compiler(&jeu_simple());
    let jeu = ctx.bibliotheque();
    assert_eq!(
        noms(&jeu),
        ["ex-biblio", "ex-biblio-dev", "ex-biblio-types"]
    );
    let principal = &jeu.entrees()[0];
    assert_eq!(principal.conformite, Conformite::Implemente);
    assert_eq!(principal.fonctionnalites, texte(&["option-a"]));
    assert_eq!(principal.deviations, texte(&["ex-biblio-dev"]));
    assert_eq!(principal.espace_de_noms.as_deref(), Some("urn:ex:biblio"));
    assert_eq!(
        principal.sous_modules,
        vec![("ex-biblio-sous".to_owned(), Some("2024-04-01".to_owned()))]
    );
    assert_eq!(jeu.entrees()[2].conformite, Conformite::ImportSeulement);
    assert_eq!(
        jeu.identifiant_contenu(),
        Some(ctx.empreinte().to_string().as_str())
    );
    assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc8525));
}

/// Jeu de B01 avec la fonctionnalité `option-b` en plus sur `ex-biblio`.
fn jeu_avec_option_b() -> JeuDeModules {
    let mut entrees = jeu_simple().entrees().to_vec();
    entrees[0].fonctionnalites.push("option-b".to_owned());
    JeuDeModules::depuis_entrees(entrees).attendu()
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b22_content_id_change_quand_le_contenu_change() {
    let ctx_a = compiler(&jeu_simple());
    let ctx_b = compiler(&jeu_avec_option_b());
    assert!(existe(&ctx_b, "/ex-biblio:racine/noeud-b"));
    assert_ne!(ctx_a.empreinte(), ctx_b.empreinte());

    let id_a = ctx_a
        .bibliotheque()
        .identifiant_contenu()
        .map(str::to_owned);
    let id_b = ctx_b
        .bibliotheque()
        .identifiant_contenu()
        .map(str::to_owned);
    assert!(id_a.is_some());
    assert!(id_b.is_some());
    assert_ne!(id_a, id_b);

    let relu_a =
        JeuDeModules::depuis_bibliotheque_xml(ctx_a.bibliotheque_xml().as_bytes(), RUNNING)
            .attendu();
    let relu_b =
        JeuDeModules::depuis_bibliotheque_xml(ctx_b.bibliotheque_xml().as_bytes(), RUNNING)
            .attendu();
    assert_ne!(relu_a.identifiant_contenu(), relu_b.identifiant_contenu());
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b22_content_id_identique_pour_un_contexte_recompile() {
    let ctx_1 = compiler(&jeu_avec_option_b());
    let ctx_2 = compiler(&jeu_avec_option_b());
    assert_eq!(ctx_1.empreinte(), ctx_2.empreinte());
    assert_eq!(
        ctx_1.bibliotheque().identifiant_contenu(),
        ctx_2.bibliotheque().identifiant_contenu()
    );
    assert_eq!(ctx_1.bibliotheque_xml(), ctx_2.bibliotheque_xml());
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b22_content_id_change_avec_une_deviation_en_moins() {
    // Jeu fermé `ex-biblio` + `ex-biblio-types` : la déviation et son module sont retirés
    // ensemble (un module `Implemente` du jeu s'appliquerait même sans être cité).
    let mut entrees = jeu_simple().entrees().to_vec();
    entrees[0].deviations.clear();
    entrees.retain(|e| e.nom != "ex-biblio-dev");
    let sans_deviation = JeuDeModules::depuis_entrees(entrees).attendu();
    assert_eq!(noms(&sans_deviation), ["ex-biblio", "ex-biblio-types"]);
    let ctx_sans = compiler(&sans_deviation);
    let ctx_avec = compiler(&jeu_simple());
    assert!(existe(&ctx_sans, "/ex-biblio:racine/supprime"));
    assert!(!existe(&ctx_avec, "/ex-biblio:racine/supprime"));
    assert_ne!(ctx_sans.empreinte(), ctx_avec.empreinte());
    assert_ne!(
        ctx_sans.bibliotheque().identifiant_contenu(),
        ctx_avec.bibliotheque().identifiant_contenu()
    );
    assert_eq!(sans_deviation.empreinte(), ctx_sans.empreinte());
}

// exigence: BRIEF-TEST-3
#[test]
fn b23_ordre_indifferent() {
    let reference = jeu_simple();
    let permutations_modules = [[0, 1, 2], [2, 1, 0], [1, 2, 0]];
    let permutations_blocs = [[0, 1, 2, 3], [3, 2, 1, 0], [2, 3, 1, 0]];
    for ordre_modules in permutations_modules {
        for ordre_blocs in permutations_blocs {
            let doc = document_ordonne(ordre_modules, ordre_blocs);
            let jeu = JeuDeModules::depuis_bibliotheque_xml(doc.as_bytes(), RUNNING).attendu();
            assert_eq!(jeu, reference, "{ordre_modules:?} {ordre_blocs:?}");
        }
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b24_empreinte_jeu_egale_empreinte_contexte() {
    let jeu = jeu_simple();
    let ctx = compiler(&jeu);
    assert_eq!(jeu.empreinte(), ctx.empreinte());
}

// exigence: BRIEF-TEST-3
#[test]
fn b24_empreinte_depend_des_fonctionnalites_et_des_deviations() {
    let base = jeu_simple();
    let avec_b = jeu_avec_option_b();
    assert_ne!(base.empreinte(), avec_b.empreinte());

    let mut entrees = base.entrees().to_vec();
    entrees[0].deviations.clear();
    let sans_deviation = JeuDeModules::depuis_entrees(entrees).attendu();
    assert_ne!(base.empreinte(), sans_deviation.empreinte());

    let mut entrees = base.entrees().to_vec();
    entrees[2].conformite = Conformite::Implemente;
    let types_implemente = JeuDeModules::depuis_entrees(entrees).attendu();
    assert_ne!(base.empreinte(), types_implemente.empreinte());

    let mut entrees = base.entrees().to_vec();
    entrees[1].revision = Some("2024-04-03".to_owned());
    let autre_revision = JeuDeModules::depuis_entrees(entrees).attendu();
    assert_ne!(base.empreinte(), autre_revision.empreinte());
}

// exigence: BRIEF-TEST-3
#[test]
fn b24_empreinte_ne_depend_pas_de_la_source_du_jeu() {
    // Le même contenu lu en RFC 8525 et en RFC 7895 a la même empreinte.
    let a = jeu_depuis("yl-8525-simple.xml", RUNNING).attendu();
    let b = jeu_depuis("yl-7895-simple.xml", RUNNING).attendu();
    assert_eq!(a.empreinte(), b.empreinte());
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-3
    #[test]
    fn b23_depuis_entrees_ordre_indifferent(
        entrees in Just(entrees_attendues_simple()).prop_shuffle()
    ) {
        let jeu = JeuDeModules::depuis_entrees(entrees).attendu();
        let attendu = entrees_attendues_simple();
        prop_assert_eq!(jeu.entrees(), attendu.as_slice());
        prop_assert_eq!(jeu.empreinte(), jeu_simple().empreinte());
    }
}

// ---------------------------------------------------------------------------------------------
// Alignement sur le contrat corrigé (WP101, 63a1d8e) : jeu fermé, révision absente, API ajoutées
// ---------------------------------------------------------------------------------------------

/// Jeu de B01 réduit à `ex-biblio` : il importe `ex-biblio-types`, absent du jeu, donc **pas fermé**.
fn jeu_non_ferme() -> JeuDeModules {
    let mut entree = jeu_simple().entrees()[0].clone();
    entree.deviations.clear();
    JeuDeModules::depuis_entrees(vec![entree]).attendu()
}

/// Jeu avec un module importé sans révision (`ex-biblio-nu` n'a pas d'énoncé `revision`).
fn jeu_import_sans_revision() -> JeuDeModules {
    let mut nu = EntreeModule::nouvelle("ex-biblio-nu", None, Conformite::ImportSeulement);
    nu.espace_de_noms = Some("urn:ex:biblio-nu".to_owned());
    let mut uses =
        EntreeModule::nouvelle("ex-biblio-uses", Some("2024-06-01"), Conformite::Implemente);
    uses.espace_de_noms = Some("urn:ex:biblio-uses".to_owned());
    JeuDeModules::depuis_entrees(vec![uses, nu]).attendu()
}

// exigence: BRIEF-TEST-3
#[test]
fn b25_bibliotheque_du_contexte_a_toujours_l_empreinte_du_contexte() {
    for jeu in [jeu_simple(), jeu_non_ferme(), jeu_avec_option_b()] {
        let ctx = compiler(&jeu);
        assert_eq!(ctx.bibliotheque().empreinte(), ctx.empreinte());
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b25_jeu_non_ferme_a_une_autre_empreinte_que_son_contexte() {
    let jeu = jeu_non_ferme();
    let ctx = compiler(&jeu);
    // `ex-biblio-types` vient de la fermeture de la source, hors jeu : le contexte le liste.
    assert!(ctx.module("ex-biblio-types").is_some());
    assert_ne!(jeu.empreinte(), ctx.empreinte());
    assert_eq!(ctx.bibliotheque().empreinte(), ctx.empreinte());
}

// exigence: BRIEF-TEST-3
#[test]
fn b25_jeu_ferme_a_l_empreinte_de_son_contexte() {
    for jeu in [jeu_simple(), jeu_avec_option_b()] {
        let ctx = compiler(&jeu);
        assert_eq!(jeu.empreinte(), ctx.empreinte());
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_import_sans_revision_ecrit_une_revision_vide() {
    let jeu = jeu_import_sans_revision();
    let ctx = compiler(&jeu);
    let xml = ctx.bibliotheque_xml();
    let position = xml.find("<name>ex-biblio-nu</name>").attendu();
    let debut = xml[..position].rfind("<import-only-module>").attendu();
    let fin = position + xml[position..].find("</import-only-module>").attendu();
    assert!(
        xml[debut..fin].contains("<revision/>"),
        "révision vide attendue pour l'import-only-module : {xml}"
    );
    let relu = JeuDeModules::depuis_bibliotheque_xml(xml.as_bytes(), RUNNING).attendu();
    assert_eq!(relu, ctx.bibliotheque());
    let nu = relu
        .entrees()
        .iter()
        .find(|e| e.nom == "ex-biblio-nu")
        .attendu();
    assert_eq!(nu.revision, None);
    assert_eq!(nu.conformite, Conformite::ImportSeulement);
    let uses = relu
        .entrees()
        .iter()
        .find(|e| e.nom == "ex-biblio-uses")
        .attendu();
    assert_eq!(uses.revision.as_deref(), Some("2024-06-01"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_jeu_ferme_avec_import_sans_revision() {
    let jeu = jeu_import_sans_revision();
    let ctx = compiler(&jeu);
    assert!(existe(&ctx, "/ex-biblio-uses:racine-uses/valeur"));
    assert!(!ctx.module("ex-biblio-nu").attendu().implemente);
    assert_eq!(jeu.empreinte(), ctx.empreinte());
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_revision_vide_normalisee_en_absente() {
    let jeu = JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
        "ex-m",
        Some(""),
        Conformite::ImportSeulement,
    )])
    .attendu();
    assert_eq!(jeu.entrees()[0].revision, None);
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_identifiants_invalides_refuses() {
    for (nom, revision) in [
        ("ex m", Some("2024-01-01")),
        ("1ex", Some("2024-01-01")),
        ("ex-m", Some("2024-13-45x")),
        ("ex-m", Some("24-01-01")),
    ] {
        let e = echec(JeuDeModules::depuis_entrees(vec![EntreeModule::nouvelle(
            nom,
            revision,
            Conformite::Implemente,
        )]));
        assert!(
            matches!(e, ErreurYang::BibliothequeInvalide { .. }),
            "{nom:?} {revision:?} : {e:?}"
        );
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b27_definir_fonctionnalites_conserve_identifiant_et_format() {
    let mut jeu = jeu_simple();
    jeu.definir_fonctionnalites("ex-biblio", None, &["option-b", "option-a", "option-b"])
        .attendu();
    assert_eq!(
        jeu.entrees()[0].fonctionnalites,
        texte(&["option-a", "option-b"])
    );
    assert_eq!(jeu.entrees()[1], entrees_attendues_simple()[1]);
    assert_eq!(jeu.entrees()[2], entrees_attendues_simple()[2]);
    assert_eq!(jeu.identifiant_contenu(), Some("c-001"));
    assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc8525));
}

// exigence: BRIEF-TEST-3
#[test]
fn b27_definir_fonctionnalites_agit_sur_la_compilation() {
    let mut jeu = jeu_simple();
    jeu.definir_fonctionnalites("ex-biblio", Some("2024-04-01"), &["option-b"])
        .attendu();
    let ctx = compiler(&jeu);
    assert!(!existe(&ctx, "/ex-biblio:racine/noeud-a"));
    assert!(existe(&ctx, "/ex-biblio:racine/noeud-b"));
    jeu.definir_fonctionnalites("ex-biblio", None, &[])
        .attendu();
    assert!(jeu.entrees()[0].fonctionnalites.is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn b27_definir_fonctionnalites_erreurs_laissent_le_jeu_inchange() {
    let mut jeu = jeu_simple();
    let avant = jeu.clone();

    let e = echec(jeu.definir_fonctionnalites("ex-absent", None, &["x"]));
    assert_eq!(
        e,
        ErreurYang::ModuleIntrouvable {
            nom: "ex-absent".to_owned(),
            revision: None,
        }
    );
    let e = echec(jeu.definir_fonctionnalites("ex-biblio", Some("2000-01-01"), &["x"]));
    assert_eq!(
        e,
        ErreurYang::ModuleIntrouvable {
            nom: "ex-biblio".to_owned(),
            revision: Some("2000-01-01".to_owned()),
        }
    );
    // Entrée `ImportSeulement` : liste non vide refusée.
    let e = echec(jeu.definir_fonctionnalites("ex-biblio-types", None, &["x"]));
    assert!(
        matches!(e, ErreurYang::BibliothequeInvalide { .. }),
        "{e:?}"
    );
    // Nom de fonctionnalité invalide.
    let e = echec(jeu.definir_fonctionnalites("ex-biblio", None, &["pas valide"]));
    assert!(
        matches!(e, ErreurYang::BibliothequeInvalide { .. }),
        "{e:?}"
    );
    assert_eq!(jeu, avant);
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b27_definir_fonctionnalites_revision_absente_designe_l_implementee() {
    let mut jeu = JeuDeModules::depuis_entrees(vec![
        EntreeModule::nouvelle("ex-m", Some("2024-01-01"), Conformite::ImportSeulement),
        EntreeModule::nouvelle("ex-m", Some("2024-02-02"), Conformite::Implemente),
    ])
    .attendu();
    jeu.definir_fonctionnalites("ex-m", None, &["f"]).attendu();
    assert!(jeu.entrees()[0].fonctionnalites.is_empty());
    assert_eq!(jeu.entrees()[1].fonctionnalites, texte(&["f"]));

    // Deux candidates et aucune implémentée : ambigu.
    let mut ambigu = JeuDeModules::depuis_entrees(vec![
        EntreeModule::nouvelle("ex-m", Some("2024-01-01"), Conformite::ImportSeulement),
        EntreeModule::nouvelle("ex-m", Some("2024-02-02"), Conformite::ImportSeulement),
    ])
    .attendu();
    let avant = ambigu.clone();
    let e = echec(ambigu.definir_fonctionnalites("ex-m", None, &[]));
    assert!(
        matches!(e, ErreurYang::BibliothequeInvalide { .. }),
        "{e:?}"
    );
    assert_eq!(ambigu, avant);
}

// exigence: BRIEF-TEST-3
#[test]
fn b28_modules_par_reference() {
    let ctx = compiler(&jeu_simple());
    assert_eq!(ctx.modules_ref(), ctx.modules().as_slice());
    assert_eq!(ctx.modules_ref().len(), 3);
    for m in ctx.modules_ref() {
        assert_eq!(ctx.module_ref(&m.nom), Some(m));
        assert_eq!(ctx.module(&m.nom).as_ref(), Some(m));
    }
    assert_eq!(ctx.module_ref("ex-absent"), None);
}
