//! Tests d'acceptation (WP115T) : validation minimale (`valider`) et revalidation dans un nouveau
//! schéma (`revalider_dans`) de `nos_data::validation`.
//!
//! Les propriétés (L17, L18) sont dans `prop_validation.rs`. Les modules YANG sont inventés.
//!
//! Écarts à la spec WP115T, tranchés en faveur du contrat accepté (`contrats/nos-data/data.md` et
//! documentation de `validation.rs`) :
//! - le `chemin` d'une erreur « obligatoire manquant » est celui du nœud **sous lequel** la feuille
//!   devrait se trouver (son parent, conteneurs sans présence traversés), pas celui de la feuille ;
//!   le nom de la feuille est dans le genre ;
//! - `revalider_dans` ne lance les contrôles de `valider` que si la reconstruction est sans erreur :
//!   le rapport de L11 à L14 ne contient donc **pas** l'erreur de `proprietaire` (L15), et celui de
//!   L16 contient 4 erreurs, pas 5.
//!
//! Notation : `i(n)` est le chemin `/t-donnees:racine/interface[nom='n']`.

use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::{ErreurDonnees, GenreValidation, RapportValidation};
use nos_data::valeur::Valeur;
use nos_data::validation::{OptionsValidation, Portee, revalider_dans, valider};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const T_DONNEES: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  identity type-if; identity ethernet { base type-if; } identity boucle { base type-if; }
  typedef etat { type enumeration { enum active; enum inactive; } default active; }
  container racine {
    leaf nom-hote { type string { length "1..32"; } }
    leaf actif { type boolean; default true; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string { length "0..80"; } }
      leaf mtu { type uint16 { range "68..9216"; } default 1500; }
      leaf etat { type etat; }
      leaf genre { type identityref { base type-if; } }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
      leaf poids { type decimal64 { fraction-digits 2; } }
      leaf drapeaux { type bits { bit a { position 0; } bit b { position 1; } bit c { position 5; } } }
      leaf boucle-locale { type empty; }
      leaf cle-publique { type binary; }
      leaf-list groupes { type string; ordered-by user; }
      leaf-list etiquettes { type string; }
      container surveillance { presence "surveillance active";
        leaf seuil { type uint8; mandatory true; } leaf periode { type uint16; default 30; } }
      container compteurs { config false; leaf entrees { type uint64; } }
      choice mode { default acces;
        case acces { leaf vlan { type uint16; default 1; } }
        case tronc { leaf-list vlans { type uint16; } } }
    }
    list voisin { key "adresse vrf"; leaf vrf { type string; } leaf adresse { type string; } leaf poids { type uint8; } }
    list regle { key seq; ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } mandatory true; }
      leaf commentaire { type string; } }
    list port { key id; leaf id { type uint32; }
      leaf principal { type leafref { path "../../interface/nom"; } }
      leaf cible { type instance-identifier; } }
    leaf-list serveurs { type string; ordered-by user; default "ntp1"; default "ntp2"; }
    leaf-list ports-libres { type uint16; }
  }
}
"#;

const T_VALID: &str = r#"
module t-valid {
  yang-version 1.1; namespace "urn:nos:test:valid"; prefix tv;
  container systeme { leaf contact { type string; mandatory true; } leaf fuseau { type string; default "UTC"; } }
  container services { presence "services actifs";
    choice transport { mandatory true;
      case tcp { leaf port-tcp { type uint16; } }
      case udp { leaf port-udp { type uint16; } } } }
  container options {
    choice mode {
      case a { leaf a1 { type string; mandatory true; } leaf a2 { type string; } }
      case b { leaf b1 { type string; } } } }
}
"#;

/// `t-donnees` en révision 2 : même nom et même espace de noms, autre révision. `@OBLIG@` est remplacé
/// par `mandatory true;` ou par rien (variante qui permet une revalidation sans erreur).
const T_DONNEES_R2: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  revision 2026-06-01 { description "revision 2 de test"; }
  identity type-if; identity ethernet { base type-if; } identity boucle { base type-if; }
  typedef etat { type enumeration { enum active; } default active; }
  container racine {
    leaf nom-hote { type string { length "1..32"; } }
    leaf actif { type boolean; default true; }
    leaf proprietaire { type string; @OBLIG@ }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string { length "0..80"; } }
      leaf mtu { type uint16 { range "68..1500"; } default 1500; }
      leaf etat { type etat; }
      leaf genre { type identityref { base type-if; } }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
      leaf drapeaux { type bits { bit a { position 0; } bit b { position 1; } bit c { position 5; } } }
      leaf boucle-locale { type empty; }
      leaf cle-publique { type binary; }
      leaf-list groupes { type string; ordered-by user; }
      leaf-list etiquettes { type string; }
      container surveillance { presence "surveillance active";
        leaf seuil { type uint8; mandatory true; } leaf periode { type uint16; default 30; } }
      container compteurs { config false; leaf entrees { type uint64; } }
      choice mode { default acces;
        case acces { leaf vlan { type uint16; default 1; } }
        case tronc { leaf-list vlans { type uint16; } } }
    }
    list voisin { key "adresse vrf instance"; leaf vrf { type string; } leaf adresse { type string; }
      leaf instance { type string; } leaf poids { type uint8; } }
    list regle { key seq; ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } mandatory true; }
      leaf commentaire { type string; } }
    list port { key id; leaf id { type uint32; }
      leaf principal { type leafref { path "../../interface/nom"; } }
      leaf cible { type instance-identifier; } }
    leaf-list serveurs { type string; ordered-by user; default "ntp1"; default "ntp2"; }
    leaf-list ports-libres { type uint16; }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn construire(modules: &[&str]) -> Arc<ContexteYang> {
    let mut b = ConstructeurContexte::nouveau();
    for m in modules {
        b = reussi(
            b.ajouter_module_texte(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

/// Contexte V : `t-donnees` + `t-valid`.
fn ctx_v() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[T_DONNEES, T_VALID])))
}

/// `t-donnees` révision 1 seul.
fn ctx_r1() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[T_DONNEES])))
}

/// `t-donnees` révision 2, avec `proprietaire` obligatoire.
fn ctx_r2() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[&T_DONNEES_R2.replace("@OBLIG@", "mandatory true;")])))
}

/// `t-donnees` révision 2, `proprietaire` facultatif.
fn ctx_r2_facultatif() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[&T_DONNEES_R2.replace("@OBLIG@", "")])))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn i(nom: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{nom}']")
}

fn regle(seq: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{seq}']")
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&ch(chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&ch(chemin)), chemin);
}

/// Arbre vide dans V.
fn arbre_vide_v() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx_v())
}

/// Arbre minimal valide dans V : `systeme/contact` seul.
fn arbre_v() -> ArbreDonnees {
    let mut a = arbre_vide_v();
    txt(&mut a, "/t-valid:systeme/contact", "ops@example");
    a
}

fn arbre_r1() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx_r1())
}

fn valider_config(a: &ArbreDonnees) -> Result<(), RapportValidation> {
    valider(a, &OptionsValidation::default())
}

fn doit_etre_valide(a: &ArbreDonnees, quoi: &str) {
    if let Err(r) = valider_config(a) {
        panic!("{quoi} : validation refusée à tort : {r:?}");
    }
}

fn rapport_de<T>(r: Result<T, RapportValidation>, quoi: &str) -> RapportValidation {
    match r {
        Err(r) => r,
        Ok(_) => panic!("{quoi} : validation acceptée à tort"),
    }
}

/// Genre d'erreur attendu, sans les textes que le contrat laisse libres (`raison`, `message`).
#[derive(Debug, Clone, Copy)]
enum G {
    Obl(&'static str),
    Choix(&'static str),
    NonConfig,
    Inconnu,
    Valeur(&'static str),
    Cle(&'static str),
}

/// Forme comparable d'un genre : (discriminant et argument, `error-tag`, `error-app-tag`).
type Code = (String, &'static str, Option<&'static str>);

fn code_attendu(g: G) -> Code {
    match g {
        G::Obl(n) => (format!("obl:{n}"), "missing-element", None),
        G::Choix(n) => (format!("choix:{n}"), "data-missing", Some("missing-choice")),
        G::NonConfig => ("nonconfig".to_owned(), "bad-element", None),
        G::Inconnu => ("inconnu".to_owned(), "unknown-element", None),
        G::Valeur(v) => (format!("valeur:{v}"), "invalid-value", None),
        G::Cle(n) => (format!("cle:{n}"), "missing-element", None),
    }
}

fn code_obtenu(g: &GenreValidation) -> (String, Option<&'static str>) {
    let (code, app) = match g {
        GenreValidation::ObligatoireManquant { nom } => (format!("obl:{nom}"), None),
        GenreValidation::ChoixObligatoireManquant { nom } => {
            (format!("choix:{nom}"), Some("missing-choice"))
        }
        GenreValidation::NoeudNonConfig => ("nonconfig".to_owned(), None),
        GenreValidation::NoeudInconnu => ("inconnu".to_owned(), None),
        GenreValidation::ValeurInvalide { valeur, .. } => (format!("valeur:{valeur}"), None),
        GenreValidation::CleManquante { nom } => (format!("cle:{nom}"), None),
        // Variantes ajoutées en J2 (WP201) : jamais attendues par ces tests ; un code distinct fait échouer
        // la comparaison si l'une d'elles apparaît.
        // Inaccessible tant que les variantes J2 ne sont pas fusionnées ; autorisé pour ce seul bras.
        #[allow(unreachable_patterns)]
        autre => (format!("autre:{autre:?}"), None),
    };
    (code, app)
}

/// Vérifie que le rapport contient **exactement** `attendu` (chemin, genre, étiquettes), trié par
/// chemin, sans doublon, avec un message non vide. Les chemins attendus sont tous distincts.
fn verifier(r: &RapportValidation, attendu: Vec<(String, G)>, quoi: &str) {
    let mut attendu: Vec<(CheminDonnees, Code)> = attendu
        .into_iter()
        .map(|(c, g)| (ch(&c), code_attendu(g)))
        .collect();
    attendu.sort_by(|x, y| x.0.cmp(&y.0));

    let obtenu: Vec<(CheminDonnees, Code)> = r
        .erreurs
        .iter()
        .map(|e| {
            let (code, app) = code_obtenu(&e.genre);
            (
                e.chemin.clone(),
                (
                    code,
                    e.etiquette_netconf(),
                    e.etiquette_application().or(app),
                ),
            )
        })
        .collect();
    assert_eq!(obtenu, attendu, "{quoi} : erreurs du rapport");

    for e in &r.erreurs {
        assert!(
            !e.message.is_empty(),
            "{quoi} : message vide ({:?})",
            e.chemin
        );
    }
    for w in r.erreurs.windows(2) {
        assert!(
            w[0].chemin <= w[1].chemin,
            "{quoi} : rapport non trié par chemin : {:?} avant {:?}",
            w[0].chemin,
            w[1].chemin
        );
        assert!(w[0] < w[1], "{quoi} : rapport non trié ou doublon : {w:?}");
    }
}

// L01
// exigence: RFC7950-8.1-MUST-6, RFC7950-8.1-MUST-7
#[test]
fn l01_arbre_valide() {
    let mut a = arbre_v();
    txt(&mut a, "/t-valid:systeme/fuseau", "Europe/Paris");
    txt(&mut a, &format!("{}/description", i("a")), "lien amont");
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/etat", i("a")), "active");
    txt(&mut a, &format!("{}/surveillance/seuil", i("a")), "7");
    txt(&mut a, &format!("{}/action", regle(10)), "accepter");
    txt(&mut a, &format!("{}/commentaire", regle(10)), "autorise");
    txt(&mut a, "/t-valid:services/port-tcp", "830");
    txt(&mut a, "/t-valid:options/a1", "x");
    doit_etre_valide(&a, "arbre complet");
    // La portée Tout accepte aussi un arbre valide.
    assert!(
        valider(
            &a,
            &OptionsValidation {
                portee: Portee::Tout
            }
        )
        .is_ok(),
        "portée Tout"
    );
}

// L02
// exigence: RFC7950-7.6.5-MUST-1
#[test]
fn l02_obligatoire_racine() {
    let a = arbre_vide_v();
    let r = rapport_de(valider_config(&a), "arbre vide");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![("/t-valid:systeme".to_owned(), G::Obl("contact"))],
        "arbre vide",
    );

    // Même résultat quand le conteneur existe (autre feuille présente) mais pas `contact`.
    let mut b = arbre_vide_v();
    txt(&mut b, "/t-valid:systeme/fuseau", "UTC");
    let r = rapport_de(valider_config(&b), "systeme sans contact");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![("/t-valid:systeme".to_owned(), G::Obl("contact"))],
        "systeme sans contact",
    );
}

// L03
// exigence: RFC7950-7.6.5-MUST-3
#[test]
fn l03_obligatoire_dans_entree() {
    let mut a = arbre_v();
    cree(&mut a, &regle(10));
    let r = rapport_de(valider_config(&a), "règle sans action");
    assert_eq!(r.erreurs.len(), 1);
    verifier(&r, vec![(regle(10), G::Obl("action"))], "règle sans action");

    txt(&mut a, &format!("{}/action", regle(10)), "refuser");
    doit_etre_valide(&a, "règle avec action");
}

// L04
// exigence: RFC7950-7.6.5-MUST-3
#[test]
fn l04_obligatoire_sous_presence() {
    // `surveillance` absent : `seuil` n'est pas exigé.
    let mut a = arbre_v();
    cree(&mut a, &i("a"));
    doit_etre_valide(&a, "surveillance absent");

    // `surveillance` présent sans `seuil` : erreur sous `surveillance`.
    let mut b = arbre_v();
    cree(&mut b, &format!("{}/surveillance", i("a")));
    let r = rapport_de(valider_config(&b), "surveillance vide");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![(format!("{}/surveillance", i("a")), G::Obl("seuil"))],
        "surveillance vide",
    );

    // `surveillance` avec une autre feuille mais sans `seuil` : même erreur.
    txt(&mut b, &format!("{}/surveillance/periode", i("a")), "60");
    let r = rapport_de(valider_config(&b), "surveillance sans seuil");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![(format!("{}/surveillance", i("a")), G::Obl("seuil"))],
        "surveillance sans seuil",
    );

    // Avec `seuil` : valide.
    txt(&mut b, &format!("{}/surveillance/seuil", i("a")), "5");
    doit_etre_valide(&b, "surveillance complet");
}

// L05
// exigence: RFC7950-7.6.5-MUST-2
#[test]
fn l05_obligatoire_dans_cas() {
    // Aucun nœud du choix `mode` : pas d'erreur.
    doit_etre_valide(&arbre_v(), "options absent");

    // `a2` (cas `a`) sans `a1` : erreur sous `options`.
    let mut a = arbre_v();
    txt(&mut a, "/t-valid:options/a2", "y");
    let r = rapport_de(valider_config(&a), "a2 sans a1");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![("/t-valid:options".to_owned(), G::Obl("a1"))],
        "a2 sans a1",
    );

    // `a1` ajouté : valide.
    txt(&mut a, "/t-valid:options/a1", "x");
    doit_etre_valide(&a, "cas a complet");

    // `b1` (cas `b`) : `a1` n'est pas exigé.
    let mut b = arbre_v();
    txt(&mut b, "/t-valid:options/b1", "z");
    doit_etre_valide(&b, "cas b");

    // `a1` seul : valide.
    let mut c = arbre_v();
    txt(&mut c, "/t-valid:options/a1", "x");
    doit_etre_valide(&c, "a1 seul");
}

// L06
// exigence: RFC7950-7.9.4-MUST-1, RFC7950-15.6-MUST-1
#[test]
fn l06_choix_obligatoire() {
    // `services` absent : pas d'erreur.
    doit_etre_valide(&arbre_v(), "services absent");

    // `services` présent sans aucun cas : erreur de choix obligatoire.
    let mut a = arbre_v();
    cree(&mut a, "/t-valid:services");
    let r = rapport_de(valider_config(&a), "services vide");
    verifier(
        &r,
        vec![("/t-valid:services".to_owned(), G::Choix("transport"))],
        "services vide",
    );
    assert_eq!(r.erreurs[0].etiquette_netconf(), "data-missing");
    assert_eq!(r.erreurs[0].etiquette_application(), Some("missing-choice"));

    // Un nœud de l'un ou l'autre cas suffit.
    let mut b = arbre_v();
    txt(&mut b, "/t-valid:services/port-tcp", "830");
    doit_etre_valide(&b, "cas tcp");
    let mut c = arbre_v();
    txt(&mut c, "/t-valid:services/port-udp", "514");
    doit_etre_valide(&c, "cas udp");
}

// L07
// exigence-na: RFC7950-8.1-MUST-6 portée config : règle propre au contrat de nos-data, pas une exigence de la RFC
#[test]
fn l07_portee_config() {
    let mut a = arbre_v();
    txt(&mut a, &format!("{}/compteurs/entrees", i("a")), "12");

    let r = rapport_de(
        valider(
            &a,
            &OptionsValidation {
                portee: Portee::Config,
            },
        ),
        "portée Config",
    );
    verifier(
        &r,
        vec![(format!("{}/compteurs", i("a")), G::NonConfig)],
        "portée Config",
    );

    // Par défaut, la portée est Config.
    let r = rapport_de(valider_config(&a), "portée par défaut");
    verifier(
        &r,
        vec![(format!("{}/compteurs", i("a")), G::NonConfig)],
        "portée par défaut",
    );

    // Portée Tout : les nœuds config false sont permis.
    assert!(
        valider(
            &a,
            &OptionsValidation {
                portee: Portee::Tout
            }
        )
        .is_ok(),
        "portée Tout"
    );
}

// L08
// exigence: RFC7950-7.6.5-MUST-1, RFC7950-7.6.5-MUST-3, RFC7950-7.9.4-MUST-1
#[test]
fn l08_toutes_les_erreurs_triees() {
    let mut a = arbre_vide_v();
    cree(&mut a, &regle(10));
    cree(&mut a, &format!("{}/surveillance", i("a")));
    cree(&mut a, "/t-valid:services");

    let r = rapport_de(valider_config(&a), "quatre défauts");
    verifier(
        &r,
        vec![
            ("/t-valid:systeme".to_owned(), G::Obl("contact")),
            (regle(10), G::Obl("action")),
            (format!("{}/surveillance", i("a")), G::Obl("seuil")),
            ("/t-valid:services".to_owned(), G::Choix("transport")),
        ],
        "quatre défauts",
    );

    // Déterminisme : mêmes entrées, même rapport.
    let r2 = rapport_de(valider_config(&a), "quatre défauts, deuxième appel");
    assert_eq!(r, r2);
}

// L09
// exigence-na: RFC7950-15.6-MUST-1 étiquette d'ErreurDonnees::Validation : règle propre au contrat de nos-data
#[test]
fn l09_rapport_en_erreur_donnees() {
    // Deux erreurs d'étiquettes différentes : la première du rapport donne l'étiquette.
    let mut a = arbre_vide_v();
    cree(&mut a, "/t-valid:services");
    let r = rapport_de(valider_config(&a), "deux défauts");
    assert_eq!(r.erreurs.len(), 2);
    assert_ne!(
        r.erreurs[0].etiquette_netconf(),
        r.erreurs[1].etiquette_netconf(),
        "le test suppose deux étiquettes différentes"
    );
    let premiere_tag = r.erreurs[0].etiquette_netconf();
    let premiere_app = r.erreurs[0].etiquette_application();

    let e = ErreurDonnees::Validation(r);
    assert_eq!(e.etiquette_netconf(), premiere_tag);
    assert_eq!(e.etiquette_application(), premiere_app);
}

// L10
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l10_revalider_meme_schema() {
    let mut a = arbre_v();
    let p = i("a");
    txt(&mut a, &format!("{p}/description"), "lien amont");
    txt(&mut a, &format!("{p}/mtu"), "9000");
    txt(&mut a, &format!("{p}/etat"), "inactive");
    txt(&mut a, &format!("{p}/genre"), "t-donnees:ethernet");
    txt(&mut a, &format!("{p}/vitesse"), "auto");
    txt(&mut a, &format!("{p}/poids"), "1.50");
    txt(&mut a, &format!("{p}/drapeaux"), "c a");
    cree(&mut a, &format!("{p}/boucle-locale"));
    txt(&mut a, &format!("{p}/cle-publique"), "AAEC");
    cree(&mut a, &format!("{p}/groupes[.='g2']"));
    cree(&mut a, &format!("{p}/groupes[.='g1']"));
    txt(&mut a, &format!("{p}/vlan"), "10");
    txt(&mut a, &format!("{p}/surveillance/seuil"), "3");
    txt(&mut a, &format!("{}/action", regle(20)), "refuser");
    txt(&mut a, &format!("{}/action", regle(10)), "accepter");
    txt(&mut a, "/t-valid:services/port-udp", "514");
    txt(&mut a, "/t-valid:options/b1", "z");
    doit_etre_valide(&a, "arbre de départ");

    let cible = Arc::clone(a.schema());
    let a2 = match revalider_dans(&a, &cible) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation dans le même schéma refusée : {r:?}"),
    };
    assert!(a2 == a, "l'arbre revalidé doit être égal à l'original");
    assert_eq!(a2.taille(), a.taille());
}

// L10 (suite : les nœuds marqués « défaut » sont ignorés, même dans le même schéma)
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l10b_revalider_ignore_les_marques() {
    let mut a = arbre_v();
    cree(&mut a, &i("a"));
    let original = a.clone();
    reussi(
        a.definir_defaut(&ch(&format!("{}/mtu", i("a"))), Valeur::Uint16(1500)),
        "défaut marqué",
    );
    assert!(a.taille() > original.taille());

    let cible = Arc::clone(a.schema());
    let a2 = match revalider_dans(&a, &cible) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation refusée : {r:?}"),
    };
    assert!(a2 == original, "le nœud marqué doit disparaître");
    assert!(a2.obtenir(&ch(&format!("{}/mtu", i("a")))).is_none());
}

/// Arbre de `t-donnees` révision 1 avec une interface `a` acceptable en révision 2.
fn arbre_r1_compatible() -> ArbreDonnees {
    let mut a = arbre_r1();
    txt(&mut a, &format!("{}/mtu", i("a")), "1400");
    txt(&mut a, &format!("{}/etat", i("a")), "active");
    txt(&mut a, &format!("{}/description", i("a")), "lien amont");
    a
}

/// Revalidation fautive en révision 2 : le rapport ne contient que les erreurs de reconstruction (le
/// contrat ne lance les contrôles de `valider` qu'après une reconstruction sans erreur).
fn revalider_en_r2(a: &ArbreDonnees, quoi: &str) -> RapportValidation {
    rapport_de(revalider_dans(a, &ctx_r2()), quoi)
}

// L11
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l11_revalider_plage_restreinte() {
    let mut a = arbre_r1_compatible();
    txt(&mut a, &format!("{}/mtu", i("a")), "9000");
    let r = revalider_en_r2(&a, "mtu hors plage");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![(format!("{}/mtu", i("a")), G::Valeur("9000"))],
        "mtu hors plage",
    );
}

// L12
// exigence-na: RFC7950-8.1-MUST-6 nœud retiré du modèle : cas propre à la revalidation de nos-data
#[test]
fn l12_revalider_noeud_retire() {
    let mut a = arbre_r1_compatible();
    txt(&mut a, &format!("{}/poids", i("a")), "1.50");
    let r = revalider_en_r2(&a, "poids retiré");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![(format!("{}/poids", i("a")), G::Inconnu)],
        "poids retiré",
    );
}

// L13
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l13_revalider_enum_retiree() {
    let mut a = arbre_r1_compatible();
    txt(&mut a, &format!("{}/etat", i("a")), "inactive");
    let r = revalider_en_r2(&a, "énumération retirée");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![(format!("{}/etat", i("a")), G::Valeur("inactive"))],
        "énumération retirée",
    );
}

const VOISIN: &str = "/t-donnees:racine/voisin[adresse='10.0.0.1'][vrf='rouge']";

// L14
// exigence: RFC7950-8.1-MUST-7
#[test]
fn l14_revalider_cle_ajoutee() {
    let mut a = arbre_r1_compatible();
    cree(&mut a, VOISIN);
    let r = revalider_en_r2(&a, "clé ajoutée");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![(VOISIN.to_owned(), G::Cle("instance"))],
        "clé ajoutée",
    );
}

// L15
// exigence: RFC7950-7.6.5-MUST-1
#[test]
fn l15_revalider_obligatoire_nouveau() {
    // Reconstruction sans erreur : les contrôles de `valider` s'exécutent dans le nouveau schéma.
    let a = arbre_r1_compatible();
    let r = rapport_de(revalider_dans(&a, &ctx_r2()), "proprietaire absent");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![("/t-donnees:racine".to_owned(), G::Obl("proprietaire"))],
        "proprietaire absent",
    );

    // Un arbre vide donne la même erreur : `racine` est un conteneur sans présence.
    let r = rapport_de(revalider_dans(&arbre_r1(), &ctx_r2()), "arbre vide");
    assert_eq!(r.erreurs.len(), 1);
    verifier(
        &r,
        vec![("/t-donnees:racine".to_owned(), G::Obl("proprietaire"))],
        "arbre vide",
    );
}

// L16
// exigence: RFC7950-8.1-MUST-6, RFC7950-8.1-MUST-7
#[test]
fn l16_revalider_toutes_erreurs() {
    let mut a = arbre_r1_compatible();
    txt(&mut a, &format!("{}/mtu", i("a")), "9000");
    txt(&mut a, &format!("{}/poids", i("a")), "1.50");
    txt(&mut a, &format!("{}/etat", i("a")), "inactive");
    cree(&mut a, VOISIN);

    let r = revalider_en_r2(&a, "quatre erreurs de reconstruction");
    assert_eq!(r.erreurs.len(), 4);
    verifier(
        &r,
        vec![
            (format!("{}/mtu", i("a")), G::Valeur("9000")),
            (format!("{}/poids", i("a")), G::Inconnu),
            (format!("{}/etat", i("a")), G::Valeur("inactive")),
            (VOISIN.to_owned(), G::Cle("instance")),
        ],
        "quatre erreurs de reconstruction",
    );
}

// L19 (cas ajouté : revalidation réussie dans un nouveau schéma)
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l19_revalider_vers_schema_compatible() {
    let a = arbre_r1_compatible();
    let cible = ctx_r2_facultatif();
    assert!(
        a.empreinte_schema() != cible.empreinte(),
        "les deux révisions doivent avoir des empreintes différentes"
    );
    let a2 = match revalider_dans(&a, &cible) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation refusée : {r:?}"),
    };
    assert!(a2.empreinte_schema() == cible.empreinte());
    assert_eq!(a2.taille(), a.taille());
    let mtu = a2.obtenir(&ch(&format!("{}/mtu", i("a"))));
    assert_eq!(
        mtu.and_then(|v| v.valeur().cloned()),
        Some(Valeur::Uint16(1400))
    );
}

// L19 (suite : les défauts de l'ancien modèle sont ignorés)
// exigence: RFC7950-8.1-MUST-6
#[test]
fn l19b_revalider_ignore_les_defauts_de_l_ancien_modele() {
    let mut a = arbre_r1_compatible();
    reussi(
        a.definir_defaut(&ch(&format!("{}/vlan", i("a"))), Valeur::Uint16(1)),
        "défaut marqué",
    );
    let a2 = match revalider_dans(&a, &ctx_r2_facultatif()) {
        Ok(a2) => a2,
        Err(r) => panic!("revalidation refusée : {r:?}"),
    };
    assert!(a2.obtenir(&ch(&format!("{}/vlan", i("a")))).is_none());
    assert_eq!(a2.taille() + 1, a.taille());
}
