//! Tests d'acceptation verrouillés (WP319T) : le registre des points de service de `nos-services`,
//! selon le contrat WP302 §8 (version finale).
//!
//! Le registre relie un point de service à **une seule** implémentation : un template seul (service
//! sans code) ou un rappel Rust. Les modèles et les templates ci-dessous sont inventés et écrits dans
//! ce fichier ; seuls les noms imposés par l'interopérabilité (racine `config-template`, attribut
//! `servicepoint`, noms `devices`, `device`, `name`, `config`) sont repris. Aucun fichier de fixture.
//!
//! Points laissés libres (le contrat ne les fixe pas, les tests ne les regardent donc pas) : le texte
//! des messages d'erreur, l'ordre dans lequel deux fils concurrents passent, le contenu du `Debug` de
//! `Implementation` au-delà de sa nature.

use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::valeur::Valeur;
use nos_services::erreurs::{ErreurService, ErreurTemplate};
use nos_services::servicepoint::{Implementation, RappelService, RegistreServicePoint};
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas,
};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

/// Petit modèle de données pour fabriquer un contexte de rappel (inventé).
const T_VIDE: &str = r#"
module t-vide {
  yang-version 1.1; namespace "urn:nos:test:vide"; prefix tv;
  container racine { leaf x { type string; } }
}
"#;

// --- Aides (aucune assertion ici : elles sont toutes dans les tests) ---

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

fn ctx() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_VIDE, FormatSource::Yang)
            .attendu()
            .compiler()
            .attendu();
        Arc::new(c)
    })
    .clone()
}

fn p(texte: &str) -> CheminDonnees {
    CheminDonnees::analyser(texte).attendu()
}

/// Fournisseur sans aucun équipement : les rappels de ces tests ne s'en servent pas.
struct SansEquipement;

impl FournisseurSchemas for SansEquipement {
    fn schema(&self, _equipement: &str) -> Option<Arc<ContexteYang>> {
        None
    }

    fn profil(&self, _equipement: &str) -> Option<String> {
        None
    }

    fn equipements(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Rappel de test : compte ses appels et rend toujours le même effet, marqué par `marque`.
struct RappelTest {
    appels: Arc<AtomicUsize>,
    marque: &'static str,
}

impl RappelTest {
    /// Rappel prêt à enregistrer, avec son compteur d'appels.
    fn nouveau(marque: &'static str) -> (Arc<dyn RappelService>, Arc<AtomicUsize>) {
        let appels = Arc::new(AtomicUsize::new(0));
        let rappel: Arc<dyn RappelService> = Arc::new(RappelTest {
            appels: appels.clone(),
            marque,
        });
        (rappel, appels)
    }
}

impl RappelService for RappelTest {
    fn creer(&self, _contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        self.appels.fetch_add(1, Ordering::SeqCst);
        Ok(Effets::nouveau(vec![effet(self.marque)]))
    }
}

fn effet(marque: &str) -> EffetEquipement {
    EffetEquipement {
        equipement: "r1".to_owned(),
        chemin: p("/t-equip:systeme/nom-hote"),
        operation: OperationTemplate::Fusion,
        valeur: Some(Valeur::Chaine(marque.to_owned())),
        insertion: None,
    }
}

/// Source d'un template minimal ; `attributs` s'ajoute à la racine (` servicepoint="vpn-p1"`...).
fn source(attributs: &str) -> String {
    format!(
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"{attributs}>
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>r1</name>
      <config>
        <systeme xmlns="urn:nos:test:equip"><nom-hote>{{/nom}}</nom-hote></systeme>
      </config>
    </device>
  </devices>
</config-template>
"#
    )
}

fn template(nom: &str, attributs: &str) -> Template {
    Template::analyser(nom, &source(attributs)).attendu()
}

fn template_point(nom: &str, point: &str) -> Template {
    template(nom, &format!(r#" servicepoint="{point}""#))
}

/// Le rappel d'une implémentation, ou `None` pour un template seul.
fn rappel_de(i: Implementation) -> Option<Arc<dyn RappelService>> {
    match i {
        Implementation::Rappel(r) => Some(r),
        Implementation::TemplateSeul(_) => None,
    }
}

/// Le nom du template d'une implémentation, ou `None` pour un rappel.
fn nom_template_de(i: &Implementation) -> Option<String> {
    match i {
        Implementation::TemplateSeul(t) => Some(t.nom().to_owned()),
        Implementation::Rappel(_) => None,
    }
}

fn point_deja(e: &ErreurService, attendu: &str) -> bool {
    matches!(e, ErreurService::PointServiceDejaEnregistre { point } if point == attendu)
}

fn racine_invalide(e: &ErreurService) -> bool {
    matches!(e, ErreurService::Template(t) if matches!(**t, ErreurTemplate::RacineInvalide { .. }))
}

fn cbtype_non_supporte(e: &ErreurService) -> bool {
    matches!(e, ErreurService::Template(t)
        if matches!(&**t, ErreurTemplate::InstructionNonSupportee { nom, .. } if nom == "cbtype"))
}

// --- Tests ---

// exigence: NSO-SERVICE-MODELE-08, NSO-SERVICE-MAPPING-03, NSO-TEMPLATE-STRUCTURE-07, NSO-TEMPLATE-STRUCTURE-06
#[test]
fn servicepoint_enregistrement_template_seul() {
    let registre = RegistreServicePoint::nouveau();
    assert!(registre.points().is_empty());

    let point = registre
        .enregistrer_template(template_point("gabarits/vpn", "vpn-p1"))
        .attendu();
    assert_eq!(point, "vpn-p1");

    let implementation = registre.obtenir("vpn-p1").attendu();
    assert_eq!(
        nom_template_de(&implementation),
        Some("gabarits/vpn".to_owned())
    );
    assert!(matches!(implementation, Implementation::TemplateSeul(_)));
    assert_eq!(registre.points(), vec!["vpn-p1".to_owned()]);
}

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-07
#[test]
fn servicepoint_rappel_rust() {
    let registre = RegistreServicePoint::nouveau();
    let (rappel, appels) = RappelTest::nouveau("fait");
    registre
        .enregistrer("p", Implementation::Rappel(rappel))
        .attendu();
    // Enregistrer ne l'appelle pas.
    assert_eq!(appels.load(Ordering::SeqCst), 0);

    let obtenu = rappel_de(registre.obtenir("p").attendu());
    assert!(obtenu.is_some(), "un rappel enregistré revient en rappel");
    let Some(obtenu) = obtenu else { return };

    let donnees = ArbreDonnees::nouveau(ctx());
    let contexte =
        ContexteTemplate::nouveau(&donnees, p("/t-vide:racine"), Arc::new(SansEquipement));
    let effets = obtenu.creer(&contexte).attendu();

    assert_eq!(appels.load(Ordering::SeqCst), 1, "invoqué une seule fois");
    assert_eq!(effets, Effets::nouveau(vec![effet("fait")]));
    assert_eq!(effets.effets().len(), 1);
    // Par défaut un rappel dépend de « tout ».
    assert_eq!(obtenu.dependances(), vec!["/".to_owned()]);
    assert_eq!(registre.points(), vec!["p".to_owned()]);
}

// exigence: NSO-TEMPLATE-STRUCTURE-14
#[test]
fn servicepoint_conflit_enregistrement() {
    let registre = RegistreServicePoint::nouveau();
    let (premier, appels_premier) = RappelTest::nouveau("premier");
    let (second, appels_second) = RappelTest::nouveau("second");

    registre
        .enregistrer("p", Implementation::Rappel(premier))
        .attendu();
    let refus = registre.enregistrer("p", Implementation::Rappel(second));
    assert!(
        matches!(&refus, Err(e) if point_deja(e, "p")),
        "PointServiceDejaEnregistre attendu, obtenu {refus:?}"
    );

    // Le premier reste en place : c'est lui qui répond.
    let obtenu = rappel_de(registre.obtenir("p").attendu());
    assert!(obtenu.is_some());
    let Some(obtenu) = obtenu else { return };
    let donnees = ArbreDonnees::nouveau(ctx());
    let contexte =
        ContexteTemplate::nouveau(&donnees, p("/t-vide:racine"), Arc::new(SansEquipement));
    let effets = obtenu.creer(&contexte).attendu();
    assert_eq!(effets, Effets::nouveau(vec![effet("premier")]));
    assert_eq!(appels_premier.load(Ordering::SeqCst), 1);
    assert_eq!(appels_second.load(Ordering::SeqCst), 0);
    assert_eq!(registre.points(), vec!["p".to_owned()]);
}

// exigence: NSO-TEMPLATE-STRUCTURE-14
#[test]
fn servicepoint_conflit_entre_template_et_rappel() {
    // Un template seul d'abord, puis un rappel sur le même point.
    let a = RegistreServicePoint::nouveau();
    a.enregistrer_template(template_point("gabarits/vpn", "vpn-p1"))
        .attendu();
    let (rappel, _) = RappelTest::nouveau("rappel");
    let refus = a.enregistrer("vpn-p1", Implementation::Rappel(rappel));
    assert!(
        matches!(&refus, Err(e) if point_deja(e, "vpn-p1")),
        "template puis rappel : {refus:?}"
    );
    let reste = a.obtenir("vpn-p1").attendu();
    assert_eq!(nom_template_de(&reste), Some("gabarits/vpn".to_owned()));

    // Un rappel d'abord, puis un template (par `enregistrer_template`).
    let b = RegistreServicePoint::nouveau();
    let (rappel, _) = RappelTest::nouveau("rappel");
    b.enregistrer("vpn-p1", Implementation::Rappel(rappel))
        .attendu();
    let refus = b.enregistrer_template(template_point("gabarits/vpn", "vpn-p1"));
    assert!(
        matches!(&refus, Err(e) if point_deja(e, "vpn-p1")),
        "rappel puis template : {refus:?}"
    );
    assert!(matches!(
        b.obtenir("vpn-p1").attendu(),
        Implementation::Rappel(_)
    ));

    // Un rappel d'abord, puis un template seul donné directement à `enregistrer`.
    let c = RegistreServicePoint::nouveau();
    let (rappel, _) = RappelTest::nouveau("rappel");
    c.enregistrer("vpn-p1", Implementation::Rappel(rappel))
        .attendu();
    let t = Arc::new(template_point("gabarits/vpn", "vpn-p1"));
    let refus = c.enregistrer("vpn-p1", Implementation::TemplateSeul(t));
    assert!(
        matches!(&refus, Err(e) if point_deja(e, "vpn-p1")),
        "rappel puis template seul : {refus:?}"
    );
    assert!(matches!(
        c.obtenir("vpn-p1").attendu(),
        Implementation::Rappel(_)
    ));

    // Deux templates sur le même point : même règle.
    let d = RegistreServicePoint::nouveau();
    d.enregistrer_template(template_point("gabarits/premier", "vpn-p1"))
        .attendu();
    let refus = d.enregistrer_template(template_point("gabarits/second", "vpn-p1"));
    assert!(
        matches!(&refus, Err(e) if point_deja(e, "vpn-p1")),
        "deux templates : {refus:?}"
    );
    let reste = d.obtenir("vpn-p1").attendu();
    assert_eq!(nom_template_de(&reste), Some("gabarits/premier".to_owned()));
}

// exigence: NSO-SERVICE-MAPPING-03
#[test]
fn servicepoint_point_inconnu() {
    let registre = RegistreServicePoint::nouveau();
    let vide = registre.obtenir("absent");
    assert!(
        matches!(&vide, Err(ErreurService::PointServiceInconnu { point }) if point == "absent"),
        "registre vide : {vide:?}"
    );

    // Même réponse quand le registre contient d'autres points.
    let (rappel, _) = RappelTest::nouveau("autre");
    registre
        .enregistrer("present", Implementation::Rappel(rappel))
        .attendu();
    let autre = registre.obtenir("absent");
    assert!(
        matches!(&autre, Err(ErreurService::PointServiceInconnu { point }) if point == "absent"),
        "registre non vide : {autre:?}"
    );
    assert!(registre.obtenir("present").is_ok());

    // Un nom vide n'est jamais enregistré : il est rendu comme un point inconnu.
    let (rappel, _) = RappelTest::nouveau("vide");
    let refus = registre.enregistrer("", Implementation::Rappel(rappel));
    assert!(
        matches!(&refus, Err(ErreurService::PointServiceInconnu { point }) if point.is_empty()),
        "nom vide : {refus:?}"
    );
    assert_eq!(registre.points(), vec!["present".to_owned()]);
}

// exigence: BRIEF-TEST-1
#[test]
fn servicepoint_points_tries() {
    let registre = RegistreServicePoint::nouveau();
    for nom in ["z", "a", "m"] {
        let (rappel, _) = RappelTest::nouveau("x");
        registre
            .enregistrer(nom, Implementation::Rappel(rappel))
            .attendu();
    }
    assert_eq!(
        registre.points(),
        vec!["a".to_owned(), "m".to_owned(), "z".to_owned()]
    );

    // Les templates se rangent dans le même ordre.
    registre
        .enregistrer_template(template_point("gabarits/b", "b"))
        .attendu();
    assert_eq!(
        registre.points(),
        vec![
            "a".to_owned(),
            "b".to_owned(),
            "m".to_owned(),
            "z".to_owned()
        ]
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-07
#[test]
fn servicepoint_template_sans_attribut_refuse() {
    let registre = RegistreServicePoint::nouveau();
    let refus = registre.enregistrer_template(template("gabarits/sans-point", ""));
    assert!(
        matches!(&refus, Err(e) if racine_invalide(e)),
        "Template(RacineInvalide) attendu, obtenu {refus:?}"
    );
    assert!(registre.points().is_empty(), "rien n'est enregistré");
}

// exigence: NSO-TEMPLATE-STRUCTURE-07
#[test]
fn servicepoint_template_type_de_rappel_refuse() {
    let registre = RegistreServicePoint::nouveau();
    let refus = registre.enregistrer_template(template(
        "gabarits/pre",
        r#" servicepoint="vpn-p9" cbtype="pre-modification""#,
    ));
    assert!(
        matches!(&refus, Err(e) if cbtype_non_supporte(e)),
        "InstructionNonSupportee(cbtype) attendu, obtenu {refus:?}"
    );
    assert!(registre.points().is_empty(), "rien n'est enregistré");

    // L'erreur de type de rappel passe avant celle du conflit : le point est déjà pris.
    registre
        .enregistrer_template(template_point("gabarits/vpn", "vpn-p9"))
        .attendu();
    let refus = registre.enregistrer_template(template(
        "gabarits/post",
        r#" servicepoint="vpn-p9" cbtype="post-modification""#,
    ));
    assert!(
        matches!(&refus, Err(e) if cbtype_non_supporte(e)),
        "le type de rappel est vérifié avant le conflit : {refus:?}"
    );
    let reste = registre.obtenir("vpn-p9").attendu();
    assert_eq!(nom_template_de(&reste), Some("gabarits/vpn".to_owned()));
}

// exigence: NSO-TEMPLATE-STRUCTURE-14
#[test]
fn servicepoint_enregistrements_concurrents() {
    const TOURS: usize = 50;
    for tour in 0..TOURS {
        let registre = Arc::new(RegistreServicePoint::nouveau());
        let barriere = Arc::new(Barrier::new(10));
        let (rappel_a, appels_a) = RappelTest::nouveau("a");
        let (rappel_b, appels_b) = RappelTest::nouveau("b");

        // Huit fils enregistrent chacun un point distinct ; deux fils se disputent « dispute ».
        // Chaque fil rend 1 (enregistré), 2 (PointServiceDejaEnregistre) ou 0 (autre résultat).
        let (distincts, disputes) = std::thread::scope(|s| {
            let mut fils_distincts = Vec::new();
            for i in 0..8 {
                let registre = registre.clone();
                let barriere = barriere.clone();
                fils_distincts.push(s.spawn(move || {
                    let (rappel, _) = RappelTest::nouveau("distinct");
                    barriere.wait();
                    registre
                        .enregistrer(&format!("p{i}"), Implementation::Rappel(rappel))
                        .is_ok()
                }));
            }
            let mut fils_disputes = Vec::new();
            for rappel in [rappel_a.clone(), rappel_b.clone()] {
                let registre = registre.clone();
                let barriere = barriere.clone();
                fils_disputes.push(s.spawn(move || {
                    barriere.wait();
                    match registre.enregistrer("dispute", Implementation::Rappel(rappel)) {
                        Ok(()) => 1u8,
                        Err(e) if point_deja(&e, "dispute") => 2u8,
                        Err(_) => 0u8,
                    }
                }));
            }
            let distincts: Vec<bool> = fils_distincts
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .collect();
            let disputes: Vec<u8> = fils_disputes
                .into_iter()
                .map(|h| h.join().unwrap_or(0))
                .collect();
            (distincts, disputes)
        });

        assert_eq!(distincts, vec![true; 8], "tour {tour} : points distincts");
        let mut tries = disputes.clone();
        tries.sort_unstable();
        assert_eq!(
            tries,
            vec![1, 2],
            "tour {tour} : exactement un fil réussit, l'autre reçoit PointServiceDejaEnregistre"
        );

        // Les huit points distincts et le point disputé sont là, triés.
        let mut attendus: Vec<String> = (0..8).map(|i| format!("p{i}")).collect();
        attendus.push("dispute".to_owned());
        attendus.sort();
        assert_eq!(registre.points(), attendus, "tour {tour}");

        // L'implémentation gardée est celle du fil gagnant.
        let gardee = rappel_de(registre.obtenir("dispute").attendu());
        assert!(gardee.is_some());
        let Some(gardee) = gardee else { return };
        let donnees = ArbreDonnees::nouveau(ctx());
        let contexte =
            ContexteTemplate::nouveau(&donnees, p("/t-vide:racine"), Arc::new(SansEquipement));
        let effets = gardee.creer(&contexte).attendu();
        let a_gagne = disputes.first() == Some(&1);
        let marque_attendue = if a_gagne { "a" } else { "b" };
        assert_eq!(effets, Effets::nouveau(vec![effet(marque_attendue)]));
        assert_eq!(appels_a.load(Ordering::SeqCst), usize::from(a_gagne));
        assert_eq!(appels_b.load(Ordering::SeqCst), usize::from(!a_gagne));
    }
}
