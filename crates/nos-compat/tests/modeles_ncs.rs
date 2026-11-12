//! Tests d'acceptation (WP311T) : modèles `ncs` compatibles, vue d'inventaire et traduction de
//! chemins de `nos_compat::modeles_ncs` (contrat WP301, § 3).
//!
//! Aucun modèle `ncs` n'est dans le dépôt (`BRIEF-JUR-3`) : les vrais modèles viennent du dossier
//! donné par `NOS_MODELES_NCS`. Les tests qui en ont besoin commencent par
//! `SourceModelesNcs::depuis_environnement()` ; variable absente, ils sortent tôt avec un message
//! (jamais d'attribut d'exclusion). Les fichiers de test fabriqués ici ne sont que des
//! coquilles à l'en-tête de provenance, écrites dans un dossier temporaire supprimé à la fin.
//!
//! Le modèle de service d'essai (`ex-vpn`) est une chaîne de ce fichier : aucun `.yang` n'est versionné.
//!
//! Lectures du contrat que ces tests fixent :
//! - `Interne` porte le chemin donné, inchangé ;
//! - les contrôles de `projeter_inventaire` se font ligne par ligne, dans l'ordre des lignes.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_compat::erreurs::ErreurCompat;
use nos_compat::modeles_ncs::{
    CibleChemin, ENTETE_PROVENANCE, LigneInventaire, SourceModelesNcs, projeter_inventaire,
    traduire_chemin,
};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::erreurs::{GenreValidation, RapportValidation};
use nos_data::valeur::Valeur;
use nos_data::validation::{OptionsValidationComplete, valider_complet};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, VersionYang};

/// Modèle de service d'essai : écrit pour ces tests, il imite seulement la forme d'un service.
const EX_VPN: &str = r#"
module ex-vpn {
  yang-version 1.1;
  namespace "urn:nos:test:ex-vpn";
  prefix exv;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    leaf name { type string; }
    uses ncs:service-data;
    ncs:servicepoint "ex-vpn-sp";
    leaf equipement { type leafref { path "/ncs:devices/ncs:device/ncs:name"; } }
    leaf mtu { type uint16; }
  }
}
"#;

/// Module sans rapport avec `ncs` (pour `ModelesAbsents`).
const EX_AUTRE: &str = r#"
module ex-autre {
  namespace "urn:nos:test:ex-autre";
  prefix exa;
  container c { leaf x { type string; } }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

/// Source des vrais modèles `ncs` : `None` (avec un message) si `NOS_MODELES_NCS` est absente.
fn source() -> Option<SourceModelesNcs> {
    match SourceModelesNcs::depuis_environnement() {
        Ok(Some(s)) => Some(s),
        Ok(None) => {
            eprintln!("ignoré : NOS_MODELES_NCS absente");
            None
        }
        Err(e) => panic!("NOS_MODELES_NCS refusée : {e:?}"),
    }
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

/// Contexte `tailf-common` + `tailf-ncs` + `ex-vpn`.
fn contexte_vpn(source: &SourceModelesNcs) -> Arc<ContexteYang> {
    let b = reussi(
        source.ajouter_au_constructeur(ConstructeurContexte::nouveau()),
        "ajout des modèles ncs",
    );
    let b = reussi(
        b.ajouter_module_texte(EX_VPN, FormatSource::Yang),
        "module ex-vpn",
    );
    Arc::new(reussi(b.compiler(), "compilation avec ex-vpn"))
}

/// Contexte `tailf-common` + `tailf-ncs` seuls.
fn contexte_ncs(source: &SourceModelesNcs) -> Arc<ContexteYang> {
    let b = reussi(
        source.ajouter_au_constructeur(ConstructeurContexte::nouveau()),
        "ajout des modèles ncs",
    );
    Arc::new(reussi(b.compiler(), "compilation des modèles ncs"))
}

fn ligne(nom: &str, adresse: &str, port: u16) -> LigneInventaire {
    LigneInventaire {
        nom: nom.to_owned(),
        adresse: adresse.to_owned(),
        port,
        profil: "sros".to_owned(),
    }
}

fn trois_lignes() -> Vec<LigneInventaire> {
    vec![
        ligne("r3", "192.0.2.3", 65535),
        ligne("r1", "192.0.2.1", 830),
        ligne("r2", "r2.exemple.test", 22),
    ]
}

/// Texte (forme canonique) de la valeur de la feuille désignée.
fn texte_de(a: &ArbreDonnees, chemin: &str) -> Option<String> {
    a.obtenir(&ch(chemin))
        .and_then(|v| v.valeur().map(Valeur::canonique))
}

/// Noms des équipements de la vue, dans l'ordre de l'arbre.
fn noms_equipements(a: &ArbreDonnees) -> Vec<String> {
    let Some(devices) = a.obtenir(&ch("/tailf-ncs:devices")) else {
        return Vec::new();
    };
    devices
        .enfants()
        .iter()
        .filter_map(|e| {
            e.enfant(&Etape::simple(None, "name"))
                .and_then(|n| n.valeur().map(Valeur::canonique))
        })
        .collect()
}

fn options() -> OptionsValidationComplete {
    OptionsValidationComplete::default()
}

fn rapport_de(r: Result<(), RapportValidation>, quoi: &str) -> RapportValidation {
    match r {
        Err(r) => r,
        Ok(()) => panic!("{quoi} : validation acceptée à tort"),
    }
}

fn erreur_inventaire(r: Result<ArbreDonnees, ErreurCompat>) -> (String, String) {
    match r {
        Err(ErreurCompat::InventaireInvalide { equipement, raison }) => (equipement, raison),
        Err(e) => panic!("autre erreur que InventaireInvalide : {e:?}"),
        Ok(_) => panic!("inventaire accepté à tort"),
    }
}

/// Dossier temporaire supprimé à la fin du test.
struct DossierTemp(PathBuf);

impl DossierTemp {
    fn nouveau(etiquette: &str) -> DossierTemp {
        static N: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "nos-wp311t-{}-{}-{}",
            std::process::id(),
            etiquette,
            N.fetch_add(1, Ordering::SeqCst)
        ));
        reussi(fs::create_dir_all(&p), "dossier temporaire");
        DossierTemp(p)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }

    fn ecrire(&self, nom: &str, contenu: &[u8]) {
        reussi(fs::write(self.0.join(nom), contenu), nom);
    }
}

impl Drop for DossierTemp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Coquille de test : l'en-tête de provenance puis un module qui n'imite que la forme.
fn coquille(nom: &str) -> Vec<u8> {
    format!(
        "{ENTETE_PROVENANCE}\n// Licence : essai\nmodule {nom} {{ namespace \"urn:nos:test:{nom}\"; prefix t; }}\n"
    )
    .into_bytes()
}

fn sans_entete(nom: &str) -> Vec<u8> {
    format!("module {nom} {{ namespace \"urn:nos:test:{nom}\"; prefix t; }}\n").into_bytes()
}

fn fichier_introuvable(r: Result<SourceModelesNcs, ErreurCompat>) -> PathBuf {
    match r {
        Err(ErreurCompat::ModeleIntrouvable { fichier }) => fichier,
        autre => panic!("ModeleIntrouvable attendu, obtenu {autre:?}"),
    }
}

fn fichier_sans_entete(r: Result<SourceModelesNcs, ErreurCompat>) -> PathBuf {
    match r {
        Err(ErreurCompat::EnteteProvenanceAbsent { fichier }) => fichier,
        autre => panic!("EnteteProvenanceAbsent attendu, obtenu {autre:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Chargement des modèles et service d'essai
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MODELE-04, BRIEF-JUR-2
#[test]
fn modeles_ncs_chargement_autonome() {
    let Some(source) = source() else {
        return;
    };
    let ctx = reussi(
        reussi(
            source.ajouter_au_constructeur(ConstructeurContexte::nouveau()),
            "ajout",
        )
        .compiler(),
        "compilation autonome",
    );
    let modules = ctx.modules();
    let noms: Vec<&str> = modules.iter().map(|m| m.nom.as_str()).collect();
    let commun = noms.iter().position(|n| *n == "tailf-common");
    let ncs = noms.iter().position(|n| *n == "tailf-ncs");
    assert!(commun.is_some(), "tailf-common absent : {noms:?}");
    assert!(ncs.is_some(), "tailf-ncs absent : {noms:?}");
    assert!(
        commun < ncs,
        "tailf-common doit précéder tailf-ncs : {noms:?}"
    );
    let info = ctx.module("tailf-ncs");
    assert_eq!(info.as_ref().map(|m| m.prefixe.as_str()), Some("ncs"));
    assert_eq!(
        info.as_ref().map(|m| m.espace_de_noms.as_str()),
        Some("http://tail-f.com/ns/ncs")
    );
    assert_eq!(info.as_ref().map(|m| m.version), Some(VersionYang::V1_1));
    assert_eq!(info.as_ref().map(|m| m.implemente), Some(true));
    let commun = ctx.module("tailf-common");
    assert_eq!(commun.as_ref().map(|m| m.prefixe.as_str()), Some("tailf"));
    assert_eq!(commun.as_ref().map(|m| m.implemente), Some(true));
}

// exigence: NSO-SERVICE-MODELE-03, NSO-SERVICE-MODELE-04
#[test]
fn service_yang_import_ncs() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_vpn(&source);
    let vpn = reussi(ctx.noeud("/ex-vpn:vpn"), "noeud vpn");
    assert_eq!(vpn.point_de_service().as_deref(), Some("ex-vpn-sp"));
    let points = ctx.points_de_service();
    let vus: Vec<(String, String)> = points
        .iter()
        .map(|(p, n)| (p.clone(), n.chemin_schema()))
        .collect();
    assert_eq!(
        vus,
        vec![("ex-vpn-sp".to_owned(), "/ex-vpn:vpn".to_owned())]
    );
    assert!(ctx.module("ex-vpn").is_some_and(|m| m.implemente));
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn service_leafref_vers_devices() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_vpn(&source);
    let feuille = reussi(ctx.noeud("/ex-vpn:vpn/equipement"), "feuille equipement");
    let Some(type_feuille) = feuille.type_feuille() else {
        panic!("equipement n'a pas de type de feuille");
    };
    assert_eq!(
        type_feuille.chemin_leafref().as_deref(),
        Some("/ncs:devices/ncs:device/ncs:name")
    );
    assert!(type_feuille.exige_instance());
    let cible = type_feuille.cible_leafref();
    assert_eq!(
        cible.as_ref().map(|n| n.chemin_schema()).as_deref(),
        Some("/tailf-ncs:devices/device/name")
    );
}

// ---------------------------------------------------------------------------------------
// Vue d'inventaire
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MODELE-06, BRIEF-PROD-7
#[test]
fn vue_inventaire_projection() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_ncs(&source);
    let a = reussi(projeter_inventaire(&ctx, &trois_lignes()), "projection");
    for (nom, adresse, port) in [
        ("r1", "192.0.2.1", "830"),
        ("r2", "r2.exemple.test", "22"),
        ("r3", "192.0.2.3", "65535"),
    ] {
        let base = format!("/tailf-ncs:devices/device[name='{nom}']");
        assert_eq!(texte_de(&a, &format!("{base}/name")).as_deref(), Some(nom));
        assert_eq!(
            texte_de(&a, &format!("{base}/address")).as_deref(),
            Some(adresse)
        );
        assert_eq!(texte_de(&a, &format!("{base}/port")).as_deref(), Some(port));
        assert!(
            a.obtenir(&ch(&format!("{base}/device-type/netconf")))
                .is_some(),
            "device-type/netconf absent pour {nom}"
        );
        // Le profil n'est pas projeté, pas de ned-id ni de config (N6).
        let entree = a.obtenir(&ch(&base));
        let mut enfants: Vec<String> = entree
            .map(|e| e.enfants().iter().map(|c| c.nom().to_owned()).collect())
            .unwrap_or_default();
        enfants.sort();
        assert_eq!(enfants, vec!["address", "device-type", "name", "port"]);
    }
}

// exigence: BRIEF-TEST-1
#[test]
fn vue_inventaire_triee_par_nom() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_ncs(&source);
    let lignes = vec![
        ligne("r3", "192.0.2.3", 830),
        ligne("r1", "192.0.2.1", 830),
        ligne("r2", "192.0.2.2", 830),
    ];
    let a = reussi(projeter_inventaire(&ctx, &lignes), "projection");
    assert_eq!(noms_equipements(&a), vec!["r1", "r2", "r3"]);
    let b = reussi(projeter_inventaire(&ctx, &lignes), "deuxième projection");
    assert!(a == b, "deux appels doivent rendre le même arbre");
    let mut tries = lignes.clone();
    tries.sort_by(|x, y| x.nom.cmp(&y.nom));
    let c = reussi(projeter_inventaire(&ctx, &tries), "lignes triées");
    assert!(a == c, "l'ordre des lignes ne change pas l'arbre");
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn vue_inventaire_leafref_valide() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_vpn(&source);
    let mut a = reussi(projeter_inventaire(&ctx, &trois_lignes()), "projection");
    reussi(
        a.definir_texte(&ch("/ex-vpn:vpn[name='v1']/equipement"), "r1"),
        "equipement",
    );
    reussi(
        a.definir_texte(&ch("/ex-vpn:vpn[name='v1']/mtu"), "1500"),
        "mtu",
    );
    assert!(valider_complet(&a, &options()).is_ok());
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn vue_inventaire_leafref_invalide() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_vpn(&source);
    let mut a = reussi(projeter_inventaire(&ctx, &trois_lignes()), "projection");
    reussi(
        a.definir_texte(&ch("/ex-vpn:vpn[name='v1']/equipement"), "r9"),
        "equipement",
    );
    let r = rapport_de(valider_complet(&a, &options()), "r9 absent de la vue");
    let trouvee = r.erreurs.iter().find(|e| {
        e.chemin.to_string() == "/ex-vpn:vpn[name='v1']/equipement"
            && e.genre
                == GenreValidation::InstanceRequise {
                    valeur: "r9".to_owned(),
                }
    });
    assert!(trouvee.is_some(), "InstanceRequise attendue : {r:?}");
}

// exigence: NSO-SERVICE-MODELE-06
#[test]
fn vue_inventaire_leafref_sans_equipement() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_vpn(&source);
    let mut a = reussi(projeter_inventaire(&ctx, &[]), "vue vide");
    reussi(
        a.definir_texte(&ch("/ex-vpn:vpn[name='v1']/equipement"), "r1"),
        "equipement",
    );
    let r = rapport_de(valider_complet(&a, &options()), "vue vide");
    assert!(
        r.erreurs
            .iter()
            .any(|e| matches!(e.genre, GenreValidation::InstanceRequise { .. })),
        "InstanceRequise attendue : {r:?}"
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn vue_inventaire_liste_vide() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_ncs(&source);
    let a = reussi(projeter_inventaire(&ctx, &[]), "liste vide");
    assert!(a.est_vide());
    assert!(noms_equipements(&a).is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn vue_inventaire_lignes_invalides() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_ncs(&source);

    let (equipement, raison) =
        erreur_inventaire(projeter_inventaire(&ctx, &[ligne("", "192.0.2.1", 830)]));
    assert_eq!(equipement, "");
    assert!(!raison.is_empty());

    let doublon = [ligne("r1", "192.0.2.1", 830), ligne("r1", "192.0.2.2", 830)];
    let (equipement, raison) = erreur_inventaire(projeter_inventaire(&ctx, &doublon));
    assert_eq!(equipement, "r1");
    assert!(!raison.is_empty());

    let (equipement, raison) =
        erreur_inventaire(projeter_inventaire(&ctx, &[ligne("r1", "192.0.2.1", 0)]));
    assert_eq!(equipement, "r1");
    assert!(!raison.is_empty());

    let (equipement, raison) =
        erreur_inventaire(projeter_inventaire(&ctx, &[ligne("r1", "", 830)]));
    assert_eq!(equipement, "r1");
    assert!(!raison.is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn vue_inventaire_premier_echec_dans_l_ordre() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_ncs(&source);
    // Le port 0 de « a » (ligne 1) passe avant le nom vide de la ligne 2.
    let lignes = [ligne("a", "192.0.2.1", 0), ligne("", "192.0.2.2", 830)];
    let (equipement, _) = erreur_inventaire(projeter_inventaire(&ctx, &lignes));
    assert_eq!(equipement, "a");
    // Une ligne valide ne cache pas l'erreur de la suivante.
    let lignes = [ligne("ok", "192.0.2.1", 830), ligne("", "192.0.2.2", 830)];
    let (equipement, _) = erreur_inventaire(projeter_inventaire(&ctx, &lignes));
    assert_eq!(equipement, "");
}

// exigence: BRIEF-TEST-1
#[test]
fn vue_inventaire_noms_et_ports_limites() {
    let Some(source) = source() else {
        return;
    };
    let ctx = contexte_ncs(&source);
    let lignes = vec![
        ligne("o'brien", "192.0.2.1", 65535),
        ligne("guillemet\"é", "192.0.2.2", 1),
    ];
    let a = reussi(projeter_inventaire(&ctx, &lignes), "noms limites");
    for (nom, port) in [("o'brien", "65535"), ("guillemet\"é", "1")] {
        let chemin = CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("tailf-ncs"), "devices"),
            Etape::nouvelle(
                Some("tailf-ncs"),
                "device",
                Predicat::Cles(vec![("name".to_owned(), nom.to_owned())]),
            ),
            Etape::simple(Some("tailf-ncs"), "port"),
        ]);
        assert_eq!(
            a.obtenir(&chemin)
                .and_then(|v| v.valeur().map(Valeur::canonique))
                .as_deref(),
            Some(port),
            "équipement {nom}"
        );
    }
}

// exigence: BRIEF-TEST-1
#[test]
fn vue_inventaire_modeles_absents() {
    let ctx = Arc::new(reussi(
        reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(EX_AUTRE, FormatSource::Yang),
            "module autre",
        )
        .compiler(),
        "compilation sans ncs",
    ));
    let r = projeter_inventaire(&ctx, &[ligne("r1", "192.0.2.1", 830)]);
    assert!(
        matches!(r, Err(ErreurCompat::ModelesAbsents)),
        "ModelesAbsents attendu"
    );
}

// ---------------------------------------------------------------------------------------
// Traduction de chemins
// ---------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_config_natif() {
    let Some(_source) = source() else {
        return;
    };
    let c = ch("/ncs:devices/ncs:device[name='r1']/ncs:config/interfaces/interface[name='eth0']");
    assert_eq!(
        traduire_chemin(&c),
        Ok(CibleChemin::Equipement {
            equipement: "r1".to_owned(),
            chemin_natif: "/interfaces/interface[name='eth0']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_hors_config() {
    let Some(_source) = source() else {
        return;
    };
    let c = ch("/ncs:devices/ncs:device[name='r1']/ncs:address");
    assert_eq!(traduire_chemin(&c), Ok(CibleChemin::Interne(c.clone())));
}

// exigence: BRIEF-TEST-1
#[test]
fn traduction_chemin_hors_devices() {
    let Some(_source) = source() else {
        return;
    };
    let c = ch("/ex-vpn:vpn[name='v1']/mtu");
    assert_eq!(traduire_chemin(&c), Ok(CibleChemin::Interne(c.clone())));
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_autres_internes() {
    for texte in [
        "/",
        "/ncs:devices",
        "/ncs:devices/ncs:device[name='r1']",
        "/ncs:devices/ncs:device/ncs:address",
        // même forme, mais un autre module que ncs (le premier pas d'un chemin a toujours un module)
        "/ex:devices/device[name='r1']/config/x",
    ] {
        let c = ch(texte);
        assert_eq!(
            traduire_chemin(&c),
            Ok(CibleChemin::Interne(c.clone())),
            "{texte}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_config_sans_suite() {
    let c = ch("/ncs:devices/ncs:device[name='r1']/ncs:config");
    assert_eq!(
        traduire_chemin(&c),
        Ok(CibleChemin::Equipement {
            equipement: "r1".to_owned(),
            chemin_natif: "/".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_module_explicite_garde() {
    let c = ch("/ncs:devices/ncs:device[name='r1']/ncs:config/ex:interface[nom='eth0']");
    assert_eq!(
        traduire_chemin(&c),
        Ok(CibleChemin::Equipement {
            equipement: "r1".to_owned(),
            chemin_natif: "/ex:interface[nom='eth0']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_module_herite_omis() {
    // Un pas restant écrit avec ncs: ou tailf-ncs: perd son module ; les autres pas sont inchangés.
    for texte in [
        "/ncs:devices/ncs:device[name='r1']/ncs:config/ncs:x/y",
        "/ncs:devices/ncs:device[name='r1']/ncs:config/tailf-ncs:x/y",
    ] {
        assert_eq!(
            traduire_chemin(&ch(texte)),
            Ok(CibleChemin::Equipement {
                equipement: "r1".to_owned(),
                chemin_natif: "/x/y".to_owned(),
            }),
            "{texte}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_module_tailf_ncs_et_sans_module() {
    // devices avec tailf-ncs, device et config sans module.
    let c = ch("/tailf-ncs:devices/device[name='r2']/config/ex:a/b[k='v']");
    assert_eq!(
        traduire_chemin(&c),
        Ok(CibleChemin::Equipement {
            equipement: "r2".to_owned(),
            chemin_natif: "/ex:a/b[k='v']".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_nom_avec_apostrophe() {
    let c = ch("/ncs:devices/ncs:device[name=\"o'brien\"]/ncs:config/x[k=\"a'b\"]");
    assert_eq!(
        traduire_chemin(&c),
        Ok(CibleChemin::Equipement {
            equipement: "o'brien".to_owned(),
            chemin_natif: "/x[k=\"a'b\"]".to_owned(),
        })
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-12
#[test]
fn traduction_chemin_config_sans_nom_valide() {
    for texte in [
        "/ncs:devices/ncs:device/ncs:config/x",
        "/ncs:devices/ncs:device/ncs:config",
        "/ncs:devices/ncs:device[name='']/ncs:config/x",
        "/ncs:devices/ncs:device[.='r1']/ncs:config/x",
        "/ncs:devices/ncs:device[id='r1']/ncs:config/x",
    ] {
        let r = traduire_chemin(&ch(texte));
        assert!(
            matches!(&r, Err(ErreurCompat::CheminInvalide { raison, .. }) if !raison.is_empty()),
            "CheminInvalide attendu pour {texte}, obtenu {r:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Provenance et dossier incomplet
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-JUR-2, BRIEF-JUR-3
#[test]
fn provenance_en_tete_obligatoire() {
    let Some(source) = source() else {
        return;
    };
    // Le dossier des vrais modèles passe la même vérification.
    assert_eq!(
        SourceModelesNcs::depuis_dossier(source.dossier()),
        Ok(source)
    );

    let d = DossierTemp::nouveau("sans-entete");
    d.ecrire("tailf-common.yang", &sans_entete("tailf-common"));
    d.ecrire("tailf-ncs.yang", &sans_entete("tailf-ncs"));
    let fichier = fichier_sans_entete(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-common.yang"));

    // tailf-common est bon, tailf-ncs sans en-tête : c'est lui qui est nommé.
    d.ecrire("tailf-common.yang", &coquille("tailf-common"));
    let fichier = fichier_sans_entete(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-ncs.yang"));

    // L'en-tête sur la deuxième ligne ne compte pas : seule la première ligne est lue.
    let mut decale = b"// autre chose\n".to_vec();
    decale.extend_from_slice(&coquille("tailf-ncs"));
    d.ecrire("tailf-ncs.yang", &decale);
    let fichier = fichier_sans_entete(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-ncs.yang"));

    // Un contenu qui n'est pas de l'UTF-8 n'a pas l'en-tête.
    d.ecrire("tailf-ncs.yang", &[0xff, 0xfe, 0x00, 0x41, 0x0a, 0x42]);
    let fichier = fichier_sans_entete(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-ncs.yang"));
}

// exigence: BRIEF-JUR-2, BRIEF-JUR-3
#[test]
fn provenance_comparaison_tolerante() {
    let d = DossierTemp::nouveau("tolerant");
    // BOM initial, apostrophe typographique, espaces et retour chariot en fin de ligne.
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(ENTETE_PROVENANCE.replace('\'', "’").as_bytes());
    bom.extend_from_slice(
        b"  \r\nmodule tailf-common { namespace \"urn:nos:test:c\"; prefix t; }\r\n",
    );
    d.ecrire("tailf-common.yang", &bom);
    d.ecrire("tailf-ncs.yang", &coquille("tailf-ncs"));
    let r = SourceModelesNcs::depuis_dossier(d.chemin());
    assert_eq!(r.as_ref().map(|s| s.dossier()), Ok(d.chemin()));
    // Une ligne qui ne fait que commencer comme l'en-tête n'est pas l'en-tête.
    let mut long = ENTETE_PROVENANCE.as_bytes().to_vec();
    long.extend_from_slice(b" et autre chose\nmodule x {}\n");
    d.ecrire("tailf-common.yang", &long);
    let fichier = fichier_sans_entete(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-common.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn dossier_modeles_incomplet() {
    let Some(_source) = source() else {
        return;
    };
    let d = DossierTemp::nouveau("incomplet");
    d.ecrire("tailf-ncs.yang", &coquille("tailf-ncs"));
    let fichier = fichier_introuvable(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-common.yang"));

    let e = DossierTemp::nouveau("incomplet-ncs");
    e.ecrire("tailf-common.yang", &coquille("tailf-common"));
    let fichier = fichier_introuvable(SourceModelesNcs::depuis_dossier(e.chemin()));
    assert_eq!(fichier, e.chemin().join("tailf-ncs.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn dossier_modeles_absent_ou_vide() {
    let d = DossierTemp::nouveau("absent");
    let absent = d.chemin().join("nexiste-pas");
    let fichier = fichier_introuvable(SourceModelesNcs::depuis_dossier(&absent));
    assert_eq!(fichier, absent);

    // Un fichier vide compte comme manquant.
    d.ecrire("tailf-common.yang", b"");
    d.ecrire("tailf-ncs.yang", &coquille("tailf-ncs"));
    let fichier = fichier_introuvable(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-common.yang"));
}

// exigence: BRIEF-TEST-1
#[test]
fn dossier_modeles_controles_dans_l_ordre() {
    let d = DossierTemp::nouveau("ordre");
    // Existence des deux fichiers avant toute lecture d'en-tête.
    d.ecrire("tailf-common.yang", &sans_entete("tailf-common"));
    let fichier = fichier_introuvable(SourceModelesNcs::depuis_dossier(d.chemin()));
    assert_eq!(fichier, d.chemin().join("tailf-ncs.yang"));
    // Les deux fichiers présents et complets : accepté, dossier gardé tel que donné.
    d.ecrire("tailf-common.yang", &coquille("tailf-common"));
    d.ecrire("tailf-ncs.yang", &coquille("tailf-ncs"));
    let r = SourceModelesNcs::depuis_dossier(d.chemin());
    assert_eq!(r.as_ref().map(|s| s.dossier()), Ok(d.chemin()));
}
