//! Tests d'acceptation verrouillés (WP120T) : moteur de profils déclaratifs de `nos-connect`.
//!
//! Aucun réseau. Les profils et les `<hello>` de test sont écrits à la main dans
//! `tests/fixtures/profil/` (marque fictive `exemple`, aucun modèle constructeur). Les tests
//! `profil_sros_du_depot_*` et `profil_aucun_secret` lisent le dossier `profils/` du dépôt, écrit
//! par WP120.
//!
//! Là où la spec du paquet et le contrat `contrats/nos-connect/connect.md` divergent, ces tests
//! suivent le contrat (voir le rapport du paquet).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::Capacites;
use nos_connect::profil::{
    NiveauSupport, ProfilEquipement, RegistreProfils, SourceModeles, correspond_motif,
};
use nos_data::arbre::IdDatastore;
use nos_data::defauts::ModeDefauts;
use nos_data::fusion::{OperationParDefaut, Suppression};

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect : le lint du workspace vise aussi les fichiers de tests)
// ---------------------------------------------------------------------------------------

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/profil")
}

fn racine_depot() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn profil_de(nom: &str) -> ProfilEquipement {
    match ProfilEquipement::charger(&fixtures().join(nom)) {
        Ok(p) => p,
        Err(e) => panic!("chargement de {nom} : {e}"),
    }
}

fn erreur_de<T: std::fmt::Debug>(
    resultat: Result<T, ErreurConnexion>,
    contexte: &str,
) -> ErreurConnexion {
    match resultat {
        Ok(v) => panic!("{contexte} : succès inattendu ({v:?})"),
        Err(e) => e,
    }
}

fn capacites_de(nom: &str) -> Capacites {
    let octets = match fs::read(fixtures().join(nom)) {
        Ok(o) => o,
        Err(e) => panic!("fixture illisible {nom} : {e}"),
    };
    match Capacites::depuis_hello_xml(&octets) {
        Ok(c) => c,
        Err(e) => panic!("hello {nom} : {e}"),
    }
}

fn registre_de(noms: &[&str]) -> RegistreProfils {
    let mut registre = RegistreProfils::nouveau();
    for nom in noms {
        if let Err(e) = registre.ajouter(profil_de(nom)) {
            panic!("ajout de {nom} au registre : {e}");
        }
    }
    registre
}

/// Tous les fichiers sous `racine` (récursif, ordre stable). Un dossier absent donne une liste vide.
fn fichiers_sous(racine: &Path) -> Vec<PathBuf> {
    let mut resultat = Vec::new();
    let mut a_voir = vec![racine.to_path_buf()];
    while let Some(dossier) = a_voir.pop() {
        let Ok(entrees) = fs::read_dir(&dossier) else {
            continue;
        };
        for entree in entrees.flatten() {
            let chemin = entree.path();
            if chemin.is_dir() {
                a_voir.push(chemin);
            } else {
                resultat.push(chemin);
            }
        }
    }
    resultat.sort();
    resultat
}

/// Lignes `clé: valeur` d'un texte YAML dont le nom de clé évoque un secret et dont la valeur est
/// littérale (ni vide, ni `~`, ni `null`).
fn secrets_litteraux(texte: &str) -> Vec<String> {
    let mut trouves = Vec::new();
    for ligne in texte.lines() {
        let sans_commentaire = ligne.split(" #").next().unwrap_or("");
        let ligne_nue = sans_commentaire.trim().trim_start_matches("- ");
        let Some((cle, valeur)) = ligne_nue.split_once(':') else {
            continue;
        };
        let cle = cle
            .trim()
            .trim_matches(|c| c == '"' || c == '\'')
            .to_lowercase();
        let valeur = valeur.trim().trim_matches(|c| c == '"' || c == '\'');
        let evoque_un_secret = ["password", "mot_de_passe", "secret", "cle"]
            .iter()
            .any(|mot| cle.contains(mot));
        let litterale = !valeur.is_empty() && valeur != "~" && valeur != "null";
        if evoque_un_secret && litterale {
            trouves.push(ligne.trim().to_owned());
        }
    }
    trouves
}

// ---------------------------------------------------------------------------------------
// Chargement et validation du format
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn profil_valide_charge() {
    let p = profil_de("valide.yaml");
    assert_eq!(p.nom, "exemple");
    assert_eq!(p.marque, "exemple");
    assert_eq!(p.modele, "routeur-x1000");
    assert_eq!(p.famille, "routeur-x");
    assert_eq!(
        p.versions_logiciel,
        vec!["1.2".to_owned(), "1.3".to_owned()]
    );
    assert_eq!(p.niveau_support, NiveauSupport::Communautaire);
    assert_eq!(
        p.reconnaissance,
        vec![
            "urn:example:conf*".to_owned(),
            "urn:ietf:params:netconf:capability:candidate:1.0".to_owned()
        ]
    );
    assert_eq!(p.modules.source, SourceModeles::GetSchema);
    assert_eq!(p.modules.depart, vec!["example-conf".to_owned()]);
    assert_eq!(p.modules.inclure, vec!["example-*".to_owned()]);
    assert_eq!(p.modules.exclure, vec!["example-debug".to_owned()]);
    assert_eq!(
        p.fonctionnalites.get("example-conf"),
        Some(&vec!["ipv6".to_owned(), "vlan".to_owned()])
    );
    assert_eq!(p.datastore_cible, IdDatastore::Candidate);
    assert!(p.verrouiller);
    assert!(p.valider_avant_commit);
    assert_eq!(p.suppression, Suppression::Delete);
    assert_eq!(p.operation_par_defaut, OperationParDefaut::Remplacement);
    assert_eq!(p.mode_defauts, None);
    assert_eq!(
        p.filtres_lecture,
        vec![r#"<conf xmlns="urn:example:conf"/>"#.to_owned()]
    );
    assert_eq!(p.delais.connexion, Duration::from_secs(7));
    assert_eq!(p.delais.reponse, Duration::from_secs(42));
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_valeurs_omises_prennent_le_defaut_du_contrat() {
    let p = profil_de("minimal.yaml");
    assert_eq!(p.versions_logiciel, Vec::<String>::new());
    assert_eq!(p.modules.source, SourceModeles::GetSchema);
    assert!(p.modules.inclure.is_empty());
    assert!(p.modules.exclure.is_empty());
    assert!(p.fonctionnalites.is_empty());
    assert!(p.verrouiller);
    assert!(p.valider_avant_commit);
    assert_eq!(p.suppression, Suppression::Delete);
    assert_eq!(p.operation_par_defaut, OperationParDefaut::Fusion);
    assert_eq!(p.mode_defauts, None);
    assert_eq!(p.delais.connexion, Duration::from_secs(10));
    assert_eq!(p.delais.reponse, Duration::from_secs(60));
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_champ_obligatoire_manquant() {
    let chemin = fixtures().join("manque_cible.yaml");
    let e = erreur_de(ProfilEquipement::charger(&chemin), "profil sans cible");
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e:?}");
    let texte = e.to_string();
    assert!(
        texte.contains("datastore_cible"),
        "champ non nommé : {texte}"
    );
    assert!(
        texte.contains("manque_cible.yaml"),
        "fichier non nommé : {texte}"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_modele_obligatoire() {
    let sans_modele = "nom: x\nmarque: exemple\nfamille: f\nniveau_support: simulateur\n\
        reconnaissance: [\"urn:x*\"]\nmodules:\n  depart: [\"x-conf\"]\n\
        datastore_cible: running\nfiltres_lecture:\n  - '<x xmlns=\"urn:x\"/>'\n";
    let e = erreur_de(
        ProfilEquipement::depuis_yaml(sans_modele),
        "profil sans modele",
    );
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e:?}");
    assert!(e.to_string().contains("modele"), "champ non nommé : {e}");
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_champ_inconnu_refuse() {
    let chemin = fixtures().join("champ_inconnu.yaml");
    let e = erreur_de(ProfilEquipement::charger(&chemin), "profil à champ inconnu");
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e:?}");
    assert!(
        e.to_string().contains("couleur_preferee"),
        "champ non nommé : {e}"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_valeur_invalide() {
    let chemin = fixtures().join("valeur_invalide.yaml");
    let e = erreur_de(ProfilEquipement::charger(&chemin), "cible bureau");
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e:?}");
    let texte = e.to_string();
    assert!(texte.contains("bureau"), "valeur reçue absente : {texte}");
    assert!(
        texte.contains("running"),
        "valeurs permises absentes : {texte}"
    );
    assert!(
        texte.contains("candidate"),
        "valeurs permises absentes : {texte}"
    );
}

// exigence: BRIEF-PROD-5
#[test]
fn profil_niveau_support_inconnu() {
    let chemin = fixtures().join("niveau_inconnu.yaml");
    let e = erreur_de(ProfilEquipement::charger(&chemin), "niveau inconnu");
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e:?}");
    let texte = e.to_string();
    assert!(
        texte.contains("or-massif"),
        "valeur reçue absente : {texte}"
    );
    for permis in ["certifie", "simulateur", "communautaire"] {
        assert!(
            texte.contains(permis),
            "niveau permis {permis} absent : {texte}"
        );
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_motifs_avec_etoile() {
    assert!(correspond_motif(
        "urn:ex:conf*",
        "urn:ex:conf?module=ex&revision=2024-01-10"
    ));
    assert!(correspond_motif("*", ""));
    assert!(correspond_motif("ex-*", "ex-"));
    assert!(!correspond_motif("ex-*", "autre-ex"));
    assert!(!correspond_motif("ex-conf", "ex-conf-plus"));
}

// ---------------------------------------------------------------------------------------
// Reconnaissance par le <hello>
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn profil_reconnaissance_par_hello() {
    let registre = registre_de(&["valide.yaml"]);
    let capacites = capacites_de("hello_exemple.xml");
    let choisi = match registre.reconnaitre(&capacites) {
        Ok(p) => p,
        Err(e) => panic!("reconnaissance : {e}"),
    };
    assert_eq!(choisi.nom, "exemple");
    assert!(choisi.reconnait(&capacites));
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_reconnaissance_exige_tous_les_motifs() {
    let p = profil_de("valide.yaml");
    let sans_candidate = capacites_de("hello_sans_candidate.xml");
    assert!(!p.reconnait(&sans_candidate));
    assert!(p.reconnait(&capacites_de("hello_exemple.xml")));
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_aucun_profil_reconnu() {
    let registre = registre_de(&["valide.yaml", "valide_bis.yaml"]);
    let capacites = capacites_de("hello_inconnu.xml");
    let e = erreur_de(
        registre.reconnaitre(&capacites).map(|p| p.nom.clone()),
        "hello inconnu",
    );
    match e {
        ErreurConnexion::AucunProfilReconnu { essayes } => {
            assert_eq!(
                essayes,
                vec!["exemple".to_owned(), "exemple-bis".to_owned()]
            );
        }
        autre => panic!("variante inattendue : {autre:?}"),
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_deux_profils_reconnus() {
    let registre = registre_de(&["valide_bis.yaml", "valide.yaml"]);
    let capacites = capacites_de("hello_exemple.xml");
    let e = erreur_de(
        registre.reconnaitre(&capacites).map(|p| p.nom.clone()),
        "deux profils",
    );
    match e {
        ErreurConnexion::ProfilsAmbigus { candidats } => {
            assert_eq!(
                candidats,
                vec!["exemple".to_owned(), "exemple-bis".to_owned()]
            );
        }
        autre => panic!("variante inattendue : {autre:?}"),
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_registre_refuse_deux_fois_le_meme_nom() {
    let mut registre = registre_de(&["valide.yaml"]);
    let e = erreur_de(registre.ajouter(profil_de("valide.yaml")), "doublon");
    assert!(matches!(e, ErreurConnexion::ProfilInvalide { .. }), "{e:?}");
    assert_eq!(registre.noms(), vec!["exemple"]);
}

// ---------------------------------------------------------------------------------------
// Réglages effectifs
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
#[test]
fn profil_reglages_ecriture() {
    let p = profil_de("valide.yaml");
    let capacites = capacites_de("hello_exemple.xml");
    let r = match p.reglages_effectifs(&capacites) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.cible, IdDatastore::Candidate);
    assert!(r.verrouiller);
    assert!(r.valider);
    assert_eq!(r.suppression, Suppression::Delete);
    assert_eq!(r.operation_par_defaut, OperationParDefaut::Remplacement);
    assert_eq!(r.filtres_lecture, p.filtres_lecture);
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_validate_absent_du_hello() {
    let p = profil_de("valide.yaml");
    let capacites = capacites_de("hello_sans_validate.xml");
    let r = match p.reglages_effectifs(&capacites) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert!(!r.valider);
    assert_eq!(r.cible, IdDatastore::Candidate);
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_cible_absente_du_hello() {
    let p = profil_de("valide.yaml");
    let capacites = capacites_de("hello_sans_candidate.xml");
    let e = erreur_de(p.reglages_effectifs(&capacites), "candidate absente");
    match e {
        ErreurConnexion::ProfilIncompatible { profil, raison } => {
            assert_eq!(profil, "exemple");
            assert!(!raison.is_empty());
        }
        autre => panic!("variante inattendue : {autre:?}"),
    }
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_cible_running_sans_writable_running() {
    let p = profil_de("cible_running.yaml");
    let capacites = capacites_de("hello_exemple.xml");
    let e = erreur_de(p.reglages_effectifs(&capacites), "running non inscriptible");
    assert!(
        matches!(e, ErreurConnexion::ProfilIncompatible { .. }),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Valeurs par défaut (RFC 6243)
// ---------------------------------------------------------------------------------------

// exigence: RFC6243-2-MUST-1, RFC6243-4.3-MUST-1, NSO-DEVICE-DEFAUTS-06
#[test]
fn profil_valeurs_par_defaut_du_hello() {
    let p = profil_de("valide.yaml");
    assert_eq!(p.mode_defauts, None);
    let r = match p.reglages_effectifs(&capacites_de("hello_exemple.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.mode_defauts, ModeDefauts::Reduire);
    let r2 = match p.reglages_effectifs(&capacites_de("hello_defauts_explicite.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r2.mode_defauts, ModeDefauts::Explicite);
}

// exigence: RFC6243-2-MUST-1
#[test]
fn profil_valeurs_par_defaut_sans_declaration() {
    let p = profil_de("valide.yaml");
    let r = match p.reglages_effectifs(&capacites_de("hello_sans_defauts.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.mode_defauts, ModeDefauts::Explicite);
}

// exigence: RFC6243-2-MUST-1, NSO-DEVICE-DEFAUTS-01
#[test]
fn profil_valeurs_par_defaut_forcees() {
    let p = profil_de("defauts_forces.yaml");
    assert_eq!(p.mode_defauts, Some(ModeDefauts::RapporterTout));
    let r = match p.reglages_effectifs(&capacites_de("hello_defauts_explicite.xml")) {
        Ok(r) => r,
        Err(e) => panic!("réglages : {e}"),
    };
    assert_eq!(r.mode_defauts, ModeDefauts::RapporterTout);
}

// exigence: RFC6243-4.3-MUST-1
#[test]
fn profil_capacite_defauts_mal_formee_est_refusee() {
    let octets = match fs::read(fixtures().join("hello_defauts_mal_forme.xml")) {
        Ok(o) => o,
        Err(e) => panic!("fixture illisible : {e}"),
    };
    let resultat = Capacites::depuis_hello_xml(&octets);
    assert!(
        resultat.is_err(),
        "capacité with-defaults mal formée acceptée : {resultat:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Profil Nokia SR OS du dépôt (écrit par WP120)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3, BRIEF-PROD-5
#[test]
fn profil_sros_du_depot_valide() {
    let dossier = racine_depot().join("profils/nokia-sros");
    let p = match ProfilEquipement::charger(&dossier) {
        Ok(p) => p,
        Err(e) => panic!("profil du dépôt : {e}"),
    };
    let capacites = capacites_de("hello_sros_reduit.xml");
    assert!(p.reconnait(&capacites));
    assert_eq!(p.nom, "nokia-sros");
    assert_eq!(p.marque, "nokia");
    assert_eq!(p.modele, "sr-os");
    assert!(
        p.versions_logiciel.iter().any(|v| v == "25.10.R2"),
        "{:?}",
        p.versions_logiciel
    );
    assert_eq!(p.datastore_cible, IdDatastore::Candidate);
    assert_eq!(p.niveau_support, NiveauSupport::Simulateur);
    assert_eq!(p.niveau_support.etiquette(), "testé sur simulateur");
    let registre = match RegistreProfils::depuis_repertoire(&racine_depot().join("profils")) {
        Ok(r) => r,
        Err(e) => panic!("registre du dépôt : {e}"),
    };
    let reconnu = match registre.reconnaitre(&capacites) {
        Ok(p) => p.nom.clone(),
        Err(e) => panic!("reconnaissance du SR OS : {e}"),
    };
    assert_eq!(reconnu, "nokia-sros");
}

// exigence: BRIEF-JUR-5
#[test]
fn profil_sros_du_depot_sans_modele_constructeur() {
    let profils = racine_depot().join("profils");
    assert!(
        profils.join("nokia-sros/profil.yaml").is_file(),
        "profil du dépôt absent"
    );
    let fichiers: Vec<PathBuf> = fichiers_sous(&profils)
        .into_iter()
        .chain(fichiers_sous(&fixtures()))
        .collect();
    let yang: Vec<&PathBuf> = fichiers
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "yang" || e == "yin"))
        .collect();
    assert!(yang.is_empty(), "modèle YANG dans le dépôt : {yang:?}");
    let avec_module: Vec<&PathBuf> = fichiers
        .iter()
        .filter(|f| fs::read_to_string(f).is_ok_and(|t| t.contains("module nokia-")))
        .collect();
    assert!(
        avec_module.is_empty(),
        "texte de module Nokia dans : {avec_module:?}"
    );
}

// exigence: BRIEF-PROD-3
#[test]
fn profil_aucun_secret() {
    // Le détecteur reconnaît bien ce qu'il doit refuser.
    assert!(!secrets_litteraux("mot_de_passe: abc").is_empty());
    assert!(!secrets_litteraux("  cle_privee: \"x\"").is_empty());
    assert!(secrets_litteraux("mot_de_passe: ~\nnom: ok").is_empty());

    let profils = racine_depot().join("profils");
    assert!(
        profils.join("nokia-sros/profil.yaml").is_file(),
        "profil du dépôt absent"
    );
    let mut fautifs = Vec::new();
    for fichier in fichiers_sous(&profils)
        .into_iter()
        .chain(fichiers_sous(&fixtures()))
    {
        if fichier
            .extension()
            .is_some_and(|e| e == "yaml" || e == "yml")
        {
            let texte = fs::read_to_string(&fichier).unwrap_or_default();
            for ligne in secrets_litteraux(&texte) {
                fautifs.push(format!("{} : {ligne}", fichier.display()));
            }
        }
    }
    assert!(
        fautifs.is_empty(),
        "secret littéral dans un profil : {fautifs:?}"
    );
}
