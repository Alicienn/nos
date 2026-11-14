//! Tests d'acceptation WP719T pour l'export local dans Git.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_store::audit::{IdentiteActeur, PorteEntree, ReglesMasquage};
use nos_store::erreurs::ErreurGit;
use nos_store::git_export::{
    ArbreConfig, ConfigExportGit, ExportGit, FileExportGit, IdService, InstantaneConfig,
    ObservateurExport, SourceInstantanes,
};
use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const SCHEMA: &str = r#"
module t-git-export {
  yang-version 1.1; namespace "urn:nos:test:git-export"; prefix tge;
  container systeme {
    leaf nom-hote { type string; }
    leaf mot-de-passe { type string; }
    leaf cle-partagee { type string; }
  }
}
"#;

// exigence: BRIEF-SIG-3
fn contexte() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let constructeur = ConstructeurContexte::nouveau()
            .ajouter_module_texte(SCHEMA, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("module YANG de test invalide: {e:?}"));
        Arc::new(
            constructeur
                .compiler()
                .unwrap_or_else(|e| panic!("compilation du module YANG de test: {e:?}")),
        )
    }))
}

// exigence: BRIEF-SIG-3
fn reussi<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    match resultat {
        Ok(valeur) => valeur,
        Err(erreur) => panic!("{contexte}: {erreur:?}"),
    }
}

// exigence: BRIEF-SEC-5
fn arbre(nom: &str, mot_de_passe: Option<&str>, cle: Option<&str>) -> ArbreDonnees {
    let mut arbre = ArbreDonnees::nouveau(contexte());
    for (chemin, valeur) in [
        ("/t-git-export:systeme/nom-hote", Some(nom)),
        ("/t-git-export:systeme/mot-de-passe", mot_de_passe),
        ("/t-git-export:systeme/cle-partagee", cle),
    ] {
        if let Some(valeur) = valeur {
            let chemin = CheminDonnees::analyser(chemin)
                .unwrap_or_else(|e| panic!("chemin YANG de test: {e:?}"));
            arbre
                .definir_texte(&chemin, valeur)
                .unwrap_or_else(|e| panic!("valeur YANG de test: {e:?}"));
        }
    }
    arbre
}

// exigence: BRIEF-SIG-3
fn temporaire(nom: &str) -> PathBuf {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let numero = COMPTEUR.fetch_add(1, Ordering::Relaxed);
    let horodatage = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    std::env::temp_dir().join(format!("nos-wp719t-{nom}-{horodatage}-{numero}"))
}

// exigence: BRIEF-SIG-3
fn export(nom: &str) -> (ExportGit, PathBuf) {
    let chemin = temporaire(nom);
    let depot = ExportGit::nouveau(ConfigExportGit::nouvelle(chemin.clone()))
        .unwrap_or_else(|e| panic!("création du dépôt de test: {e:?}"));
    (depot, chemin)
}

// exigence: BRIEF-SIG-3
fn acteur() -> IdentiteActeur {
    IdentiteActeur::nouvelle("operateur-test", PorteEntree::Interne)
        .unwrap_or_else(|e| panic!("identité de test: {e:?}"))
}

// exigence: BRIEF-SIG-3
fn instantane(numero: u64, nom: &str) -> InstantaneConfig {
    let mut arbre_config = ArbreConfig::default();
    arbre_config.equipements.insert(
        reussi(
            IdEquipement::nouveau("routeur-test"),
            "identifiant statique valide",
        ),
        Some(arbre(nom, None, None)),
    );
    InstantaneConfig {
        commit: NumeroCommit(numero),
        horodatage: Horodatage(1_800_000_000_000 + numero),
        transaction: Some(format!("txn-{numero}")),
        trace: Some(format!("trace-{numero}")),
        arbre: arbre_config,
    }
}

#[derive(Clone)]
struct SourceFixe {
    instantanes: BTreeMap<u64, InstantaneConfig>,
}

impl SourceInstantanes for SourceFixe {
    // exigence: BRIEF-TEST-6
    fn dernier_commit(&self) -> Result<Option<NumeroCommit>, ErreurGit> {
        Ok(self
            .instantanes
            .keys()
            .next_back()
            .copied()
            .map(NumeroCommit))
    }

    // exigence: BRIEF-TEST-6
    fn instantane(
        &self,
        numero: NumeroCommit,
    ) -> Result<(InstantaneConfig, IdentiteActeur, String), ErreurGit> {
        self.instantanes
            .get(&numero.0)
            .cloned()
            .map(|i| (i, acteur(), format!("export {}", numero.0)))
            .ok_or_else(|| ErreurGit::Source {
                message: format!("instantané de test absent: {}", numero.0),
            })
    }
}

// exigence: BRIEF-TEST-6
fn source_jusqua(nombre: u64) -> SourceFixe {
    SourceFixe {
        instantanes: (1..=nombre)
            .map(|n| (n, instantane(n, &format!("configuration-{n}"))))
            .collect(),
    }
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_trois_transactions_ordonnees() {
    let (depot, _chemin) = export("ordre");
    for n in 1..=3 {
        let resultat = depot
            .exporter(
                &instantane(n, &format!("valeur-{n}")),
                &acteur(),
                &format!("commit {n}"),
            )
            .expect("export de la transaction");
        assert!(resultat.commit_git.is_some());
    }
    let historique = depot.lister(None, 10).expect("lecture de l'historique");
    assert_eq!(historique.len(), 3);
    assert_eq!(
        historique
            .iter()
            .map(|r| r.commit_nos.0)
            .collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(
        depot.dernier_exporte().expect("tête exportée"),
        Some(NumeroCommit(3))
    );
    let depot_git = gix::open(_chemin).expect("ouverture du dépôt avec gix");
    for rapport in &historique {
        let identifiant = rapport
            .commit_git
            .as_deref()
            .expect("chaque transaction modifie la configuration");
        let objet = gix::ObjectId::from_hex(identifiant.as_bytes()).expect("OID valide");
        let commit = depot_git
            .find_object(objet)
            .and_then(|objet| objet.try_into_commit())
            .expect("commit Git lisible");
        let auteur = commit.author().expect("auteur Git");
        let message = commit.message_raw().expect("message Git").to_string();
        assert_eq!(auteur.name.to_string(), "operateur-test");
        assert!(message.contains(&format!("nos-commit: {}", rapport.commit_nos.0)));
        assert!(message.contains(&format!("nos-transaction: txn-{}", rapport.commit_nos.0)));
        assert!(message.contains(&format!("nos-trace: trace-{}", rapport.commit_nos.0)));
    }
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_arborescence_fichiers() {
    let (depot, _chemin) = export("arborescence");
    let mut contenu = instantane(1, "routeur-cible");
    contenu.arbre.services.insert(
        IdService {
            type_service: "liaison".into(),
            instance: "site-a".into(),
        },
        Some(arbre("site-a", None, None)),
    );
    let resultat = depot
        .exporter(&contenu, &acteur(), "ajout ciblé")
        .expect("export");
    assert_eq!(
        resultat.fichiers_modifies,
        vec![
            "equipements/routeur-test.xml",
            "services/liaison/site-a.xml"
        ]
    );
    let fichiers = depot
        .lire_branche("nos-config")
        .expect("lecture des fichiers");
    assert_eq!(fichiers.fichiers.len(), 2);
    assert!(
        fichiers
            .fichiers
            .contains_key("equipements/routeur-test.xml")
    );
    assert!(
        fichiers
            .fichiers
            .contains_key("services/liaison/site-a.xml")
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_determinisme_octets() {
    let (a, _pa) = export("determinisme-a");
    let (b, _pb) = export("determinisme-b");
    let contenu = instantane(7, "meme-configuration");
    let ra = a
        .exporter(&contenu, &acteur(), "même demande")
        .expect("export A");
    let rb = b
        .exporter(&contenu, &acteur(), "même demande")
        .expect("export B");
    let fa = a.lire_branche("nos-config").expect("fichiers A");
    let fb = b.lire_branche("nos-config").expect("fichiers B");
    assert_eq!(fa, fb);
    assert_eq!(ra.commit_git, rb.commit_git);
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_transaction_sans_changement() {
    let (depot, _chemin) = export("sans-changement");
    let initial = instantane(1, "stable");
    assert!(
        depot
            .exporter(&initial, &acteur(), "premier")
            .expect("premier export")
            .commit_git
            .is_some()
    );
    let vide = InstantaneConfig {
        commit: NumeroCommit(2),
        horodatage: Horodatage(2),
        transaction: None,
        trace: None,
        arbre: ArbreConfig::default(),
    };
    let resultat = depot
        .exporter(&vide, &acteur(), "sans delta")
        .expect("export vide");
    assert_eq!(resultat.commit_git, None);
    assert_eq!(depot.lister(None, 10).expect("historique").len(), 1);
}

#[test]
// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
fn test_git_masquage_secrets_absolu() {
    let (depot, _chemin) = export("secrets");
    let mut contenu = instantane(1, "routeur-secret");
    contenu.arbre.equipements.insert(
        reussi(IdEquipement::nouveau("routeur-test"), "identifiant valide"),
        Some(arbre(
            "routeur-secret",
            Some("valeur-confidentielle-a"),
            Some("valeur-confidentielle-b"),
        )),
    );
    let resultat = depot
        .exporter(&contenu, &acteur(), "configuration protégée")
        .expect("export secret");
    assert!(resultat.commit_git.is_some());
    let fichiers = depot.lire_branche("nos-config").expect("lecture branche");
    let xml = String::from_utf8(fichiers.fichiers["equipements/routeur-test.xml"].clone())
        .expect("XML UTF-8");
    assert!(xml.contains("***"));
    assert!(!xml.contains("valeur-confidentielle-a"));
    assert!(!xml.contains("valeur-confidentielle-b"));
}

#[test]
// exigence: BRIEF-TEST-6
fn test_git_rattrapage_apres_arret() {
    let (depot, _chemin) = export("rattrapage");
    let source = source_jusqua(2);
    let rapports = depot.rattraper(&source).expect("rattrapage");
    assert_eq!(
        rapports.iter().map(|r| r.commit_nos.0).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(
        depot.dernier_exporte().expect("tête"),
        Some(NumeroCommit(2))
    );
    assert!(
        depot
            .rattraper(&source)
            .expect("rattrapage idempotent")
            .is_empty()
    );
}

struct EcritureBloquee {
    etat: Arc<(Mutex<(bool, bool)>, Condvar)>,
}

impl ObservateurExport for EcritureBloquee {
    // exigence: BRIEF-SIG-3
    fn avant_ecriture(&self, _commit: NumeroCommit) {
        let (verrou, condvar) = &*self.etat;
        let mut etat = verrou
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        etat.0 = true;
        condvar.notify_all();
        while !etat.1 {
            etat = condvar
                .wait(etat)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

#[tokio::test]
// exigence: BRIEF-SIG-3
async fn test_git_asynchronisme_non_bloquant() {
    let (depot, _chemin) = export("asynchrone");
    let etat = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let depot = Arc::new(depot.avec_observateur(Arc::new(EcritureBloquee {
        etat: Arc::clone(&etat),
    })));
    let source = Arc::new(SourceFixe {
        instantanes: [(1, instantane(1, "arrière-plan"))].into(),
    });
    let file = FileExportGit::demarrer(Arc::clone(&depot), source).expect("démarrage de la file");
    file.soumettre(NumeroCommit(1)).expect("soumission rapide");
    let (verrou, condvar) = &*etat;
    {
        let mut actif = verrou.lock().expect("verrou de test");
        let limite = Instant::now() + Duration::from_secs(2);
        while !actif.0 {
            let restant = limite.saturating_duration_since(Instant::now());
            assert!(!restant.is_zero(), "l'écriture Git de fond n'a pas démarré");
            let (nouveau, resultat) = condvar
                .wait_timeout(actif, restant)
                .expect("attente bornée");
            actif = nouveau;
            assert!(
                !resultat.timed_out() || actif.0,
                "délai d'observation dépassé"
            );
        }
    }
    let debut = Instant::now();
    file.soumettre(NumeroCommit(1))
        .expect("deuxième soumission non bloquante");
    assert!(debut.elapsed() < Duration::from_millis(50));
    {
        let mut actif = verrou.lock().expect("verrou de test");
        actif.1 = true;
        condvar.notify_all();
    }
    file.arreter().await.expect("arrêt propre de la file");
}

#[test]
// exigence: BRIEF-TEST-6
fn test_git_resilience_depot_verrouille() {
    let (depot, chemin) = export("verrouille");
    std::fs::write(chemin.join(".git/index.lock"), b"verrou de test").expect("création du verrou");
    let resultat = depot.exporter(&instantane(1, "apres-verrou"), &acteur(), "essai");
    assert!(matches!(resultat, Err(ErreurGit::Verrouille { .. })));
    assert_eq!(depot.dernier_exporte().expect("tête après échec"), None);
    std::fs::remove_file(chemin.join(".git/index.lock")).expect("libération du verrou");
    assert!(
        depot
            .exporter(&instantane(1, "apres-verrou"), &acteur(), "reprise")
            .is_ok()
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_export_historique_existant() {
    let (depot, _chemin) = export("historique-long");
    let source = source_jusqua(1_000);
    let debut = Instant::now();
    let rapports = depot.rattraper(&source).expect("export de l'historique");
    let duree = debut.elapsed();
    assert_eq!(rapports.len(), 1_000);
    assert_eq!(rapports.first().map(|r| r.commit_nos.0), Some(1));
    assert_eq!(rapports.last().map(|r| r.commit_nos.0), Some(1_000));
    assert!(
        duree < Duration::from_secs(60),
        "export de 1 000 versions trop long: {duree:?}"
    );
}

#[test]
// exigence: BRIEF-SIG-3
fn test_git_rollback_ajoute_commit() {
    let (depot, _chemin) = export("rollback");
    let premier = instantane(1, "configuration-initiale");
    let seconde = instantane(2, "configuration-modifiée");
    depot
        .exporter(&premier, &acteur(), "état initial")
        .expect("premier export");
    depot
        .exporter(&seconde, &acteur(), "modification")
        .expect("second export");
    let retour = InstantaneConfig {
        commit: NumeroCommit(3),
        horodatage: Horodatage(3),
        transaction: Some("txn-retour".into()),
        trace: None,
        arbre: premier.arbre,
    };
    let resultat = depot
        .exporter(&retour, &acteur(), "retour arrière")
        .expect("export du retour");
    assert!(resultat.commit_git.is_some());
    assert_eq!(depot.lister(None, 10).expect("historique additif").len(), 3);
    assert_eq!(
        depot.dernier_exporte().expect("tête après retour"),
        Some(NumeroCommit(3))
    );
    let depot_git = gix::open(_chemin).expect("ouverture du dépôt avec gix");
    let identifiant = resultat.commit_git.expect("OID du commit de retour");
    let commit = depot_git
        .find_object(gix::ObjectId::from_hex(identifiant.as_bytes()).expect("OID valide"))
        .and_then(|objet| objet.try_into_commit())
        .expect("commit de retour lisible");
    assert_eq!(commit.parent_ids().count(), 1);
}

#[test]
// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
fn test_git_interdiction_push_distant() {
    let (depot, chemin) = export("sans-distant");
    let resultat = depot
        .exporter(&instantane(1, "locale"), &acteur(), "local seulement")
        .expect("export local");
    assert!(resultat.commit_git.is_some());
    let config =
        std::fs::read_to_string(chemin.join(".git/config")).expect("configuration Git locale");
    assert!(!config.contains("[remote "));
    assert!(depot.lire_branche("nos-config").is_ok());
}

#[test]
// exigence: BRIEF-PERF-8
fn test_git_limites_preparation_avant_allocation() {
    let mut arbre_config = ArbreConfig::default();
    for n in 0..20_001 {
        let nom = format!("equipement-{n:05}");
        arbre_config.equipements.insert(
            IdEquipement::nouveau(&nom).expect("identifiant généré valide"),
            None,
        );
    }
    let erreur = nos_store::git_export::DisposeFichiers::preparer(
        &arbre_config,
        &ReglesMasquage::par_defaut(),
    )
    .expect_err("la limite de chemins doit être refusée");
    assert!(matches!(erreur, ErreurGit::LimiteDepassee { .. }));

    let schema_charge = r#"
module t-git-charge {
  yang-version 1.1; namespace "urn:nos:test:git-charge"; prefix tgc;
  container charge { list feuille { key id; leaf id { type uint16; } leaf valeur { type string; } } }
}
"#;
    let contexte_charge = Arc::new(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(schema_charge, FormatSource::Yang)
            .expect("module YANG de charge valide")
            .compiler()
            .expect("compilation du module YANG de charge"),
    );
    let construire_arbre_charge = |nombre_feuilles: usize, taille_feuille: usize| {
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&contexte_charge));
        let valeur = "x".repeat(taille_feuille);
        for n in 0..nombre_feuilles {
            let chemin =
                CheminDonnees::analyser(&format!("/t-git-charge:charge/feuille[id='{n}']/valeur"))
                    .expect("chemin de feuille de charge valide");
            arbre
                .definir_texte(&chemin, &valeur)
                .expect("valeur de feuille sous la limite de nos-data");
        }
        arbre
    };

    let mut arbre_config = ArbreConfig::default();
    arbre_config.equipements.insert(
        reussi(
            IdEquipement::nouveau("fichier-trop-grand"),
            "identifiant valide",
        ),
        Some(construire_arbre_charge(17, 1024 * 1024)),
    );
    let erreur = nos_store::git_export::DisposeFichiers::preparer(
        &arbre_config,
        &ReglesMasquage::par_defaut(),
    )
    .expect_err("la limite par fichier doit être refusée");
    assert!(matches!(erreur, ErreurGit::LimiteDepassee { .. }));

    let mut arbre_config = ArbreConfig::default();
    for n in 0..17 {
        let nom = format!("fichier-total-{n:02}");
        arbre_config.equipements.insert(
            reussi(IdEquipement::nouveau(&nom), "identifiant valide"),
            Some(construire_arbre_charge(16, 990_000)),
        );
    }
    let erreur = nos_store::git_export::DisposeFichiers::preparer(
        &arbre_config,
        &ReglesMasquage::par_defaut(),
    )
    .expect_err("la limite totale doit être refusée");
    assert!(matches!(erreur, ErreurGit::LimiteDepassee { .. }));
}
