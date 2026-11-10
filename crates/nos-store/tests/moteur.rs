//! Tests d'acceptation (WP116T) : moteur de stockage `Magasin` de `nos_store::moteur`.
//!
//! Les tests suivent le contrat accepté (`contrats/nos-store/store.md`) : une écriture est un
//! commit (`valider_commit` ou `TransactionEcriture`), pas une écriture directe de config. Le module
//! YANG est inventé pour ces tests. Les tests de durabilité utilisent des dossiers temporaires
//! nettoyés à la fin (`Dossier`).
//!
//! Là où la spec WP116T et le contrat divergent, le test suit le contrat :
//! - double ouverture : le contrat (§6.8) rend `Moteur`, pas une variante « base déjà ouverte » ;
//! - dernier index du journal : `dernier_commit()` rend `None` pour un journal vide (pas 0) ;
//! - fichier de taille 0 : c'est une base neuve (§5, `ouvrir`).

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::VERSION_FORMAT;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    OptionsMagasin,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const T_STORE: &str = r#"
module t-store {
  yang-version 1.1; namespace "urn:nos:test:store"; prefix ts;
  container systeme {
    leaf nom-hote { type string; }
    leaf actif { type boolean; }
    container ntp { presence "ntp actif"; leaf serveur { type string; } }
  }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf mtu { type uint16; }
    leaf boucle { type empty; }
    leaf-list groupes { type string; ordered-by user; }
    leaf-list etiquettes { type string; }
  }
}
"#;

const T_AUTRE: &str = r#"
module t-autre {
  yang-version 1.1; namespace "urn:nos:test:autre"; prefix tx;
  container extra { leaf valeur { type string; } }
}
"#;

fn reussi<T, E: Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn erreur<T: Debug, E>(r: Result<T, E>, quoi: &str) -> E {
    match r {
        Err(e) => e,
        Ok(v) => panic!("{quoi} : succès inattendu ({v:?})"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        Arc::new(reussi(b.compiler(), "compilation de t-store"))
    }))
}

/// Contexte d'empreinte différente de `ctx()`.
fn ctx_autre() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        let b = reussi(
            b.ajouter_module_texte(T_AUTRE, FormatSource::Yang),
            "module t-autre",
        );
        Arc::new(reussi(b.compiler(), "compilation de t-store + t-autre"))
    }))
}

fn id(texte: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(texte), "identifiant d'équipement")
}

fn arbre(noeuds: &[(&str, Option<&str>)]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (chemin, valeur) in noeuds {
        let c = reussi(CheminDonnees::analyser(chemin), chemin);
        match valeur {
            Some(texte) => reussi(a.definir_texte(&c, texte), chemin),
            None => {
                let _ = reussi(a.creer(&c), chemin);
            }
        }
    }
    a
}

/// Config de `r1`, première version : trois feuilles.
fn r1_v1() -> ArbreDonnees {
    arbre(&[
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:systeme/actif", Some("true")),
        ("/t-store:interface[nom='eth0']/mtu", Some("1500")),
    ])
}

/// Config de `r1`, seconde version (différente de la première).
fn r1_v2() -> ArbreDonnees {
    arbre(&[
        ("/t-store:systeme/nom-hote", Some("r1-bis")),
        ("/t-store:interface[nom='eth0']/mtu", Some("9000")),
        ("/t-store:interface[nom='eth1']/boucle", None),
        ("/t-store:interface[nom='eth1']/groupes[.='b']", None),
        ("/t-store:interface[nom='eth1']/groupes[.='a']", None),
    ])
}

fn r2_v1() -> ArbreDonnees {
    arbre(&[("/t-store:systeme/nom-hote", Some("r2"))])
}

fn r2_v2() -> ArbreDonnees {
    arbre(&[
        ("/t-store:systeme/nom-hote", Some("r2")),
        ("/t-store:systeme/ntp", None),
    ])
}

fn fiche_de(equipement: &str) -> Vec<u8> {
    format!("fiche-{equipement}").into_bytes()
}

fn commit(changements: Vec<ChangementEquipement>) -> NouveauCommit {
    NouveauCommit {
        auteur: "alice".to_owned(),
        message: "test".to_owned(),
        horodatage: Horodatage(1_000),
        changements,
    }
}

/// Premier commit d'un équipement : sa fiche et sa config, dans un seul commit.
fn changements_initiaux(equipement: &str, config: &ArbreDonnees) -> Vec<ChangementEquipement> {
    let vide = ArbreDonnees::nouveau(ctx());
    vec![
        ChangementEquipement::Fiche {
            equipement: id(equipement),
            fiche: Some(fiche_de(equipement)),
        },
        ChangementEquipement::Config {
            equipement: id(equipement),
            base: None,
            difference: reussi(diff(&vide, config), "différence depuis l'arbre vide"),
        },
    ]
}

fn changement_suite(
    equipement: &str,
    base: u64,
    ancien: &ArbreDonnees,
    nouveau: &ArbreDonnees,
) -> ChangementEquipement {
    ChangementEquipement::Config {
        equipement: id(equipement),
        base: Some(NumeroCommit(base)),
        difference: reussi(diff(ancien, nouveau), "différence entre deux versions"),
    }
}

fn ecrire_initial(m: &Magasin, equipement: &str, config: &ArbreDonnees) -> NumeroCommit {
    reussi(
        m.valider_commit(commit(changements_initiaux(equipement, config))),
        "premier commit",
    )
}

fn ecrire_suite(
    m: &Magasin,
    equipement: &str,
    base: u64,
    ancien: &ArbreDonnees,
    nouveau: &ArbreDonnees,
) -> NumeroCommit {
    reussi(
        m.valider_commit(commit(vec![changement_suite(
            equipement, base, ancien, nouveau,
        )])),
        "commit suivant",
    )
}

/// Vérifie que la config lue de `equipement` est `attendu`, à la version `version`.
fn verifier_config(m: &Magasin, equipement: &str, attendu: &ArbreDonnees, version: u64) {
    let lue = reussi(
        m.lire_config(&id(equipement), &ctx()),
        "lecture de la config",
    );
    let lue = lue.unwrap_or_else(|| panic!("config de {equipement} absente"));
    assert!(
        lue.arbre == *attendu,
        "config de {equipement} différente de celle écrite"
    );
    assert_eq!(
        lue.version,
        NumeroCommit(version),
        "version de {equipement}"
    );
    assert_eq!(
        lue.empreinte_schema,
        ctx().empreinte(),
        "empreinte de {equipement}"
    );
}

fn config_absente(m: &Magasin, equipement: &str) -> bool {
    reussi(
        m.lire_config(&id(equipement), &ctx()),
        "lecture de la config",
    )
    .is_none()
}

static COMPTEUR: AtomicU64 = AtomicU64::new(0);

/// Dossier temporaire unique, supprimé à la destruction.
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Dossier {
        let n = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let chemin =
            std::env::temp_dir().join(format!("nos-store-moteur-{}-{n}-{t}", std::process::id()));
        reussi(
            std::fs::create_dir_all(&chemin),
            "création du dossier temporaire",
        );
        Dossier(chemin)
    }

    fn fichier(&self, nom: &str) -> PathBuf {
        self.0.join(nom)
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Ferme (détruit) une valeur.
fn fermer<T>(_valeur: T) {}

fn ouvrir(chemin: &std::path::Path) -> Result<Magasin, ErreurStockage> {
    Magasin::ouvrir(chemin, OptionsMagasin::default())
}

/// Octets pseudo-aléatoires reproductibles (xorshift64, graine fixe).
fn octets_pseudo_aleatoires(graine: u64, n: usize) -> Vec<u8> {
    let mut x = graine;
    let mut sortie = Vec::with_capacity(n);
    for _ in 0..n {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        sortie.push((x >> 24) as u8);
    }
    sortie
}

fn est_refus_de_fichier(e: &ErreurStockage) -> bool {
    matches!(
        e,
        ErreurStockage::Moteur { .. }
            | ErreurStockage::Corrompu { .. }
            | ErreurStockage::FormatInconnu { .. }
    )
}

// exigence: BRIEF-TECH-7
#[test]
fn moteur_base_neuve_vide() {
    let d = Dossier::nouveau();
    let chemin = d.fichier("base.nos");
    let m = reussi(ouvrir(&chemin), "ouverture dans un dossier vide");
    assert!(
        chemin.is_file(),
        "le fichier de la base doit exister après l'ouverture"
    );
    assert!(reussi(m.equipements(), "equipements").is_empty());
    assert!(reussi(m.fiches(), "fiches").is_empty());
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    let instantane = reussi(m.lecture(), "lecture");
    assert_eq!(reussi(instantane.dernier_commit(), "dernier_commit"), None);
    // Le journal vide est cohérent avec l'état vide (S1).
    reussi(
        m.reconstruire_depuis_journal(&ctx()),
        "reconstruction du journal vide",
    );
    fermer(instantane);
    fermer(m);
    // Une base neuve se rouvre telle quelle : la création est complète, pas à moitié faite.
    let m = reussi(ouvrir(&chemin), "réouverture d'une base neuve");
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    assert!(reussi(m.equipements(), "equipements").is_empty());
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn moteur_ecrire_puis_lire() {
    let d = Dossier::nouveau();
    let m = reussi(ouvrir(&d.fichier("base.nos")), "ouverture");
    let ecrit = r1_v1();
    let numero = ecrire_initial(&m, "r1", &ecrit);
    assert_eq!(numero, NumeroCommit(1));
    verifier_config(&m, "r1", &ecrit, 1);
    assert_eq!(
        reussi(m.lire_fiche(&id("r1")), "fiche"),
        Some(fiche_de("r1"))
    );
    assert_eq!(reussi(m.equipements(), "equipements"), vec![id("r1")]);
    assert_eq!(
        reussi(m.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(1))
    );
    // Une seconde écriture remplace la config et fait avancer la version.
    let nouvelle = r1_v2();
    let numero = ecrire_suite(&m, "r1", 1, &ecrit, &nouvelle);
    assert_eq!(numero, NumeroCommit(2));
    verifier_config(&m, "r1", &nouvelle, 2);
    reussi(
        m.reconstruire_depuis_journal(&ctx()),
        "S1 après deux commits",
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn moteur_persistance_apres_reouverture() {
    let d = Dossier::nouveau();
    let chemin = d.fichier("base.nos");
    let r1 = r1_v1();
    let r2 = r2_v1();
    {
        let m = reussi(ouvrir(&chemin), "ouverture");
        assert_eq!(ecrire_initial(&m, "r1", &r1), NumeroCommit(1));
        assert_eq!(ecrire_initial(&m, "r2", &r2), NumeroCommit(2));
    }
    let m = reussi(ouvrir(&chemin), "réouverture du même fichier");
    verifier_config(&m, "r1", &r1, 1);
    verifier_config(&m, "r2", &r2, 2);
    assert_eq!(
        reussi(m.lire_fiche(&id("r1")), "fiche"),
        Some(fiche_de("r1"))
    );
    assert_eq!(
        reussi(m.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(2))
    );
    assert_eq!(
        reussi(m.equipements(), "equipements"),
        vec![id("r1"), id("r2")]
    );
    reussi(
        m.reconstruire_depuis_journal(&ctx()),
        "S1 après réouverture",
    );
    // La numérotation continue sans trou après la réouverture.
    assert_eq!(ecrire_suite(&m, "r1", 1, &r1, &r1_v2()), NumeroCommit(3));
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn moteur_abandon_sans_effet() {
    let d = Dossier::nouveau();
    let m = reussi(ouvrir(&d.fichier("base.nos")), "ouverture");
    // Transaction détruite sans validation.
    {
        let mut t = reussi(m.ecriture(), "ouverture d'une transaction d'écriture");
        assert_eq!(t.numero(), NumeroCommit(1));
        for c in changements_initiaux("r1", &r1_v1()) {
            reussi(t.ajouter(c), "ajout d'un changement");
        }
        // Rien n'est visible avant la validation.
        assert!(config_absente(&m, "r1"));
        assert_eq!(reussi(m.lire_fiche(&id("r1")), "fiche"), None);
        assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    }
    assert!(config_absente(&m, "r1"));
    assert_eq!(reussi(m.lire_fiche(&id("r1")), "fiche"), None);
    assert!(reussi(m.equipements(), "equipements").is_empty());
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    // Transaction abandonnée explicitement.
    {
        let mut t = reussi(m.ecriture(), "ouverture d'une transaction d'écriture");
        for c in changements_initiaux("r1", &r1_v1()) {
            reussi(t.ajouter(c), "ajout d'un changement");
        }
        t.abandonner();
    }
    assert!(config_absente(&m, "r1"));
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    // Les abandons n'ont consommé aucun numéro (M3).
    assert_eq!(ecrire_initial(&m, "r1", &r1_v1()), NumeroCommit(1));
    verifier_config(&m, "r1", &r1_v1(), 1);
    // Une transaction validée devient visible, avec le numéro annoncé.
    let mut t = reussi(m.ecriture(), "ouverture d'une transaction d'écriture");
    assert_eq!(t.numero(), NumeroCommit(2));
    for c in changements_initiaux("r2", &r2_v1()) {
        reussi(t.ajouter(c), "ajout d'un changement");
    }
    assert!(config_absente(&m, "r2"));
    let numero = reussi(
        t.valider("alice".to_owned(), "deuxième".to_owned(), Horodatage(2_000)),
        "validation",
    );
    assert_eq!(numero, NumeroCommit(2));
    verifier_config(&m, "r2", &r2_v1(), 2);
    reussi(m.reconstruire_depuis_journal(&ctx()), "S1 après abandons");
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn moteur_lecteur_voit_instantane() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    let v1 = r1_v1();
    assert_eq!(ecrire_initial(&m, "r1", &v1), NumeroCommit(1));
    let lecteur = reussi(m.lecture(), "ouverture d'un lecteur");
    let numero = std::thread::scope(|s| {
        let h = s.spawn(|| {
            let ancien = r1_v1();
            let nouveau = r1_v2();
            ecrire_suite(&m, "r1", 1, &ancien, &nouveau)
        });
        match h.join() {
            Ok(n) => n,
            Err(_) => panic!("le fil d'écriture a paniqué"),
        }
    });
    assert_eq!(numero, NumeroCommit(2));
    // Le lecteur ouvert avant l'écriture voit l'état d'avant, tout entier.
    let ancien = reussi(
        lecteur.lire_config(&id("r1"), &ctx()),
        "lecture dans l'instantané",
    );
    let ancien = ancien.unwrap_or_else(|| panic!("config absente de l'instantané"));
    assert!(ancien.arbre == v1, "l'instantané doit rester figé");
    assert_eq!(ancien.version, NumeroCommit(1));
    assert_eq!(
        reussi(lecteur.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(1))
    );
    assert_eq!(
        reussi(lecteur.lire_fiche(&id("r1")), "fiche"),
        Some(fiche_de("r1"))
    );
    // Un nouveau lecteur voit la nouvelle config.
    verifier_config(&m, "r1", &r1_v2(), 2);
    let neuf = reussi(m.lecture(), "nouveau lecteur");
    assert_eq!(
        reussi(neuf.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(2))
    );
    let neuf = reussi(neuf.lire_config(&id("r1"), &ctx()), "lecture");
    let neuf = neuf.unwrap_or_else(|| panic!("config absente"));
    assert!(neuf.arbre == r1_v2());
    // Le lecteur ancien est toujours figé après toutes ces lectures.
    assert_eq!(
        reussi(lecteur.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(1))
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn moteur_equipement_absent() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    // Base vide : « absent », pas une erreur.
    assert!(config_absente(&m, "jamais-ecrit"));
    assert_eq!(reussi(m.lire_fiche(&id("jamais-ecrit")), "fiche"), None);
    // Base non vide : un autre équipement reste absent.
    ecrire_initial(&m, "r1", &r1_v1());
    assert!(config_absente(&m, "jamais-ecrit"));
    assert_eq!(reussi(m.lire_fiche(&id("jamais-ecrit")), "fiche"), None);
    let lecteur = reussi(m.lecture(), "lecture");
    assert!(reussi(lecteur.lire_config(&id("jamais-ecrit"), &ctx()), "lecture").is_none());
    assert_eq!(
        reussi(lecteur.lire_fiche(&id("jamais-ecrit")), "fiche"),
        None
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn moteur_deux_equipements_independants() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    let (r1, r2) = (r1_v1(), r2_v1());
    assert_eq!(ecrire_initial(&m, "r1", &r1), NumeroCommit(1));
    assert_eq!(ecrire_initial(&m, "r2", &r2), NumeroCommit(2));
    verifier_config(&m, "r1", &r1, 1);
    verifier_config(&m, "r2", &r2, 2);
    // Modifier r2 ne change pas r1.
    let r2b = r2_v2();
    assert_eq!(ecrire_suite(&m, "r2", 2, &r2, &r2b), NumeroCommit(3));
    verifier_config(&m, "r1", &r1, 1);
    verifier_config(&m, "r2", &r2b, 3);
    assert_eq!(
        reussi(m.lire_fiche(&id("r1")), "fiche"),
        Some(fiche_de("r1"))
    );
    assert_eq!(
        reussi(m.lire_fiche(&id("r2")), "fiche"),
        Some(fiche_de("r2"))
    );
    // Modifier r1 ne change pas r2.
    let r1b = r1_v2();
    assert_eq!(ecrire_suite(&m, "r1", 1, &r1, &r1b), NumeroCommit(4));
    verifier_config(&m, "r1", &r1b, 4);
    verifier_config(&m, "r2", &r2b, 3);
}

// exigence: BRIEF-TEST-3
#[test]
fn moteur_listes_triees() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    for nom in ["r2", "r10", "r1"] {
        ecrire_initial(&m, nom, &r2_v1());
    }
    // Ordre des octets du texte de l'identifiant.
    assert_eq!(
        reussi(m.equipements(), "equipements"),
        vec![id("r1"), id("r10"), id("r2")]
    );
    let fiches = reussi(m.fiches(), "fiches");
    assert_eq!(
        fiches,
        vec![
            (id("r1"), fiche_de("r1")),
            (id("r10"), fiche_de("r10")),
            (id("r2"), fiche_de("r2")),
        ]
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn moteur_double_ouverture_refusee() {
    let d = Dossier::nouveau();
    let chemin = d.fichier("base.nos");
    let premier = reussi(ouvrir(&chemin), "première ouverture");
    let e = erreur(ouvrir(&chemin), "seconde ouverture du même fichier");
    assert!(matches!(e, ErreurStockage::Moteur { .. }), "obtenu : {e:?}");
    // Le premier magasin reste utilisable.
    assert_eq!(ecrire_initial(&premier, "r1", &r1_v1()), NumeroCommit(1));
    verifier_config(&premier, "r1", &r1_v1(), 1);
    // Une fois le premier fermé, le fichier s'ouvre de nouveau, avec ses données.
    fermer(premier);
    let second = reussi(ouvrir(&chemin), "ouverture après fermeture");
    verifier_config(&second, "r1", &r1_v1(), 1);
}

// exigence: BRIEF-TECH-7
#[test]
fn moteur_chemin_invalide() {
    let d = Dossier::nouveau();
    // Parent qui est un fichier ordinaire.
    let fichier = d.fichier("simple");
    reussi(
        std::fs::write(&fichier, b"pas un dossier"),
        "écriture du fichier ordinaire",
    );
    let chemin = fichier.join("base.nos");
    let e = erreur(ouvrir(&chemin), "ouverture sous un fichier ordinaire");
    match &e {
        ErreurStockage::Io { chemin, .. } => {
            assert!(
                chemin.to_string_lossy().contains("simple"),
                "le chemin de l'erreur doit désigner le fichier fautif : {chemin:?}"
            );
        }
        autre => panic!("erreur d'entrée-sortie attendue, obtenu : {autre:?}"),
    }
    assert!(e.to_string().contains("simple"), "message : {e}");
    // Parent qui n'existe pas : le magasin ne crée pas le dossier.
    let absent = d.fichier("absent");
    let e = erreur(
        ouvrir(&absent.join("base.nos")),
        "ouverture sous un dossier absent",
    );
    assert!(matches!(e, ErreurStockage::Io { .. }), "obtenu : {e:?}");
    assert!(!absent.exists(), "le dossier parent ne doit pas être créé");
    // Le fichier ordinaire n'a pas été modifié.
    assert_eq!(
        reussi(std::fs::read(&fichier), "relecture"),
        b"pas un dossier".to_vec()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn moteur_fichier_corrompu() {
    let d = Dossier::nouveau();
    let chemin = d.fichier("hasard.nos");
    let contenu = octets_pseudo_aleatoires(0x9E37_79B9_7F4A_7C15, 4096);
    reussi(
        std::fs::write(&chemin, &contenu),
        "écriture du fichier de hasard",
    );
    let e = erreur(ouvrir(&chemin), "ouverture d'octets pseudo-aléatoires");
    assert!(
        est_refus_de_fichier(&e),
        "erreur typée attendue, obtenu : {e:?}"
    );
    // On ne touche pas à un fichier qui n'est pas à nous.
    assert_eq!(reussi(std::fs::read(&chemin), "relecture"), contenu);
}

// exigence: BRIEF-TECH-8
#[test]
fn moteur_aucune_panique_sur_octets() {
    let d = Dossier::nouveau();
    // Fichier de taille 0 : le contrat en fait une base neuve.
    let vide = d.fichier("vide.nos");
    reussi(std::fs::write(&vide, b""), "création du fichier vide");
    {
        let m = reussi(ouvrir(&vide), "un fichier de taille 0 est une base neuve");
        assert!(reussi(m.equipements(), "equipements").is_empty());
        assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
        assert_eq!(ecrire_initial(&m, "r1", &r1_v1()), NumeroCommit(1));
    }
    let m = reussi(ouvrir(&vide), "réouverture de l'ancien fichier vide");
    verifier_config(&m, "r1", &r1_v1(), 1);
    fermer(m);
    // Fichier d'un seul octet : erreur typée, fichier intact.
    let un = d.fichier("un.nos");
    reussi(
        std::fs::write(&un, [0x42u8]),
        "création du fichier d'un octet",
    );
    let e = erreur(ouvrir(&un), "ouverture d'un fichier d'un octet");
    assert!(
        est_refus_de_fichier(&e),
        "erreur typée attendue, obtenu : {e:?}"
    );
    assert_eq!(reussi(std::fs::read(&un), "relecture"), vec![0x42u8]);
}

// exigence: BRIEF-TECH-8
#[test]
fn moteur_fichier_etranger_refuse_sans_modification() {
    let d = Dossier::nouveau();
    let chemin = d.fichier("etranger.redb");
    {
        // Une base redb qui n'est pas la nôtre : une table inconnue, pas notre `meta`.
        let base = reussi(
            redb::Database::create(&chemin),
            "création d'une base redb étrangère",
        );
        let ecriture = reussi(base.begin_write(), "transaction d'écriture étrangère");
        {
            let definition = redb::TableDefinition::<&str, &str>::new("autre");
            let mut table = reussi(ecriture.open_table(definition), "table étrangère");
            let _ = reussi(table.insert("a", "b"), "insertion étrangère");
        }
        reussi(ecriture.commit(), "validation étrangère");
    }
    let avant = reussi(std::fs::read(&chemin), "lecture avant");
    let e = erreur(ouvrir(&chemin), "ouverture d'une base étrangère");
    match e {
        ErreurStockage::FormatInconnu { trouvee, attendue } => {
            assert_eq!(trouvee, 0);
            assert_eq!(attendue, VERSION_FORMAT);
        }
        autre => panic!("FormatInconnu attendu, obtenu : {autre:?}"),
    }
    let apres = reussi(std::fs::read(&chemin), "lecture après");
    assert!(
        avant == apres,
        "le fichier étranger ne doit pas être modifié"
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn moteur_base_redb_sans_table_est_neuve() {
    let d = Dossier::nouveau();
    let chemin = d.fichier("sans-table.redb");
    {
        let _base = reussi(
            redb::Database::create(&chemin),
            "création d'une base redb vide",
        );
    }
    let m = reussi(
        ouvrir(&chemin),
        "une base redb sans aucune table est une base neuve",
    );
    assert!(reussi(m.equipements(), "equipements").is_empty());
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    assert_eq!(ecrire_initial(&m, "r1", &r1_v1()), NumeroCommit(1));
    fermer(m);
    let m = reussi(ouvrir(&chemin), "réouverture");
    verifier_config(&m, "r1", &r1_v1(), 1);
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn moteur_seconde_ecriture_meme_fil_refusee() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    let mut premiere = reussi(m.ecriture(), "première transaction");
    for c in changements_initiaux("r1", &r1_v1()) {
        reussi(premiere.ajouter(c), "ajout d'un changement");
    }
    // Le contrat : rendre `Moteur` tout de suite, au lieu de se bloquer.
    let e = erreur(m.ecriture(), "seconde transaction dans le même fil");
    assert!(matches!(e, ErreurStockage::Moteur { .. }), "obtenu : {e:?}");
    let e = erreur(
        m.valider_commit(commit(changements_initiaux("r2", &r2_v1()))),
        "valider_commit pendant une transaction ouverte",
    );
    assert!(matches!(e, ErreurStockage::Moteur { .. }), "obtenu : {e:?}");
    // Ce refus n'a rien écrit et n'a pas cassé la première transaction.
    assert!(config_absente(&m, "r2"));
    let numero = reussi(
        premiere.valider("alice".to_owned(), "première".to_owned(), Horodatage(1)),
        "validation de la première transaction",
    );
    assert_eq!(numero, NumeroCommit(1));
    verifier_config(&m, "r1", &r1_v1(), 1);
    // Une fois la première terminée, l'écriture est de nouveau possible.
    assert_eq!(ecrire_initial(&m, "r2", &r2_v1()), NumeroCommit(2));
    // Même chose après un abandon.
    let t = reussi(m.ecriture(), "transaction à abandonner");
    t.abandonner();
    assert_eq!(
        ecrire_suite(&m, "r2", 2, &r2_v1(), &r2_v2()),
        NumeroCommit(3)
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn moteur_numeros_sans_trou_apres_echecs() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    assert_eq!(ecrire_initial(&m, "r1", &r1_v1()), NumeroCommit(1));
    // Auteur vide : refusé, aucun numéro consommé.
    let mut mauvais = commit(changements_initiaux("r2", &r2_v1()));
    mauvais.auteur = String::new();
    let e = erreur(m.valider_commit(mauvais), "auteur vide");
    assert!(
        matches!(e, ErreurStockage::IdentifiantInvalide { .. }),
        "obtenu : {e:?}"
    );
    // Config sans fiche préalable : refusée.
    let sans_fiche = commit(vec![ChangementEquipement::Config {
        equipement: id("inconnu"),
        base: None,
        difference: reussi(diff(&ArbreDonnees::nouveau(ctx()), &r2_v1()), "différence"),
    }]);
    let e = erreur(m.valider_commit(sans_fiche), "config sans fiche");
    match e {
        ErreurStockage::EquipementInconnu { equipement } => assert_eq!(equipement, id("inconnu")),
        autre => panic!("EquipementInconnu attendu, obtenu : {autre:?}"),
    }
    assert_eq!(
        reussi(m.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(1))
    );
    assert!(
        reussi(m.fiches(), "fiches")
            .iter()
            .all(|(i, _)| *i == id("r1"))
    );
    // Le magasin reste utilisable (aucune erreur d'entrée-sortie) et la numérotation n'a pas de trou.
    assert_eq!(ecrire_initial(&m, "r2", &r2_v1()), NumeroCommit(2));
    reussi(
        m.reconstruire_depuis_journal(&ctx()),
        "S1 après des commits refusés",
    );
}

// exigence: RFC8342-5.1.3-MUST-1
#[test]
fn moteur_base_obsolete_sans_effet() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    let v1 = r1_v1();
    assert_eq!(ecrire_initial(&m, "r1", &v1), NumeroCommit(1));
    let (v2, v2bis) = (r1_v2(), r2_v2());
    let _ = v2bis;
    // Deux commits sur la même base : le second échoue sans rien écrire (M8).
    let premier = changement_suite("r1", 1, &v1, &v2);
    let autre = arbre(&[("/t-store:systeme/nom-hote", Some("autre"))]);
    let second = changement_suite("r1", 1, &v1, &autre);
    assert_eq!(
        reussi(m.valider_commit(commit(vec![premier])), "premier commit"),
        NumeroCommit(2)
    );
    let e = erreur(
        m.valider_commit(commit(vec![second])),
        "commit sur une base obsolète",
    );
    match e {
        ErreurStockage::BaseObsolete {
            equipement,
            attendue,
            actuelle,
        } => {
            assert_eq!(equipement, id("r1"));
            assert_eq!(attendue, Some(NumeroCommit(1)));
            assert_eq!(actuelle, Some(NumeroCommit(2)));
        }
        autre => panic!("BaseObsolete attendu, obtenu : {autre:?}"),
    }
    assert_eq!(
        reussi(m.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(2))
    );
    verifier_config(&m, "r1", &v2, 2);
    // Une erreur de validation n'est pas une erreur d'entrée-sortie : le magasin reste utilisable.
    assert_eq!(ecrire_suite(&m, "r1", 2, &v2, &v1), NumeroCommit(3));
}

// exigence: BRIEF-TEST-3
#[test]
fn moteur_identifiant_equipement() {
    let long_64 = "a".repeat(64);
    let long_65 = "a".repeat(65);
    for valide in ["r1", "A.b_c-9", long_64.as_str()] {
        let i = reussi(IdEquipement::nouveau(valide), valide);
        assert_eq!(i.as_str(), valide);
    }
    for invalide in ["", "a b", "é", "a/b", long_65.as_str()] {
        let e = erreur(IdEquipement::nouveau(invalide), invalide);
        assert!(
            matches!(e, ErreurStockage::IdentifiantInvalide { .. }),
            "{invalide:?} : {e:?}"
        );
    }
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn moteur_schema_incompatible_a_la_lecture() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    ecrire_initial(&m, "r1", &r1_v1());
    assert_ne!(ctx().empreinte(), ctx_autre().empreinte());
    let e = erreur(
        m.lire_config(&id("r1"), &ctx_autre()),
        "lecture avec un schéma d'empreinte différente",
    );
    match e {
        ErreurStockage::SchemaIncompatible {
            equipement,
            enregistree,
            demandee,
        } => {
            assert_eq!(equipement, id("r1"));
            assert_eq!(enregistree, ctx().empreinte());
            assert_eq!(demandee, ctx_autre().empreinte());
        }
        autre => panic!("SchemaIncompatible attendu, obtenu : {autre:?}"),
    }
    // La config n'a pas été abîmée par ce refus.
    verifier_config(&m, "r1", &r1_v1(), 1);
}

// exigence: RFC8342-5.1.3-MUST-2
#[test]
fn moteur_retrait_de_fiche_retire_la_config() {
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    ecrire_initial(&m, "r1", &r1_v1());
    ecrire_initial(&m, "r2", &r2_v1());
    let retrait = commit(vec![ChangementEquipement::Fiche {
        equipement: id("r1"),
        fiche: None,
    }]);
    assert_eq!(
        reussi(m.valider_commit(retrait), "retrait"),
        NumeroCommit(3)
    );
    assert!(config_absente(&m, "r1"));
    assert_eq!(reussi(m.lire_fiche(&id("r1")), "fiche"), None);
    assert_eq!(reussi(m.equipements(), "equipements"), vec![id("r2")]);
    verifier_config(&m, "r2", &r2_v1(), 2);
    // Retirer la fiche d'un équipement qui n'en a pas est permis, sans effet sur l'état.
    let encore = commit(vec![ChangementEquipement::Fiche {
        equipement: id("fantome"),
        fiche: None,
    }]);
    assert_eq!(
        reussi(m.valider_commit(encore), "retrait sans fiche"),
        NumeroCommit(4)
    );
    assert_eq!(reussi(m.equipements(), "equipements"), vec![id("r2")]);
    reussi(m.reconstruire_depuis_journal(&ctx()), "S1 après retrait");
}

// exigence: BRIEF-TECH-7
#[test]
fn moteur_en_memoire_independants() {
    let a = reussi(Magasin::en_memoire(), "premier magasin en mémoire");
    let b = reussi(Magasin::en_memoire(), "second magasin en mémoire");
    assert_eq!(ecrire_initial(&a, "r1", &r1_v1()), NumeroCommit(1));
    assert!(config_absente(&b, "r1"));
    assert_eq!(reussi(b.dernier_commit(), "dernier_commit"), None);
    assert_eq!(
        reussi(a.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(1))
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn moteur_taille_hors_borne_reste_utilisable() {
    if usize::BITS < 64 {
        return;
    }
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    // Une fiche d'un octet de plus que `u32::MAX` : dépassement de la borne du format (§4.1).
    let enorme = vec![0u8; (u32::MAX as usize) + 1];
    let hors_borne = commit(vec![ChangementEquipement::Fiche {
        equipement: id("r1"),
        fiche: Some(enorme),
    }]);
    let e = erreur(m.valider_commit(hors_borne), "fiche hors borne");
    assert!(
        matches!(e, ErreurStockage::EspaceInsuffisant { .. }),
        "obtenu : {e:?}"
    );
    // Rien n'a été écrit, aucun numéro consommé.
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    assert_eq!(reussi(m.lire_fiche(&id("r1")), "fiche"), None);
    // Ce n'est pas une erreur d'entrée-sortie : le magasin n'est pas « à rouvrir ».
    assert_eq!(ecrire_initial(&m, "r1", &r1_v1()), NumeroCommit(1));
    verifier_config(&m, "r1", &r1_v1(), 1);
}
