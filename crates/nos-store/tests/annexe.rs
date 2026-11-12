//! Tests d'acceptation (WP325T) : annexes du magasin (`nos-store`), des octets opaques rangés sous
//! une clé dans le **même** commit atomique que les configs (contrat WP302 §4.5 et §12 ; spec WP325T).
//!
//! Écarts de forme avec la spec de WP325T, tous dus à des fichiers de J1 qu'on ne peut pas casser
//! (`ChangementEnregistre` est construit par des tests verrouillés et filtré par `match` exhaustif
//! dans `nos-north`) :
//!
//! - pas de variante `ChangementEnregistre::Annexe` ni de `equipement()` en `Option` : les annexes
//!   d'un commit sont une liste à part (`AnnexeEnregistree`, `Magasin::annexes_du_commit`,
//!   `encoder_entree_avec_annexes`, `EtatApplique::appliquer_avec_annexes`) ;
//! - la clé d'annexe n'est pas limitée à `[A-Za-z0-9._-]` : le contrat WP302 range le texte d'une
//!   `IdInstance` dans la clé ; règle fixée : 1 à 4096 octets UTF-8, sans caractère de contrôle.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::{
    AnnexeEnregistree, CommitEnregistre, EntreeJournal, EtatApplique, decoder_entree,
    decoder_entree_avec_annexes, encoder_entree, encoder_entree_avec_annexes, somme_controle,
};
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, LONGUEUR_MAX_CLE_ANNEXE, Magasin,
    NouveauCommit, NumeroCommit, OptionsMagasin, valider_cle_annexe,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const T_STORE: &str = r#"
module t-annexe {
  yang-version 1.1; namespace "urn:nos:test:annexe"; prefix ta;
  container systeme {
    leaf nom-hote { type string; }
    leaf actif { type boolean; }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn erreur<T: std::fmt::Debug, E>(r: Result<T, E>, quoi: &str) -> E {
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
            "module de test",
        );
        Arc::new(reussi(b.compiler(), "compilation du module de test"))
    }))
}

fn id(texte: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(texte), "identifiant d'équipement")
}

fn arbre(hote: &str) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    let c = reussi(
        CheminDonnees::analyser("/t-annexe:systeme/nom-hote"),
        "chemin",
    );
    reussi(a.definir_texte(&c, hote), "feuille");
    a
}

fn commit(changements: Vec<ChangementEquipement>) -> NouveauCommit {
    NouveauCommit {
        auteur: "alice".to_owned(),
        message: "test annexe".to_owned(),
        horodatage: Horodatage(1_000),
        changements,
    }
}

fn initiaux(equipement: &str, hote: &str) -> Vec<ChangementEquipement> {
    let vide = ArbreDonnees::nouveau(ctx());
    vec![
        ChangementEquipement::Fiche {
            equipement: id(equipement),
            fiche: Some(b"fiche".to_vec()),
        },
        ChangementEquipement::Config {
            equipement: id(equipement),
            base: None,
            difference: reussi(diff(&vide, &arbre(hote)), "différence"),
        },
    ]
}

fn annexe(cle: &str, octets: &[u8]) -> ChangementEquipement {
    ChangementEquipement::Annexe {
        cle: cle.to_owned(),
        octets: Some(octets.to_vec()),
    }
}

fn retrait(cle: &str) -> ChangementEquipement {
    ChangementEquipement::Annexe {
        cle: cle.to_owned(),
        octets: None,
    }
}

fn enregistree(cle: &str, octets: Option<&[u8]>) -> AnnexeEnregistree {
    AnnexeEnregistree {
        cle: cle.to_owned(),
        octets: octets.map(<[u8]>::to_vec),
    }
}

fn ecrire(m: &Magasin, changements: Vec<ChangementEquipement>) -> NumeroCommit {
    reussi(m.valider_commit(commit(changements)), "commit")
}

fn magasin() -> Magasin {
    reussi(Magasin::en_memoire(), "magasin en mémoire")
}

fn lire(m: &Magasin, cle: &str) -> Option<Vec<u8>> {
    reussi(m.lire_annexe(cle), "lecture de l'annexe")
}

fn est_cle_invalide(e: &ErreurStockage) -> bool {
    matches!(e, ErreurStockage::IdentifiantInvalide { .. })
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
            std::env::temp_dir().join(format!("nos-store-annexe-{}-{n}-{t}", std::process::id()));
        reussi(std::fs::create_dir_all(&chemin), "dossier temporaire");
        Dossier(chemin)
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Entrée de J1 : index 7, une fiche `r1` de deux octets (même entrée que `attendu_fiche` de
/// `tests/format.rs`).
fn entree_j1() -> EntreeJournal {
    EntreeJournal {
        index: 7,
        terme: 0,
        commit: CommitEnregistre {
            auteur: "ann".to_owned(),
            message: "m".to_owned(),
            horodatage: Horodatage(1000),
            changements: vec![nos_store::format::ChangementEnregistre::Fiche {
                equipement: id("r1"),
                fiche: Some(vec![9, 8]),
            }],
        },
    }
}

/// Octets de l'entrée de J1 ci-dessus, calculés **avec le code de J1 avant WP325T** : version `1`
/// (u16), longueur du corps (u32), corps, somme de contrôle CRC-32 (ajoutée par le test, la somme
/// étant vérifiée par `format_somme_de_controle_vecteurs`).
fn octets_j1() -> Vec<u8> {
    let corps_hex = "0700000000000000\
                     0000000000000000\
                     03000000616e6e\
                     010000006d\
                     e803000000000000\
                     01000000\
                     020000007231\
                     01000000\
                     02\
                     020000007231\
                     01\
                     02000000\
                     0908";
    let corps: Vec<u8> = (0..corps_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&corps_hex[i..i + 2], 16).unwrap_or(0))
        .collect();
    let mut octets = Vec::new();
    octets.extend_from_slice(&1u16.to_le_bytes());
    octets.extend_from_slice(&(corps.len() as u32).to_le_bytes());
    octets.extend_from_slice(&corps);
    let crc = somme_controle(&octets);
    octets.extend_from_slice(&crc.to_le_bytes());
    octets
}

// ---------------------------------------------------------------------------------------
// Écriture et lecture
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-FASTMAP-02
#[test]
fn annexe_meme_commit_que_la_config() {
    let m = magasin();
    let mut changements = initiaux("pe1", "pe1");
    changements.push(annexe("services.memoire", b"memoire"));
    let n = ecrire(&m, changements);
    assert_eq!(reussi(m.dernier_commit(), "dernier"), Some(n));
    let config = reussi(m.lire_config(&id("pe1"), &ctx()), "config");
    assert_eq!(config.map(|c| c.version), Some(n));
    assert_eq!(
        reussi(m.numero_commit_annexe("services.memoire"), "numéro"),
        Some(n)
    );
    assert_eq!(lire(&m, "services.memoire"), Some(b"memoire".to_vec()));
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_commit_seul() {
    let m = magasin();
    let n1 = ecrire(&m, initiaux("pe1", "pe1"));
    let n2 = ecrire(&m, vec![annexe("k", b"v")]);
    assert_eq!(n2, n1.suivant());
    assert_eq!(reussi(m.equipements(), "équipements"), vec![id("pe1")]);
    let config = reussi(m.lire_config(&id("pe1"), &ctx()), "config");
    assert_eq!(config.map(|c| c.version), Some(n1));
    assert_eq!(lire(&m, "k"), Some(b"v".to_vec()));
}

// exigence: BRIEF-TECH-8
#[test]
fn annexe_remplacee_par_une_valeur_plus_recente() {
    let m = magasin();
    let n1 = ecrire(&m, vec![annexe("k", b"un")]);
    let n2 = ecrire(&m, vec![annexe("k", b"deux")]);
    assert_eq!(lire(&m, "k"), Some(b"deux".to_vec()));
    let schemas = ctx();
    assert_eq!(
        reussi(m.annexes_du_commit(n1, &schemas), "journal 1"),
        Some(vec![enregistree("k", Some(b"un"))])
    );
    assert_eq!(
        reussi(m.annexes_du_commit(n2, &schemas), "journal 2"),
        Some(vec![enregistree("k", Some(b"deux"))])
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_retiree() {
    let m = magasin();
    ecrire(&m, vec![annexe("k", b"v"), annexe("autre", b"w")]);
    ecrire(&m, vec![retrait("k")]);
    assert_eq!(lire(&m, "k"), None);
    assert_eq!(reussi(m.cles_annexes(""), "clés"), vec!["autre".to_owned()]);
}

// exigence: BRIEF-TECH-8
#[test]
fn annexe_retrait_d_une_annexe_absente_accepte() {
    let m = magasin();
    let n1 = ecrire(&m, initiaux("pe1", "pe1"));
    let n2 = ecrire(&m, vec![retrait("jamais-ecrite")]);
    assert_eq!(n2, n1.suivant());
    assert_eq!(lire(&m, "jamais-ecrite"), None);
    assert!(reussi(m.cles_annexes(""), "clés").is_empty());
    assert_eq!(
        reussi(m.annexes_du_commit(n2, &ctx()), "journal"),
        Some(vec![enregistree("jamais-ecrite", None)])
    );
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_jamais_ecrite_rend_none() {
    let m = magasin();
    assert_eq!(reussi(m.lire_annexe("k"), "lecture"), None);
    assert!(reussi(m.cles_annexes(""), "clés").is_empty());
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_octets_vides_distincts_de_absente() {
    let m = magasin();
    ecrire(&m, vec![annexe("vide", b"")]);
    assert_eq!(lire(&m, "vide"), Some(Vec::new()));
    assert_eq!(lire(&m, "absente"), None);
    assert_eq!(reussi(m.cles_annexes(""), "clés"), vec!["vide".to_owned()]);
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_un_mebioctet_aller_retour() {
    let m = magasin();
    let gros: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    ecrire(&m, vec![annexe("gros", &gros)]);
    assert_eq!(lire(&m, "gros"), Some(gros));
}

// exigence: NSO-TXN-ATOMIQUE-09
#[test]
fn annexe_atomique_si_un_changement_suivant_echoue() {
    let m = magasin();
    let n1 = ecrire(&m, initiaux("pe1", "pe1"));
    let vide = ArbreDonnees::nouveau(ctx());
    let e = erreur(
        m.valider_commit(commit(vec![
            annexe("k", b"v"),
            ChangementEquipement::Config {
                equipement: id("pe1"),
                base: Some(NumeroCommit(99)),
                difference: reussi(diff(&vide, &arbre("x")), "différence"),
            },
        ])),
        "commit refusé",
    );
    assert!(matches!(e, ErreurStockage::BaseObsolete { .. }), "{e:?}");
    assert_eq!(lire(&m, "k"), None);
    assert_eq!(reussi(m.dernier_commit(), "dernier"), Some(n1));
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_instantane_ne_voit_pas_un_commit_posterieur() {
    let m = magasin();
    ecrire(&m, vec![annexe("k", b"avant")]);
    let vue = reussi(m.lecture(), "instantané");
    ecrire(&m, vec![annexe("k", b"apres")]);
    assert_eq!(reussi(vue.lire_annexe("k"), "vue"), Some(b"avant".to_vec()));
    assert_eq!(lire(&m, "k"), Some(b"apres".to_vec()));
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_plusieurs_dans_un_commit_ordre_conserve() {
    let m = magasin();
    let n = ecrire(
        &m,
        vec![annexe("k1", b"v1"), annexe("k2", b"v2"), retrait("k1")],
    );
    assert_eq!(lire(&m, "k1"), None);
    assert_eq!(lire(&m, "k2"), Some(b"v2".to_vec()));
    assert_eq!(
        reussi(m.annexes_du_commit(n, &ctx()), "journal"),
        Some(vec![
            enregistree("k1", Some(b"v1")),
            enregistree("k2", Some(b"v2")),
            enregistree("k1", None),
        ])
    );
}

// exigence: NSO-TXN-ATOMIQUE-09
#[test]
fn annexe_transaction_d_ecriture_abandonnee_n_ecrit_rien() {
    let m = magasin();
    let mut tx = reussi(m.ecriture(), "transaction d'écriture");
    reussi(tx.ajouter(annexe("k", b"v")), "ajout");
    let e = erreur(tx.ajouter(annexe("", b"v")), "clé vide");
    assert!(est_cle_invalide(&e), "{e:?}");
    tx.abandonner();
    assert_eq!(lire(&m, "k"), None);
    assert_eq!(reussi(m.dernier_commit(), "dernier"), None);
}

// ---------------------------------------------------------------------------------------
// Clés
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-7
#[test]
fn annexe_cle_invalide_refusee() {
    let m = magasin();
    for cle in ["", "a\0b", "a\nb", "a\tb", "a\u{7f}b", "\r"] {
        let e = erreur(valider_cle_annexe(cle), "clé invalide");
        assert!(est_cle_invalide(&e), "{cle:?} : {e:?}");
        let e = erreur(m.valider_commit(commit(vec![annexe(cle, b"v")])), "commit");
        assert!(est_cle_invalide(&e), "{cle:?} : {e:?}");
    }
    assert_eq!(reussi(m.dernier_commit(), "dernier"), None);
    assert!(reussi(m.cles_annexes(""), "clés").is_empty());
}

// exigence: BRIEF-TEST-7
#[test]
fn annexe_cle_texte_libre_accepte() {
    let m = magasin();
    for cle in [
        "a b",
        "é",
        "a/b",
        "service_memoire//l3vpn:vpn[name='v1']",
        "service_donnees//l3vpn:vpn[name='clé avec espace']",
    ] {
        reussi(valider_cle_annexe(cle), cle);
        ecrire(&m, vec![annexe(cle, cle.as_bytes())]);
        assert_eq!(lire(&m, cle), Some(cle.as_bytes().to_vec()), "{cle}");
    }
    assert_eq!(reussi(m.cles_annexes(""), "clés").len(), 5);
}

// exigence: BRIEF-TEST-7
#[test]
fn annexe_cle_limites_de_longueur() {
    assert_eq!(LONGUEUR_MAX_CLE_ANNEXE, 4096);
    let m = magasin();
    let limite = "a".repeat(4096);
    reussi(valider_cle_annexe(&limite), "4096 octets");
    ecrire(&m, vec![annexe(&limite, b"v")]);
    assert_eq!(lire(&m, &limite), Some(b"v".to_vec()));
    let trop = "a".repeat(4097);
    let e = erreur(valider_cle_annexe(&trop), "4097 octets");
    assert!(est_cle_invalide(&e), "{e:?}");
    let e = erreur(
        m.valider_commit(commit(vec![annexe(&trop, b"v")])),
        "commit",
    );
    assert!(est_cle_invalide(&e), "{e:?}");
    // la longueur se compte en octets : 2048 « é » font 4096 octets, 2049 en font 4098
    reussi(valider_cle_annexe(&"é".repeat(2048)), "2048 é");
    let e = erreur(valider_cle_annexe(&"é".repeat(2049)), "2049 é");
    assert!(est_cle_invalide(&e), "{e:?}");
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_cles_par_prefixe() {
    let m = magasin();
    ecrire(
        &m,
        vec![
            annexe("service_memoire/b", b"1"),
            annexe("service_memoire/a", b"2"),
            annexe("service_donnees/a", b"3"),
            annexe("autre", b"4"),
        ],
    );
    assert_eq!(
        reussi(m.cles_annexes("service_memoire/"), "clés"),
        vec![
            "service_memoire/a".to_owned(),
            "service_memoire/b".to_owned()
        ]
    );
    assert_eq!(
        reussi(m.cles_annexes(""), "clés"),
        vec![
            "autre".to_owned(),
            "service_donnees/a".to_owned(),
            "service_memoire/a".to_owned(),
            "service_memoire/b".to_owned()
        ]
    );
    assert!(reussi(m.cles_annexes("zzz"), "clés").is_empty());
}

// exigence: NSO-SERVICE-FASTMAP-02
#[test]
fn annexe_numero_de_commit_de_la_derniere_ecriture() {
    let m = magasin();
    assert_eq!(reussi(m.numero_commit_annexe("k"), "absente"), None);
    let n1 = ecrire(&m, vec![annexe("k", b"v")]);
    ecrire(&m, initiaux("pe1", "pe1"));
    assert_eq!(reussi(m.numero_commit_annexe("k"), "inchangée"), Some(n1));
    let n3 = ecrire(&m, vec![annexe("k", b"v")]);
    assert_eq!(
        reussi(m.numero_commit_annexe("k"), "réécrite à l'identique"),
        Some(n3)
    );
    ecrire(&m, vec![retrait("k")]);
    assert_eq!(reussi(m.numero_commit_annexe("k"), "retirée"), None);
}

// ---------------------------------------------------------------------------------------
// Équipements, fiches, durabilité
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
#[test]
fn annexe_absente_des_equipements_et_des_fiches() {
    let m = magasin();
    let mut changements = initiaux("pe1", "pe1");
    changements.extend(initiaux("pe2", "pe2"));
    changements.push(annexe("pe3", b"v"));
    ecrire(&m, changements);
    assert_eq!(
        reussi(m.equipements(), "équipements"),
        vec![id("pe1"), id("pe2")]
    );
    let fiches = reussi(m.fiches(), "fiches");
    assert_eq!(fiches.len(), 2);
    assert_eq!(fiches[0].0, id("pe1"));
    assert_eq!(fiches[1].0, id("pe2"));
}

// exigence: BRIEF-TECH-7
#[test]
fn annexe_persiste_apres_reouverture() {
    let dossier = Dossier::nouveau();
    let chemin = dossier.0.join("magasin.redb");
    // un fichier écrit avant la première annexe (comme un magasin de J2) s'ouvre sans migration
    let n1 = {
        let m = reussi(
            Magasin::ouvrir(&chemin, OptionsMagasin::default()),
            "ouverture",
        );
        ecrire(&m, initiaux("pe1", "pe1"))
    };
    let n2 = {
        let m = reussi(
            Magasin::ouvrir(&chemin, OptionsMagasin::default()),
            "réouverture 1",
        );
        assert_eq!(lire(&m, "k"), None);
        assert!(reussi(m.cles_annexes(""), "clés").is_empty());
        let mut changements = vec![annexe("k", b"durable")];
        changements.push(ChangementEquipement::Fiche {
            equipement: id("pe1"),
            fiche: Some(b"fiche2".to_vec()),
        });
        ecrire(&m, changements)
    };
    let m = reussi(
        Magasin::ouvrir(&chemin, OptionsMagasin::default()),
        "réouverture 2",
    );
    assert_eq!(lire(&m, "k"), Some(b"durable".to_vec()));
    assert_eq!(reussi(m.numero_commit_annexe("k"), "numéro"), Some(n2));
    let config = reussi(m.lire_config(&id("pe1"), &ctx()), "config");
    assert_eq!(config.map(|c| c.version), Some(n1));
    assert_eq!(reussi(m.dernier_commit(), "dernier"), Some(n2));
}

// ---------------------------------------------------------------------------------------
// Journal
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TECH-8
#[test]
fn annexe_changement_equipement_est_none_pour_une_annexe() {
    // une annexe n'est pas un changement d'équipement : le commit enregistré ne la range pas parmi
    // ses `changements` (forme retenue, voir l'en-tête du fichier), elle est dans la liste à part
    let nouveau = commit({
        let mut c = initiaux("pe1", "pe1");
        c.push(annexe("k", b"v"));
        c
    });
    let annexes = AnnexeEnregistree::depuis_commit(&nouveau);
    assert_eq!(annexes, vec![enregistree("k", Some(b"v"))]);
    let enregistre = CommitEnregistre::depuis_commit(&nouveau);
    assert_eq!(enregistre.changements.len(), 2);
    assert!(
        enregistre
            .changements
            .iter()
            .all(|c| c.equipement() == &id("pe1"))
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn annexe_visible_dans_le_detail_du_commit() {
    let m = magasin();
    let mut changements = initiaux("pe1", "pe1");
    changements.push(annexe("k", b"v"));
    let n = ecrire(&m, changements);
    let schemas = ctx();
    // le détail et le journal restent lisibles et ne comptent pas l'annexe parmi les équipements
    let detail = reussi(m.detail_commit(n, &schemas), "détail");
    let detail = detail.unwrap_or_else(|| panic!("détail absent"));
    assert_eq!(detail.changements.len(), 2);
    assert_eq!(detail.resume.equipements, vec![id("pe1")]);
    let journal = reussi(m.journal(&FiltreJournal::default()), "journal");
    assert_eq!(journal.len(), 1);
    assert_eq!(journal[0].equipements, vec![id("pe1")]);
    // l'annexe est lue dans la liste à part, à sa clé
    assert_eq!(
        reussi(m.annexes_du_commit(n, &schemas), "annexes"),
        Some(vec![enregistree("k", Some(b"v"))])
    );
    assert_eq!(
        reussi(
            m.annexes_du_commit(NumeroCommit(n.0 + 1), &schemas),
            "inexistant"
        ),
        None
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn annexe_journal_aller_retour_et_octets_de_j1() {
    let schemas = ctx();
    let e = entree_j1();
    // (a) sans annexe : exactement les octets de J1
    let j1 = octets_j1();
    assert_eq!(reussi(encoder_entree(&e), "encodage J1"), j1);
    assert_eq!(
        reussi(encoder_entree_avec_annexes(&e, &[]), "sans annexe"),
        j1
    );
    let (relue, annexes) = reussi(decoder_entree_avec_annexes(&j1, &schemas), "décodage J1");
    assert_eq!(relue, e);
    assert!(annexes.is_empty());
    // (b) avec annexes : aller-retour exact, octets stables
    let liste = vec![
        enregistree("a", Some(&[1, 2])),
        enregistree("b", None),
        enregistree("a", Some(&[])),
    ];
    let octets = reussi(encoder_entree_avec_annexes(&e, &liste), "avec annexes");
    assert_ne!(octets, j1);
    assert_eq!(
        reussi(encoder_entree_avec_annexes(&e, &liste), "deuxième encodage"),
        octets
    );
    let (relue, annexes) = reussi(decoder_entree_avec_annexes(&octets, &schemas), "décodage");
    assert_eq!(relue, e);
    assert_eq!(annexes, liste);
    // un lecteur de J1 refuse une entrée avec annexe
    let refus = erreur(decoder_entree(&octets, &schemas), "lecteur de J1");
    assert!(
        matches!(refus, ErreurStockage::Corrompu { .. }),
        "{refus:?}"
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn annexe_reconstruction_depuis_le_journal() {
    let m = magasin();
    let schemas = ctx();
    let commits = vec![
        {
            let mut c = initiaux("pe1", "pe1");
            c.push(annexe("a", &[1]));
            c
        },
        vec![annexe("a", &[2]), annexe("b", &[3])],
        vec![retrait("a")],
    ];
    let mut etat = EtatApplique::vide();
    for (i, changements) in commits.into_iter().enumerate() {
        let nouveau = commit(changements);
        let n = reussi(m.valider_commit(nouveau.clone()), "commit");
        let entree = EntreeJournal {
            index: i as u64 + 1,
            terme: 0,
            commit: CommitEnregistre::depuis_commit(&nouveau),
        };
        let annexes = AnnexeEnregistree::depuis_commit(&nouveau);
        reussi(
            etat.appliquer_avec_annexes(&entree, &annexes, &schemas),
            "rejeu",
        );
        assert_eq!(n.0, i as u64 + 1);
        for cle in ["a", "b"] {
            assert_eq!(
                etat.annexes().get(cle).cloned(),
                lire(&m, cle),
                "clé {cle} après l'entrée {n}"
            );
        }
    }
    reussi(
        m.reconstruire_depuis_journal(&schemas),
        "reconstruction complète",
    );
}
