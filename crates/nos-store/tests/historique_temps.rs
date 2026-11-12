//! Tests d'acceptation (WP212T) : historique de `nos-store` consultable dans le temps (quelle
//! version à tel instant, quels commits entre deux dates, par auteur, par équipement, qui a changé
//! tel chemin).
//!
//! Les signatures et les règles viennent du contrat J2 `WP202-contrat-j2-store.md` (§2) et des
//! signatures de `crates/nos-store/src/historique.rs` ; là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir le rapport). Les heures sont choisies par le test : le
//! magasin ne lit jamais l'horloge. Le module YANG est inventé pour ces tests.
//!
//! Chaque test s'exécute sur le `Magasin` et sur un `Instantane` pris après les écritures (les deux
//! doivent répondre pareil, contrat §2.2).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape};
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::FournisseurSchemas;
use nos_store::historique::{
    ChangementChemin, FiltreJournal, FiltreTemps, NatureChangement, ResumeCommit,
};
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Instantane, Magasin, NouveauCommit,
    NumeroCommit, OptionsMagasin,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, EmpreinteSchema, FormatSource};

const EX_ST: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(EX_ST, FormatSource::Yang),
            "module de test",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn id(nom: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(nom), nom)
}

fn n(x: u64) -> NumeroCommit {
    NumeroCommit(x)
}

fn h(x: u64) -> Horodatage {
    Horodatage(x)
}

/// Chemin d'une feuille d'une interface.
fn feuille(nom: &str, feuille: &str) -> String {
    format!("/ex-st:conf/interface[name='{nom}']/{feuille}")
}

/// Config de test : une liste d'interfaces `(nom, description, mtu)` ; une chaîne vide veut dire
/// « feuille absente ».
fn cfg(interfaces: &[(&str, &str, &str)]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (nom, description, mtu) in interfaces {
        let entree = format!("/ex-st:conf/interface[name='{nom}']");
        reussi(a.creer(&ch(&entree)), "créer l'interface");
        if !description.is_empty() {
            reussi(
                a.definir_texte(&ch(&feuille(nom, "description")), description),
                "description",
            );
        }
        if !mtu.is_empty() {
            reussi(a.definir_texte(&ch(&feuille(nom, "mtu")), mtu), "mtu");
        }
    }
    a
}

fn numeros(l: &[ResumeCommit]) -> Vec<u64> {
    l.iter().map(|r| r.numero.0).collect()
}

fn numeros_chemin(l: &[ChangementChemin]) -> Vec<u64> {
    l.iter().map(|c| c.commit.numero.0).collect()
}

/// Dossier temporaire unique, supprimé à la fin du test (même en cas d'échec).
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau(nom: &str) -> Dossier {
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let numero = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let chemin = std::env::temp_dir().join(format!(
            "nos-store-wp212t-temps-{}-{numero}-{nom}",
            std::process::id()
        ));
        reussi(std::fs::create_dir_all(&chemin), "création du dossier");
        Dossier(chemin)
    }

    fn base(&self) -> PathBuf {
        self.0.join("base.redb")
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// État du modèle (oracle) : ce que le test a écrit.
#[derive(Default)]
struct Etat {
    arbres: BTreeMap<String, ArbreDonnees>,
    versions: BTreeMap<String, u64>,
    fiches: BTreeSet<String>,
    resumes: Vec<ResumeCommit>,
}

/// Magasin de test et modèle de ce qui y a été écrit. L'état est dans un `RefCell` pour pouvoir
/// écrire pendant qu'un `Instantane` emprunte le magasin.
struct Banc {
    magasin: Magasin,
    dossier: Option<Dossier>,
    etat: RefCell<Etat>,
}

impl Banc {
    fn en_memoire() -> Banc {
        Banc {
            magasin: reussi(Magasin::en_memoire(), "magasin en mémoire"),
            dossier: None,
            etat: RefCell::new(Etat::default()),
        }
    }

    fn fichier(nom: &str) -> Banc {
        let dossier = Dossier::nouveau(nom);
        let magasin = reussi(
            Magasin::ouvrir(&dossier.base(), OptionsMagasin::default()),
            "ouverture",
        );
        Banc {
            magasin,
            dossier: Some(dossier),
            etat: RefCell::new(Etat::default()),
        }
    }

    /// Ferme le magasin puis le rouvre sur le même fichier.
    fn rouvrir(&mut self) {
        let chemin = match &self.dossier {
            Some(d) => d.base(),
            None => panic!("magasin en mémoire : pas de fichier"),
        };
        let _ancien = std::mem::replace(
            &mut self.magasin,
            reussi(Magasin::en_memoire(), "magasin de remplacement"),
        );
        drop(_ancien);
        self.magasin = reussi(
            Magasin::ouvrir(&chemin, OptionsMagasin::default()),
            "réouverture",
        );
    }

    fn enregistrer(
        &self,
        auteur: &str,
        message: &str,
        horodatage: u64,
        changements: Vec<ChangementEquipement>,
        equipements: &[&str],
    ) -> u64 {
        let mut etat = self.etat.borrow_mut();
        let attendu = etat.resumes.len() as u64 + 1;
        let numero = reussi(
            self.magasin.valider_commit(NouveauCommit {
                auteur: auteur.to_owned(),
                message: message.to_owned(),
                horodatage: h(horodatage),
                changements,
            }),
            "valider_commit",
        );
        if numero != n(attendu) {
            panic!("numéro rendu {numero}, attendu {attendu}");
        }
        let mut tries: Vec<IdEquipement> = equipements.iter().map(|e| id(e)).collect();
        tries.sort();
        tries.dedup();
        etat.resumes.push(ResumeCommit {
            numero,
            auteur: auteur.to_owned(),
            horodatage: h(horodatage),
            message: message.to_owned(),
            equipements: tries,
        });
        attendu
    }

    /// Commit qui amène chaque équipement donné à la config donnée (fiche créée au besoin).
    fn ecrire(
        &self,
        auteur: &str,
        message: &str,
        horodatage: u64,
        cibles: &[(&str, ArbreDonnees)],
    ) -> u64 {
        let mut changements = Vec::new();
        let mut noms = Vec::new();
        {
            let mut etat = self.etat.borrow_mut();
            let numero = etat.resumes.len() as u64 + 1;
            for (e, cible) in cibles {
                if !etat.fiches.contains(*e) {
                    changements.push(ChangementEquipement::Fiche {
                        equipement: id(e),
                        fiche: Some(format!("fiche {e}").into_bytes()),
                    });
                    etat.fiches.insert((*e).to_owned());
                }
                let vide = ArbreDonnees::nouveau(ctx());
                let avant = etat.arbres.get(*e).unwrap_or(&vide);
                let difference = reussi(diff(avant, cible), "différence");
                changements.push(ChangementEquipement::Config {
                    equipement: id(e),
                    base: etat.versions.get(*e).copied().map(NumeroCommit),
                    difference,
                });
                etat.versions.insert((*e).to_owned(), numero);
                etat.arbres.insert((*e).to_owned(), cible.clone());
                noms.push(*e);
            }
        }
        self.enregistrer(auteur, message, horodatage, changements, &noms)
    }

    /// Commit qui ne change que la fiche (remplacée) de l'équipement.
    fn fiche_seule(&self, auteur: &str, message: &str, horodatage: u64, e: &str) -> u64 {
        let changements = vec![ChangementEquipement::Fiche {
            equipement: id(e),
            fiche: Some(format!("fiche {e} remplacée").into_bytes()),
        }];
        self.etat.borrow_mut().fiches.insert(e.to_owned());
        self.enregistrer(auteur, message, horodatage, changements, &[e])
    }

    /// Commit qui retire la fiche (et donc la config) de l'équipement.
    fn retirer(&self, auteur: &str, message: &str, horodatage: u64, e: &str) -> u64 {
        let changements = vec![ChangementEquipement::Fiche {
            equipement: id(e),
            fiche: None,
        }];
        {
            let mut etat = self.etat.borrow_mut();
            etat.fiches.remove(e);
            etat.versions.remove(e);
            etat.arbres.remove(e);
        }
        self.enregistrer(auteur, message, horodatage, changements, &[e])
    }

    /// Commit qui change la config de `modifie` ET retire `retire`, en un seul commit.
    fn modifier_et_retirer(
        &self,
        auteur: &str,
        message: &str,
        horodatage: u64,
        modifie: (&str, ArbreDonnees),
        retire: &str,
    ) -> u64 {
        let (e, cible) = modifie;
        let mut changements = Vec::new();
        {
            let mut etat = self.etat.borrow_mut();
            let numero = etat.resumes.len() as u64 + 1;
            let vide = ArbreDonnees::nouveau(ctx());
            let avant = etat.arbres.get(e).unwrap_or(&vide);
            let difference = reussi(diff(avant, &cible), "différence");
            changements.push(ChangementEquipement::Config {
                equipement: id(e),
                base: etat.versions.get(e).copied().map(NumeroCommit),
                difference,
            });
            changements.push(ChangementEquipement::Fiche {
                equipement: id(retire),
                fiche: None,
            });
            etat.versions.insert(e.to_owned(), numero);
            etat.arbres.insert(e.to_owned(), cible);
            etat.fiches.remove(retire);
            etat.versions.remove(retire);
            etat.arbres.remove(retire);
        }
        self.enregistrer(auteur, message, horodatage, changements, &[e, retire])
    }

    /// Commit sans changement (comme les marqueurs de M4).
    fn blanc(&self, auteur: &str, message: &str, horodatage: u64) -> u64 {
        self.enregistrer(auteur, message, horodatage, Vec::new(), &[])
    }

    /// Résumé attendu du commit `numero` (tel qu'écrit par le test).
    fn resume(&self, numero: u64) -> ResumeCommit {
        match self.etat.borrow().resumes.get(numero as usize - 1) {
            Some(r) => r.clone(),
            None => panic!("commit {numero} jamais écrit"),
        }
    }

    fn chg(&self, numero: u64, nature: NatureChangement) -> ChangementChemin {
        ChangementChemin {
            commit: self.resume(numero),
            nature,
        }
    }

    /// Trois commits de `r1` : alice à 100, bob à 200, alice à 300.
    fn trois_commits(&self) {
        self.ecrire("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
        self.ecrire("bob", "deux", 200, &[("r1", cfg(&[("eth0", "b", "")]))]);
        self.ecrire(
            "alice",
            "trois",
            300,
            &[("r1", cfg(&[("eth0", "b", ""), ("eth1", "c", "")]))],
        );
    }
}

/// Les fonctions de recherche, communes au `Magasin` et à l'`Instantane`.
trait Source {
    fn version_a(&self, t: u64) -> Result<Option<NumeroCommit>, ErreurStockage>;
    fn versions_entre(&self, f: &FiltreTemps) -> Result<Vec<ResumeCommit>, ErreurStockage>;
    fn version_a_pour(&self, e: &str, t: u64) -> Result<Option<NumeroCommit>, ErreurStockage>;
    fn lire_version_a(&self, e: &str, t: u64) -> Result<Option<ArbreDonnees>, ErreurStockage>;
    fn historique_chemin(
        &self,
        e: &str,
        chemin: &CheminDonnees,
        f: &FiltreTemps,
    ) -> Result<Vec<ChangementChemin>, ErreurStockage>;
    fn schema_version(&self, e: &str, num: u64) -> Result<Option<EmpreinteSchema>, ErreurStockage>;
}

macro_rules! impl_source {
    ($t:ty) => {
        impl Source for $t {
            fn version_a(&self, t: u64) -> Result<Option<NumeroCommit>, ErreurStockage> {
                <$t>::version_a(self, h(t))
            }
            fn versions_entre(&self, f: &FiltreTemps) -> Result<Vec<ResumeCommit>, ErreurStockage> {
                <$t>::versions_entre(self, f)
            }
            fn version_a_pour(
                &self,
                e: &str,
                t: u64,
            ) -> Result<Option<NumeroCommit>, ErreurStockage> {
                <$t>::version_a_pour(self, &id(e), h(t))
            }
            fn lire_version_a(
                &self,
                e: &str,
                t: u64,
            ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
                <$t>::lire_version_a(self, &id(e), h(t), &ctx())
            }
            fn historique_chemin(
                &self,
                e: &str,
                chemin: &CheminDonnees,
                f: &FiltreTemps,
            ) -> Result<Vec<ChangementChemin>, ErreurStockage> {
                let schemas = ctx();
                let fournisseur: &dyn FournisseurSchemas = &schemas;
                <$t>::historique_chemin(self, &id(e), chemin, f, fournisseur)
            }
            fn schema_version(
                &self,
                e: &str,
                num: u64,
            ) -> Result<Option<EmpreinteSchema>, ErreurStockage> {
                <$t>::empreinte_schema_version(self, &id(e), n(num))
            }
        }
    };
}

impl_source!(Magasin);
impl_source!(Instantane<'_>);

/// Exécute `f` sur le magasin, puis sur un instantané pris maintenant.
fn sur_les_deux(banc: &Banc, f: impl Fn(&dyn Source)) {
    f(&banc.magasin);
    let vue = reussi(banc.magasin.lecture(), "instantané");
    f(&vue);
}

fn va(s: &dyn Source, t: u64) -> Option<u64> {
    reussi(s.version_a(t), "version_a").map(|v| v.0)
}

fn entre(s: &dyn Source, f: &FiltreTemps) -> Vec<u64> {
    numeros(&reussi(s.versions_entre(f), "versions_entre"))
}

fn tout() -> FiltreTemps {
    FiltreTemps::default()
}

/// Tout ce que les recherches répondent, pour comparer avant et après réouverture.
#[derive(Debug, PartialEq)]
struct Bilan {
    version_a: Vec<Option<NumeroCommit>>,
    entre: Vec<Vec<ResumeCommit>>,
    pour: Vec<Option<NumeroCommit>>,
    lues: Vec<Option<usize>>,
    chemin: Vec<Vec<ChangementChemin>>,
}

fn bilan(s: &dyn Source) -> Bilan {
    let instants = [0u64, 99, 100, 150, 200, 250, 300, 400, u64::MAX];
    let filtres = [
        tout(),
        FiltreTemps {
            auteur: Some("alice".to_owned()),
            ..FiltreTemps::default()
        },
        FiltreTemps {
            depuis: Some(h(100)),
            jusqu_a: Some(h(200)),
            ..FiltreTemps::default()
        },
        FiltreTemps {
            limite: Some(2),
            ..FiltreTemps::default()
        },
    ];
    Bilan {
        version_a: instants
            .iter()
            .map(|t| reussi(s.version_a(*t), "version_a"))
            .collect(),
        entre: filtres
            .iter()
            .map(|f| reussi(s.versions_entre(f), "versions_entre"))
            .collect(),
        pour: instants
            .iter()
            .map(|t| reussi(s.version_a_pour("r1", *t), "version_a_pour"))
            .collect(),
        lues: instants
            .iter()
            .map(|t| reussi(s.lire_version_a("r1", *t), "lire_version_a").map(|a| a.taille()))
            .collect(),
        chemin: [feuille("eth0", "description"), "/ex-st:conf".to_owned()]
            .iter()
            .map(|c| {
                reussi(
                    s.historique_chemin("r1", &ch(c), &tout()),
                    "historique_chemin",
                )
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// version_a
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_avant_la_premiere() {
    let banc = Banc::en_memoire();
    // Journal vide : aucune version.
    assert_eq!(va(&banc.magasin, 5), None);
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        assert_eq!(va(s, 99), None);
        assert_eq!(va(s, 0), None);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_instant_egal_horodatage() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        assert_eq!(va(s, 100), Some(1));
        assert_eq!(va(s, 200), Some(2));
        assert_eq!(va(s, 300), Some(3));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_entre_deux_commits() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        assert_eq!(va(s, 101), Some(1));
        assert_eq!(va(s, 150), Some(1));
        assert_eq!(va(s, 199), Some(1));
        assert_eq!(va(s, 299), Some(2));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_apres_le_dernier() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        assert_eq!(va(s, 301), Some(3));
        assert_eq!(va(s, 310), Some(3));
        assert_eq!(va(s, u64::MAX), Some(3));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_meme_instant() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "deux", 200, &[("r1", cfg(&[("eth0", "b", "")]))]);
    banc.ecrire("bob", "trois", 200, &[("r1", cfg(&[("eth0", "c", "")]))]);
    banc.ecrire("bob", "quatre", 300, &[("r1", cfg(&[("eth0", "d", "")]))]);
    sur_les_deux(&banc, |s| {
        // À heure égale, le plus grand numéro gagne.
        assert_eq!(va(s, 200), Some(3));
        assert_eq!(va(s, 250), Some(3));
        assert_eq!(va(s, 199), Some(1));
        assert_eq!(va(s, 300), Some(4));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_horodatages_decroissants() {
    // Écrit hors M4 (qui force des heures croissantes) : J1 n'interdit rien, la règle reste
    // « plus grand numéro dont l'heure est <= instant ».
    let banc = Banc::en_memoire();
    for (i, heure) in [10u64, 20, 30, 80, 100, 90].iter().enumerate() {
        let d = format!("d{i}");
        banc.ecrire("alice", "c", *heure, &[("r1", cfg(&[("eth0", &d, "")]))]);
    }
    sur_les_deux(&banc, |s| {
        assert_eq!(va(s, 95), Some(6));
        assert_eq!(va(s, 100), Some(6));
        assert_eq!(va(s, 90), Some(6));
        assert_eq!(va(s, 89), Some(4));
        assert_eq!(va(s, 79), Some(3));
        assert_eq!(va(s, 9), None);
    });
}

// ---------------------------------------------------------------------------------------------
// versions_entre
// ---------------------------------------------------------------------------------------------

// exigence: NSO-CLI-AFFICHAGE-06
#[test]
fn temps_versions_entre_bornes_incluses() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    // Deux commits de plus à l'heure 300 (les bornes se comptent par heure, pas par numéro).
    banc.ecrire("bob", "quatre", 300, &[("r1", cfg(&[("eth0", "z", "")]))]);
    sur_les_deux(&banc, |s| {
        let f = |depuis: Option<u64>, jusqu_a: Option<u64>| FiltreTemps {
            depuis: depuis.map(h),
            jusqu_a: jusqu_a.map(h),
            ..FiltreTemps::default()
        };
        // Les deux bornes sont incluses, du plus récent au plus ancien.
        assert_eq!(entre(s, &f(Some(100), Some(200))), vec![2, 1]);
        assert_eq!(entre(s, &f(Some(101), Some(200))), vec![2]);
        assert_eq!(entre(s, &f(Some(100), Some(199))), vec![1]);
        assert_eq!(entre(s, &f(Some(101), Some(199))), Vec::<u64>::new());
        assert_eq!(entre(s, &f(Some(200), Some(200))), vec![2]);
        assert_eq!(entre(s, &f(Some(300), Some(300))), vec![4, 3]);
        // Une seule borne, ou aucune.
        assert_eq!(entre(s, &f(Some(201), None)), vec![4, 3]);
        assert_eq!(entre(s, &f(None, Some(199))), vec![1]);
        assert_eq!(entre(s, &f(None, None)), vec![4, 3, 2, 1]);
        // Intervalle à l'envers.
        let r = s.versions_entre(&f(Some(200), Some(100)));
        assert!(matches!(
            r,
            Err(ErreurStockage::InstantInvalide { depuis, jusqu_a })
                if depuis == h(200) && jusqu_a == h(100)
        ));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_versions_entre_filtre_auteur() {
    let banc = Banc::en_memoire();
    banc.trois_commits(); // alice, bob, alice
    sur_les_deux(&banc, |s| {
        let par = |a: &str| FiltreTemps {
            auteur: Some(a.to_owned()),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &par("alice")), vec![3, 1]);
        assert_eq!(entre(s, &par("bob")), vec![2]);
        // Inconnu, vide ou d'une autre casse : liste vide, sans erreur.
        assert_eq!(entre(s, &par("carole")), Vec::<u64>::new());
        assert_eq!(entre(s, &par("")), Vec::<u64>::new());
        assert_eq!(entre(s, &par("Alice")), Vec::<u64>::new());
        // Le filtre d'auteur se combine avec les bornes.
        let f = FiltreTemps {
            auteur: Some("alice".to_owned()),
            depuis: Some(h(150)),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &f), vec![3]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_versions_entre_filtre_equipement() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "r1", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "r2", 200, &[("r2", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire(
        "alice",
        "les deux",
        300,
        &[
            ("r1", cfg(&[("eth0", "b", "")])),
            ("r2", cfg(&[("eth0", "b", "")])),
        ],
    );
    banc.fiche_seule("alice", "fiche r1", 400, "r1");
    sur_les_deux(&banc, |s| {
        let pour = |e: &str| FiltreTemps {
            equipement: Some(id(e)),
            ..FiltreTemps::default()
        };
        // Config ou fiche : les deux comptent.
        assert_eq!(entre(s, &pour("r1")), vec![4, 3, 1]);
        assert_eq!(entre(s, &pour("r2")), vec![3, 2]);
        assert_eq!(entre(s, &pour("r9")), Vec::<u64>::new());
        let tous = reussi(s.versions_entre(&tout()), "versions_entre");
        assert_eq!(tous[1].equipements, vec![id("r1"), id("r2")]);
        // Avec une borne de temps.
        let f = FiltreTemps {
            equipement: Some(id("r1")),
            jusqu_a: Some(h(300)),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &f), vec![3, 1]);
    });
}

// exigence: NSO-CLI-AFFICHAGE-06
#[test]
fn temps_versions_entre_pagination_sans_doublon() {
    let banc = Banc::en_memoire();
    for i in 1..=25u64 {
        let d = format!("d{i}");
        let auteur = if i % 2 == 1 { "alice" } else { "bob" };
        banc.ecrire(
            auteur,
            "c",
            1000 + i * 10,
            &[("r1", cfg(&[("eth0", &d, "")]))],
        );
    }
    sur_les_deux(&banc, |s| {
        // Pages de 7 avec le curseur `avant` = numéro du dernier commit de la page précédente.
        let mut pages: Vec<Vec<u64>> = Vec::new();
        let mut avant: Option<NumeroCommit> = None;
        for _ in 0..10 {
            let f = FiltreTemps {
                limite: Some(7),
                avant,
                ..FiltreTemps::default()
            };
            let page = entre(s, &f);
            match page.last() {
                Some(dernier) => avant = Some(n(*dernier)),
                None => break,
            }
            pages.push(page);
        }
        let tailles: Vec<usize> = pages.iter().map(Vec::len).collect();
        assert_eq!(tailles, vec![7, 7, 7, 4]);
        let reunion: Vec<u64> = pages.concat();
        let attendu: Vec<u64> = (1..=25).rev().collect();
        assert_eq!(reunion, attendu);
        // `avant` est exclu ; un curseur au-delà du dernier commit ne borne rien.
        let f = |a: u64| FiltreTemps {
            avant: Some(n(a)),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &f(1)), Vec::<u64>::new());
        assert_eq!(entre(s, &f(0)), Vec::<u64>::new());
        assert_eq!(entre(s, &f(3)), vec![2, 1]);
        assert_eq!(entre(s, &f(1000)), attendu);
        // La limite s'applique après les autres filtres.
        let alice = FiltreTemps {
            auteur: Some("alice".to_owned()),
            limite: Some(5),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &alice), vec![25, 23, 21, 19, 17]);
        let page_alice = FiltreTemps {
            auteur: Some("alice".to_owned()),
            limite: Some(3),
            avant: Some(n(19)),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &page_alice), vec![17, 15, 13]);
    });
}

// exigence: NSO-CLI-AFFICHAGE-06
#[test]
fn temps_versions_entre_limite_zero() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        let zero = FiltreTemps {
            limite: Some(0),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &zero), Vec::<u64>::new());
        let zero_auteur = FiltreTemps {
            limite: Some(0),
            auteur: Some("alice".to_owned()),
            depuis: Some(h(1)),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &zero_auteur), Vec::<u64>::new());
        let un = FiltreTemps {
            limite: Some(1),
            ..FiltreTemps::default()
        };
        assert_eq!(entre(s, &un), vec![3]);
    });
}

// ---------------------------------------------------------------------------------------------
// version_a_pour, lire_version_a
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn temps_version_a_pour_equipement() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "1", 10, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "2", 20, &[("r2", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "3", 30, &[("r2", cfg(&[("eth0", "b", "")]))]);
    banc.ecrire("alice", "4", 40, &[("r1", cfg(&[("eth0", "b", "")]))]);
    sur_les_deux(&banc, |s| {
        let pour = |e: &str, t: u64| reussi(s.version_a_pour(e, t), "version_a_pour").map(|v| v.0);
        assert_eq!(pour("r1", 30), Some(1));
        assert_eq!(pour("r1", 40), Some(4));
        assert_eq!(pour("r1", 39), Some(1));
        assert_eq!(pour("r1", 9), None);
        assert_eq!(pour("r2", 30), Some(3));
        assert_eq!(pour("r2", 29), Some(2));
        assert_eq!(pour("r2", 19), None);
        assert_eq!(pour("r2", u64::MAX), Some(3));
        // Équipement inconnu : `None`, sans erreur.
        assert_eq!(pour("r9", 40), None);
    });
}

// exigence: BRIEF-SIG-3, RFC8342-5.1.3-MUST-2
#[test]
fn temps_lire_version_a_autres_equipements_changes() {
    let banc = Banc::en_memoire();
    let x = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    banc.ecrire("alice", "r1", 100, &[("r1", x.clone())]);
    banc.ecrire("alice", "r2", 200, &[("r2", cfg(&[("eth0", "z", "")]))]);
    sur_les_deux(&banc, |s| {
        // `r1` n'est pas touché au commit 2 : sa config est celle du commit 1, contenu exact.
        let lue = reussi(s.lire_version_a("r1", 200), "lire_version_a");
        assert_eq!(lue.as_ref(), Some(&x));
        let lue_t1 = reussi(s.lire_version_a("r1", 100), "lire_version_a");
        assert_eq!(lue_t1.as_ref(), Some(&x));
        let lue_apres = reussi(s.lire_version_a("r1", u64::MAX), "lire_version_a");
        assert_eq!(lue_apres.as_ref(), Some(&x));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_lire_version_a_sans_config() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "r2", 100, &[("r2", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "r1", 200, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.retirer("alice", "retrait", 300, "r1");
    sur_les_deux(&banc, |s| {
        let lue = |e: &str, t: u64| reussi(s.lire_version_a(e, t), "lire_version_a");
        // Avant le premier commit, et avant l'ajout de `r1` (un commit existe pourtant).
        assert_eq!(lue("r1", 50), None);
        assert_eq!(va(s, 100), Some(1));
        assert_eq!(lue("r1", 100), None);
        // Présent entre l'ajout et le retrait.
        assert!(lue("r1", 200).is_some());
        assert!(lue("r1", 299).is_some());
        // Après le retrait.
        assert_eq!(lue("r1", 300), None);
        assert_eq!(lue("r1", u64::MAX), None);
        // `r2` n'a pas bougé, et un inconnu n'a jamais de config.
        assert!(lue("r2", u64::MAX).is_some());
        assert_eq!(lue("r9", 300), None);
    });
}

// ---------------------------------------------------------------------------------------------
// historique_chemin
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_creation_modification() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    // Commit 2 : une autre interface, la feuille suivie ne bouge pas.
    banc.ecrire(
        "bob",
        "deux",
        200,
        &[("r1", cfg(&[("eth0", "a", ""), ("eth1", "x", "")]))],
    );
    banc.ecrire(
        "alice",
        "trois",
        300,
        &[("r1", cfg(&[("eth0", "b", ""), ("eth1", "x", "")]))],
    );
    sur_les_deux(&banc, |s| {
        let l = reussi(
            s.historique_chemin("r1", &ch(&feuille("eth0", "description")), &tout()),
            "historique_chemin",
        );
        // Plus récent d'abord, avec auteur, date et message de chaque commit.
        assert_eq!(
            l,
            vec![
                banc.chg(3, NatureChangement::Modification),
                banc.chg(1, NatureChangement::Creation),
            ]
        );
        assert_eq!(l[0].commit.auteur, "alice");
        assert_eq!(l[0].commit.horodatage, h(300));
        assert_eq!(l[1].commit.message, "un");
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_jamais_change() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        // La feuille `mtu` n'a jamais existé ; `eth1` n'existe pas avant le commit 3.
        let jamais = reussi(
            s.historique_chemin("r1", &ch(&feuille("eth0", "mtu")), &tout()),
            "historique_chemin",
        );
        assert!(jamais.is_empty());
        // Un chemin valide mais absent partout : liste vide, sans erreur.
        let absent = reussi(
            s.historique_chemin("r1", &ch(&feuille("eth7", "description")), &tout()),
            "historique_chemin",
        );
        assert!(absent.is_empty());
        // `eth1` n'a changé qu'une fois (création au commit 3).
        let eth1 = reussi(
            s.historique_chemin("r1", &ch("/ex-st:conf/interface[name='eth1']"), &tout()),
            "historique_chemin",
        );
        assert_eq!(eth1, vec![banc.chg(3, NatureChangement::Creation)]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_suppression() {
    let banc = Banc::en_memoire();
    banc.ecrire(
        "alice",
        "un",
        100,
        &[("r1", cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]))],
    );
    banc.ecrire(
        "alice",
        "deux",
        200,
        &[("r1", cfg(&[("eth0", "a2", "1500"), ("eth1", "b", "")]))],
    );
    banc.ecrire("bob", "trois", 300, &[("r1", cfg(&[("eth1", "b", "")]))]);
    sur_les_deux(&banc, |s| {
        let entree = "/ex-st:conf/interface[name='eth0']";
        let l = reussi(
            s.historique_chemin("r1", &ch(entree), &tout()),
            "historique_chemin",
        );
        // Création au 1, modification d'un descendant au 2, suppression au 3.
        assert_eq!(
            l,
            vec![
                banc.chg(3, NatureChangement::Suppression),
                banc.chg(2, NatureChangement::Modification),
                banc.chg(1, NatureChangement::Creation),
            ]
        );
        // Une feuille du sous-arbre supprimé : créée au 1, modifiée au 2, supprimée au 3.
        let feuille_d = reussi(
            s.historique_chemin("r1", &ch(&feuille("eth0", "description")), &tout()),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&feuille_d), vec![3, 2, 1]);
        assert_eq!(feuille_d[0].nature, NatureChangement::Suppression);
        // Le frère `eth1` n'a pas bougé après sa création.
        let eth1 = reussi(
            s.historique_chemin("r1", &ch("/ex-st:conf/interface[name='eth1']"), &tout()),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&eth1), vec![1]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_descendant_compte() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "1500")]))]);
    banc.ecrire(
        "alice",
        "deux",
        200,
        &[("r1", cfg(&[("eth0", "b", "1500")]))],
    );
    banc.ecrire(
        "alice",
        "trois",
        300,
        &[("r1", cfg(&[("eth0", "b", "1501")]))],
    );
    sur_les_deux(&banc, |s| {
        let hist = |chemin: &CheminDonnees| {
            numeros_chemin(&reussi(
                s.historique_chemin("r1", chemin, &tout()),
                "historique_chemin",
            ))
        };
        // Le parent voit tous les commits où un descendant a changé.
        assert_eq!(
            hist(&ch("/ex-st:conf/interface[name='eth0']")),
            vec![3, 2, 1]
        );
        assert_eq!(hist(&ch("/ex-st:conf")), vec![3, 2, 1]);
        // Le chemin vide désigne toute la config.
        assert_eq!(hist(&CheminDonnees::racine()), vec![3, 2, 1]);
        // Une feuille ne voit pas les changements de sa sœur.
        assert_eq!(hist(&ch(&feuille("eth0", "description"))), vec![2, 1]);
        assert_eq!(hist(&ch(&feuille("eth0", "mtu"))), vec![3, 1]);
        let l = reussi(
            s.historique_chemin("r1", &ch("/ex-st:conf/interface[name='eth0']"), &tout()),
            "historique_chemin",
        );
        assert_eq!(l[0].nature, NatureChangement::Modification);
    });
}

// exigence: NSO-TXN-ROLLBACK-03
#[test]
fn temps_historique_chemin_auteur_et_date() {
    let banc = Banc::en_memoire();
    banc.ecrire(
        "alice",
        "premier",
        1_000,
        &[("r1", cfg(&[("eth0", "a", "")]))],
    );
    banc.ecrire("bob", "second", 2_000, &[("r1", cfg(&[("eth0", "b", "")]))]);
    banc.ecrire(
        "alice",
        "troisième",
        3_000,
        &[("r1", cfg(&[("eth0", "c", "")]))],
    );
    sur_les_deux(&banc, |s| {
        let chemin = feuille("eth0", "description");
        let l = reussi(
            s.historique_chemin("r1", &ch(&chemin), &tout()),
            "historique_chemin",
        );
        let attendu: Vec<(&str, u64, &str)> = vec![
            ("alice", 3_000, "troisième"),
            ("bob", 2_000, "second"),
            ("alice", 1_000, "premier"),
        ];
        let lu: Vec<(&str, u64, &str)> = l
            .iter()
            .map(|c| {
                (
                    c.commit.auteur.as_str(),
                    c.commit.horodatage.0,
                    c.commit.message.as_str(),
                )
            })
            .collect();
        assert_eq!(lu, attendu);
        assert_eq!(l[0].commit.equipements, vec![id("r1")]);
        // Le filtre agit sur l'historique du chemin : auteur, bornes, limite, curseur.
        let par_bob = FiltreTemps {
            auteur: Some("bob".to_owned()),
            ..FiltreTemps::default()
        };
        let lb = reussi(
            s.historique_chemin("r1", &ch(&chemin), &par_bob),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&lb), vec![2]);
        let borne = FiltreTemps {
            depuis: Some(h(1_500)),
            jusqu_a: Some(h(2_500)),
            ..FiltreTemps::default()
        };
        let lt = reussi(
            s.historique_chemin("r1", &ch(&chemin), &borne),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&lt), vec![2]);
        let page = FiltreTemps {
            limite: Some(1),
            avant: Some(n(3)),
            ..FiltreTemps::default()
        };
        let lp = reussi(
            s.historique_chemin("r1", &ch(&chemin), &page),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&lp), vec![2]);
        // `filtre.equipement` est ignoré : le paramètre `equipement` prime.
        let autre = FiltreTemps {
            equipement: Some(id("r2")),
            ..FiltreTemps::default()
        };
        let la = reussi(
            s.historique_chemin("r1", &ch(&chemin), &autre),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&la), vec![3, 2, 1]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_equipement_inconnu() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    sur_les_deux(&banc, |s| {
        // Sans fiche : liste vide, sans erreur (comme `journal`).
        let l = reussi(
            s.historique_chemin("r9", &ch(&feuille("eth0", "description")), &tout()),
            "historique_chemin",
        );
        assert!(l.is_empty());
        let zero = FiltreTemps {
            limite: Some(0),
            ..FiltreTemps::default()
        };
        let lz = reussi(
            s.historique_chemin("r1", &ch(&feuille("eth0", "description")), &zero),
            "historique_chemin",
        );
        assert!(lz.is_empty());
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_retrait_equipement() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.retirer("bob", "deux", 200, "r1");
    sur_les_deux(&banc, |s| {
        // Après le retrait, l'empreinte de la branche vaut `None` : c'est une suppression.
        let l = reussi(
            s.historique_chemin("r1", &ch("/ex-st:conf/interface[name='eth0']"), &tout()),
            "historique_chemin",
        );
        assert_eq!(
            l,
            vec![
                banc.chg(2, NatureChangement::Suppression),
                banc.chg(1, NatureChangement::Creation),
            ]
        );
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_autre_equipement() {
    let banc = Banc::en_memoire();
    banc.ecrire(
        "alice",
        "un",
        100,
        &[
            ("r1", cfg(&[("eth0", "a", "")])),
            ("r2", cfg(&[("eth0", "a", "")])),
        ],
    );
    banc.modifier_et_retirer("bob", "deux", 200, ("r1", cfg(&[("eth0", "b", "")])), "r2");
    sur_les_deux(&banc, |s| {
        // Le retrait de `r2` dans le même commit n'entre pas dans l'historique de `r1`.
        let l = reussi(
            s.historique_chemin("r1", &ch("/ex-st:conf/interface[name='eth0']"), &tout()),
            "historique_chemin",
        );
        assert_eq!(
            l,
            vec![
                banc.chg(2, NatureChangement::Modification),
                banc.chg(1, NatureChangement::Creation),
            ]
        );
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_historique_chemin_erreurs() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    // `analyser` refuse un premier pas sans module : on construit le chemin à la main.
    let sans_module = CheminDonnees::depuis_etapes(vec![
        Etape::simple(None, "conf"),
        Etape::simple(None, "interface"),
    ]);
    sur_les_deux(&banc, |s| {
        // Chemin non normalisé (le premier pas n'a pas son module) : `CheminInvalide`.
        let r = s.historique_chemin("r1", &sans_module, &tout());
        assert!(matches!(r, Err(ErreurStockage::CheminInvalide { .. })));
        // Même ordre de contrôle pour un équipement inconnu (le chemin est contrôlé d'abord).
        let r = s.historique_chemin("r9", &sans_module, &tout());
        assert!(matches!(r, Err(ErreurStockage::CheminInvalide { .. })));
        // Intervalle à l'envers : `InstantInvalide`, avant tout contrôle de chemin.
        let envers = FiltreTemps {
            depuis: Some(h(200)),
            jusqu_a: Some(h(100)),
            ..FiltreTemps::default()
        };
        let r = s.historique_chemin("r1", &sans_module, &envers);
        assert!(matches!(r, Err(ErreurStockage::InstantInvalide { .. })));
        let r = s.historique_chemin("r1", &ch(&feuille("eth0", "description")), &envers);
        assert!(matches!(r, Err(ErreurStockage::InstantInvalide { .. })));
    });
}

// ---------------------------------------------------------------------------------------------
// métadonnées, réouverture, instantané, lecture seule, marqueurs, schéma
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TXN-ROLLBACK-08, NSO-TXN-ROLLBACK-03
#[test]
fn temps_metadonnees_relues_a_l_identique() {
    let message =
        "mise en service\ndeuxième ligne\n\n  avec des espaces \ntransaction 00000000000000aa";
    let mut banc = Banc::fichier("meta");
    banc.ecrire(
        "alice",
        message,
        1_700_000_000_123,
        &[("r1", cfg(&[("eth0", "a", "")]))],
    );
    let attendu = ResumeCommit {
        numero: n(1),
        auteur: "alice".to_owned(),
        horodatage: h(1_700_000_000_123),
        message: message.to_owned(),
        equipements: vec![id("r1")],
    };
    let verifier = |banc: &Banc| {
        sur_les_deux(banc, |s| {
            let l = reussi(s.versions_entre(&tout()), "versions_entre");
            assert_eq!(l, vec![attendu.clone()]);
            let c = reussi(
                s.historique_chemin("r1", &ch(&feuille("eth0", "description")), &tout()),
                "historique_chemin",
            );
            assert_eq!(
                c,
                vec![ChangementChemin {
                    commit: attendu.clone(),
                    nature: NatureChangement::Creation,
                }]
            );
        });
        // Le journal de J1 dit la même chose.
        let j = reussi(
            banc.magasin.journal(&FiltreJournal::default()),
            "journal J1",
        );
        assert_eq!(j, vec![attendu.clone()]);
    };
    verifier(&banc);
    banc.rouvrir();
    verifier(&banc);
}

// exigence: BRIEF-TECH-8
#[test]
fn temps_apres_reouverture_memes_reponses() {
    let mut banc = Banc::fichier("reouverture");
    banc.trois_commits();
    let avant = bilan(&banc.magasin);
    // Le bilan n'est pas vide : il fixe les réponses attendues, pas seulement leur stabilité.
    assert_eq!(
        avant.version_a,
        vec![
            None,
            None,
            Some(n(1)),
            Some(n(1)),
            Some(n(2)),
            Some(n(2)),
            Some(n(3)),
            Some(n(3)),
            Some(n(3)),
        ]
    );
    assert_eq!(numeros(&avant.entre[0]), vec![3, 2, 1]);
    assert_eq!(numeros(&avant.entre[1]), vec![3, 1]);
    assert_eq!(numeros(&avant.entre[2]), vec![2, 1]);
    assert_eq!(numeros(&avant.entre[3]), vec![3, 2]);
    assert_eq!(numeros_chemin(&avant.chemin[0]), vec![2, 1]);
    let vue = reussi(banc.magasin.lecture(), "instantané");
    assert_eq!(bilan(&vue), avant);
    drop(vue);
    banc.rouvrir();
    assert_eq!(bilan(&banc.magasin), avant);
    let vue = reussi(banc.magasin.lecture(), "instantané");
    assert_eq!(bilan(&vue), avant);
    // Le contenu relu à l'instant 250 est la config du commit 2.
    let lue = reussi(
        banc.magasin.lire_version_a(&id("r1"), h(250), &ctx()),
        "lire",
    );
    assert_eq!(lue, Some(cfg(&[("eth0", "b", "")])));
}

// exigence: BRIEF-TECH-8
#[test]
fn temps_instantane_coherent() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    let vue = reussi(banc.magasin.lecture(), "instantané");
    let avant = bilan(&vue);
    // Un commit écrit après la prise de l'instantané lui est invisible.
    banc.ecrire(
        "carole",
        "quatre",
        400,
        &[("r1", cfg(&[("eth0", "z", "")]))],
    );
    assert_eq!(bilan(&vue), avant);
    assert_eq!(va(&vue, 500), Some(3));
    assert_eq!(entre(&vue, &tout()), vec![3, 2, 1]);
    let lue = reussi(vue.lire_version_a(&id("r1"), h(500), &ctx()), "lire");
    assert_eq!(lue, Some(cfg(&[("eth0", "b", ""), ("eth1", "c", "")])));
    // Le magasin, lui, voit le nouveau commit.
    assert_eq!(va(&banc.magasin, 500), Some(4));
    assert_eq!(entre(&banc.magasin, &tout()), vec![4, 3, 2, 1]);
    assert_ne!(bilan(&banc.magasin), avant);
}

// exigence: BRIEF-TECH-8
#[test]
fn temps_aucune_ecriture() {
    let banc = Banc::en_memoire();
    banc.trois_commits();
    let dernier = reussi(banc.magasin.dernier_commit(), "dernier_commit");
    let journal = reussi(banc.magasin.journal(&FiltreJournal::default()), "journal");
    let fiches = reussi(banc.magasin.fiches(), "fiches");
    let avant = bilan(&banc.magasin);
    sur_les_deux(&banc, |s| {
        let _ = bilan(s);
        let _ = s.schema_version("r1", 1);
        let _ = s.versions_entre(&FiltreTemps {
            depuis: Some(h(10)),
            jusqu_a: Some(h(5)),
            ..FiltreTemps::default()
        });
    });
    assert_eq!(
        reussi(banc.magasin.dernier_commit(), "dernier_commit"),
        dernier
    );
    assert_eq!(dernier, Some(n(3)));
    assert_eq!(
        reussi(banc.magasin.journal(&FiltreJournal::default()), "journal"),
        journal
    );
    assert_eq!(reussi(banc.magasin.fiches(), "fiches"), fiches);
    assert_eq!(bilan(&banc.magasin), avant);
}

// exigence: BRIEF-SIG-3
#[test]
fn temps_marqueurs_visibles() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "réel", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.blanc("systeme", "marqueur un", 200);
    banc.blanc("systeme", "marqueur deux", 300);
    banc.ecrire("bob", "réel", 400, &[("r1", cfg(&[("eth0", "b", "")]))]);
    sur_les_deux(&banc, |s| {
        // Les marqueurs sont rendus et comptés : le masquage est du ressort de la CLI.
        let l = reussi(s.versions_entre(&tout()), "versions_entre");
        assert_eq!(numeros(&l), vec![4, 3, 2, 1]);
        assert!(l[1].equipements.is_empty() && l[2].equipements.is_empty());
        assert_eq!(l[1].message, "marqueur deux");
        assert_eq!(va(s, 250), Some(2));
        assert_eq!(va(s, 300), Some(3));
        assert_eq!(
            entre(
                s,
                &FiltreTemps {
                    auteur: Some("systeme".to_owned()),
                    ..FiltreTemps::default()
                }
            ),
            vec![3, 2]
        );
        // Aucun marqueur dans l'historique d'un chemin : aucune branche n'a changé.
        let c = reussi(
            s.historique_chemin("r1", &ch(&feuille("eth0", "description")), &tout()),
            "historique_chemin",
        );
        assert_eq!(numeros_chemin(&c), vec![4, 1]);
        // Ni dans `version_a_pour` : ils ne touchent aucun équipement.
        assert_eq!(reussi(s.version_a_pour("r1", 350), "pour"), Some(n(1)));
    });
}

// exigence: BRIEF-SIG-3, BRIEF-TECH-7
#[test]
fn temps_empreinte_schema_version() {
    let banc = Banc::en_memoire();
    banc.ecrire("alice", "r2", 100, &[("r2", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "r1", 200, &[("r1", cfg(&[("eth0", "a", "")]))]);
    banc.ecrire("alice", "r2 bis", 300, &[("r2", cfg(&[("eth0", "b", "")]))]);
    sur_les_deux(&banc, |s| {
        let empreinte = ctx().empreinte();
        let schema = |e: &str, num: u64| reussi(s.schema_version(e, num), "schema_version");
        // Schéma de la config à la version (même si le commit ne touche pas l'équipement).
        assert_eq!(schema("r1", 2), Some(empreinte));
        assert_eq!(schema("r1", 3), Some(empreinte));
        assert_eq!(schema("r2", 1), Some(empreinte));
        // Pas de config à cette version : `None`, sans schéma demandé.
        assert_eq!(schema("r1", 1), None);
        assert_eq!(schema("r9", 3), None);
        // Version inconnue : `CommitInconnu`, même pour un équipement inconnu.
        for (e, num) in [("r1", 0u64), ("r1", 4), ("r9", 0), ("r9", 4)] {
            let r = s.schema_version(e, num);
            assert!(matches!(
                r,
                Err(ErreurStockage::CommitInconnu { numero }) if numero == n(num)
            ));
        }
    });
}
