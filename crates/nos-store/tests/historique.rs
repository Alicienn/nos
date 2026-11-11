//! Tests d'acceptation (WP117T) : historique minimal de `nos-store` (journal des commits,
//! lecture d'une version passée).
//!
//! Les signatures et les règles viennent du contrat accepté `contrats/nos-store/store.md` (§2, §4.4,
//! §5) ; là où la spec du paquet et le contrat divergent, le test suit le contrat (voir le rapport).
//! Le module YANG est inventé pour ces tests. Les configurations sont décrites par un petit modèle
//! en mémoire (`Modele` : interface -> description) qui sert d'oracle.
//!
//! La formule exacte des instantanés (contrat §4.4) n'est pas testée ici : les tests par intervalle
//! vérifient seulement par l'API publique que `lire_version` reste juste pour chaque version.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::{ChangementEnregistre, FournisseurSchemas};
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    OptionsMagasin,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, EmpreinteSchema, FormatSource};
use proptest::prelude::*;

const T_HISTO: &str = r#"
module t-histo {
  yang-version 1.1; namespace "urn:nos:test:histo"; prefix th;
  container systeme {
    leaf nom-hote { type string; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string; }
    }
  }
}
"#;

/// Même module avec une feuille de plus et une révision : une empreinte de schéma différente
/// (l'empreinte de nos-yang dépend du nom et de la révision des modules, pas de leur texte).
const T_HISTO_AUTRE: &str = r#"
module t-histo {
  yang-version 1.1; namespace "urn:nos:test:histo"; prefix th;
  revision 2026-11-10;
  container systeme {
    leaf nom-hote { type string; }
    leaf extra { type string; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string; }
    }
  }
}
"#;

const R: &str = "/t-histo:systeme";

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn compiler(texte: &str) -> Arc<ContexteYang> {
    let b = reussi(
        ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang),
        "module de test",
    );
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(T_HISTO)))
}

fn ctx_autre() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(T_HISTO_AUTRE)))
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

/// Modèle d'une config : interface -> description.
type Modele = BTreeMap<String, String>;

fn modele(paires: &[(&str, &str)]) -> Modele {
    paires
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

fn arbre_de(m: &Modele) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (nom, descr) in m {
        let chemin = ch(&format!("{R}/interface[nom='{nom}']/description"));
        reussi(a.definir_texte(&chemin, descr), "définir la description");
    }
    a
}

fn numeros(j: &[ResumeCommit]) -> Vec<u64> {
    j.iter().map(|r| r.numero.0).collect()
}

/// Dossier temporaire unique, supprimé à la fin du test (même en cas d'échec).
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau(nom: &str) -> Dossier {
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let numero = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let chemin = std::env::temp_dir().join(format!(
            "nos-store-wp117t-{}-{numero}-{nom}",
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

/// Une opération d'un commit de test.
#[derive(Debug, Clone)]
enum Op {
    /// Écrit la config (crée la fiche si besoin).
    Ecrit(String, Modele),
    /// Remplace ou crée la fiche seule.
    FicheSeule(String),
    /// `Fiche None` : retire la fiche et la config.
    Retire(String),
    /// `[Fiche None, Fiche Some, Config base None]` : retire puis recrée dans le même commit.
    Recree(String, Modele),
}

fn ecrit(e: &str, m: Modele) -> Op {
    Op::Ecrit(e.to_owned(), m)
}

fn fiche_seule(e: &str) -> Op {
    Op::FicheSeule(e.to_owned())
}

fn retire(e: &str) -> Op {
    Op::Retire(e.to_owned())
}

fn recree(e: &str, m: Modele) -> Op {
    Op::Recree(e.to_owned(), m)
}

/// État du modèle après un commit.
#[derive(Debug, Clone, Default)]
struct Etat {
    versions: BTreeMap<String, u64>,
    modeles: BTreeMap<String, Modele>,
    fiches: BTreeSet<String>,
}

/// Magasin et oracle : tout ce qui est écrit est aussi noté dans le modèle.
struct Banc {
    magasin: Magasin,
    dossier: Option<Dossier>,
    options: OptionsMagasin,
    etat: Etat,
    /// Par commit (indice = numéro - 1) : config écrite (`Some`) ou retirée (`None`) par équipement.
    ecrits: Vec<Vec<(String, Option<Modele>)>>,
    /// Par commit : les changements envoyés au magasin.
    envoyes: Vec<Vec<ChangementEquipement>>,
}

impl Banc {
    fn en_memoire() -> Banc {
        Banc {
            magasin: reussi(Magasin::en_memoire(), "magasin en mémoire"),
            dossier: None,
            options: OptionsMagasin::default(),
            etat: Etat::default(),
            ecrits: Vec::new(),
            envoyes: Vec::new(),
        }
    }

    fn fichier(nom: &str, intervalle: u32) -> Banc {
        let dossier = Dossier::nouveau(nom);
        let options = OptionsMagasin {
            intervalle_instantanes: intervalle,
            ..OptionsMagasin::default()
        };
        let magasin = reussi(
            Magasin::ouvrir(&dossier.base(), options.clone()),
            "ouverture",
        );
        Banc {
            magasin,
            dossier: Some(dossier),
            options,
            etat: Etat::default(),
            ecrits: Vec::new(),
            envoyes: Vec::new(),
        }
    }

    fn chemin(&self) -> PathBuf {
        match &self.dossier {
            Some(d) => d.base(),
            None => panic!("magasin en mémoire : pas de fichier"),
        }
    }

    /// Ferme le magasin (le fichier est alors libre) puis le rouvre avec les mêmes options.
    fn rouvrir(&mut self) {
        self.fermer();
        let chemin = self.chemin();
        self.magasin = reussi(
            Magasin::ouvrir(&chemin, self.options.clone()),
            "réouverture",
        );
    }

    /// Ferme le magasin : il est remplacé par un magasin en mémoire sans rapport.
    fn fermer(&mut self) {
        let _ancien = std::mem::replace(
            &mut self.magasin,
            reussi(Magasin::en_memoire(), "magasin de remplacement"),
        );
    }

    fn prochain(&self) -> u64 {
        self.ecrits.len() as u64 + 1
    }

    /// Construit les changements d'un commit et l'état du modèle qui en résulte.
    fn construire(&self, ops: &[Op]) -> (Vec<ChangementEquipement>, Etat) {
        let mut etat = self.etat.clone();
        let mut changements = Vec::new();
        let numero = self.prochain();
        for op in ops {
            match op {
                Op::Ecrit(e, m) => {
                    if !etat.fiches.contains(e) {
                        changements.push(ChangementEquipement::Fiche {
                            equipement: id(e),
                            fiche: Some(format!("fiche {e}").into_bytes()),
                        });
                        etat.fiches.insert(e.clone());
                    }
                    let base = etat.versions.get(e).copied().map(NumeroCommit);
                    let vide = Modele::new();
                    let avant = arbre_de(etat.modeles.get(e).unwrap_or(&vide));
                    let difference = reussi(diff(&avant, &arbre_de(m)), "différence");
                    changements.push(ChangementEquipement::Config {
                        equipement: id(e),
                        base,
                        difference,
                    });
                    etat.versions.insert(e.clone(), numero);
                    etat.modeles.insert(e.clone(), m.clone());
                }
                Op::FicheSeule(e) => {
                    changements.push(ChangementEquipement::Fiche {
                        equipement: id(e),
                        fiche: Some(format!("fiche {e} remplacée au commit {numero}").into_bytes()),
                    });
                    etat.fiches.insert(e.clone());
                }
                Op::Retire(e) => {
                    changements.push(ChangementEquipement::Fiche {
                        equipement: id(e),
                        fiche: None,
                    });
                    etat.fiches.remove(e);
                    etat.versions.remove(e);
                    etat.modeles.remove(e);
                }
                Op::Recree(e, m) => {
                    changements.push(ChangementEquipement::Fiche {
                        equipement: id(e),
                        fiche: None,
                    });
                    changements.push(ChangementEquipement::Fiche {
                        equipement: id(e),
                        fiche: Some(format!("fiche {e} recréée").into_bytes()),
                    });
                    let difference = reussi(
                        diff(&arbre_de(&Modele::new()), &arbre_de(m)),
                        "différence depuis l'arbre vide",
                    );
                    changements.push(ChangementEquipement::Config {
                        equipement: id(e),
                        base: None,
                        difference,
                    });
                    etat.fiches.insert(e.clone());
                    etat.versions.insert(e.clone(), numero);
                    etat.modeles.insert(e.clone(), m.clone());
                }
            }
        }
        (changements, etat)
    }

    fn nouveau_commit(
        auteur: &str,
        message: &str,
        horodatage: u64,
        changements: Vec<ChangementEquipement>,
    ) -> NouveauCommit {
        NouveauCommit {
            auteur: auteur.to_owned(),
            message: message.to_owned(),
            horodatage: Horodatage(horodatage),
            changements,
        }
    }

    /// Tente un commit sans toucher au modèle (pour les cas d'erreur).
    fn essayer(
        &self,
        auteur: &str,
        message: &str,
        horodatage: u64,
        ops: &[Op],
    ) -> Result<NumeroCommit, ErreurStockage> {
        let (changements, _) = self.construire(ops);
        self.magasin.valider_commit(Banc::nouveau_commit(
            auteur,
            message,
            horodatage,
            changements,
        ))
    }

    /// Commit réussi : le numéro rendu doit être le suivant, sans trou.
    fn commit(
        &mut self,
        auteur: &str,
        message: &str,
        horodatage: u64,
        ops: Vec<Op>,
    ) -> NumeroCommit {
        let (changements, etat) = self.construire(&ops);
        let attendu = NumeroCommit(self.prochain());
        let numero = reussi(
            self.magasin.valider_commit(Banc::nouveau_commit(
                auteur,
                message,
                horodatage,
                changements.clone(),
            )),
            "valider_commit",
        );
        assert_eq!(numero, attendu, "numéro rendu par valider_commit");
        let mut notes = Vec::new();
        for op in &ops {
            match op {
                Op::Ecrit(e, m) | Op::Recree(e, m) => notes.push((e.clone(), Some(m.clone()))),
                Op::Retire(e) => notes.push((e.clone(), None)),
                Op::FicheSeule(_) => {}
            }
        }
        self.ecrits.push(notes);
        self.envoyes.push(changements);
        self.etat = etat;
        numero
    }

    /// Commit simple de l'auteur `test`.
    fn simple(&mut self, ops: Vec<Op>) -> NumeroCommit {
        let h = 1_700_000_000_000 + self.prochain();
        self.commit("test", "commit de test", h, ops)
    }

    /// Config attendue de `e` juste après le commit `i` : dernière écriture à ou avant `i`.
    fn attendu(&self, e: &str, i: u64) -> Option<ArbreDonnees> {
        let mut courant: Option<&Modele> = None;
        for notes in self.ecrits.iter().take(i as usize) {
            for (nom, m) in notes {
                if nom == e {
                    courant = m.as_ref();
                }
            }
        }
        courant.map(arbre_de)
    }

    fn equipements_connus(&self) -> BTreeSet<String> {
        self.ecrits
            .iter()
            .flatten()
            .map(|(nom, _)| nom.clone())
            .collect()
    }

    /// Écarts de `lire_version` (magasin et instantané) avec l'oracle, pour tout équipement et tout commit.
    fn ecarts_de_relecture(&self) -> Vec<String> {
        let vue = reussi(self.magasin.lecture(), "lecture");
        let schema = ctx();
        let mut ecarts = Vec::new();
        for i in 1..=self.ecrits.len() as u64 {
            for e in self.equipements_connus() {
                let attendu = self.attendu(&e, i);
                let lu = reussi(
                    self.magasin.lire_version(&id(&e), n(i), &schema),
                    "lire_version",
                );
                if lu != attendu {
                    ecarts.push(format!("{e} à la version {i}"));
                }
                let lu_vue = reussi(vue.lire_version(&id(&e), n(i), &schema), "lire_version");
                if lu_vue != attendu {
                    ecarts.push(format!("{e} à la version {i} (instantané)"));
                }
            }
        }
        ecarts
    }

    /// Vérifie `lire_version` pour tout équipement et tout commit.
    fn verifier_toutes_les_versions(&self) {
        assert_eq!(self.ecarts_de_relecture(), Vec::<String>::new());
    }

    fn journal(&self) -> Vec<ResumeCommit> {
        reussi(self.magasin.journal(&FiltreJournal::default()), "journal")
    }
}

fn filtre(equipement: Option<&str>, depuis: Option<u64>, limite: Option<usize>) -> FiltreJournal {
    FiltreJournal {
        equipement: equipement.map(id),
        depuis: depuis.map(NumeroCommit),
        limite,
    }
}

/// Fournisseur de schémas qui ne connaît rien.
struct SansSchema;

impl FournisseurSchemas for SansSchema {
    fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        None
    }
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_vide() {
    let b = Banc::en_memoire();
    assert!(b.journal().is_empty(), "journal d'une base neuve");
    assert_eq!(reussi(b.magasin.dernier_commit(), "dernier_commit"), None);
    assert_eq!(
        reussi(b.magasin.detail_commit(n(1), &ctx()), "detail_commit"),
        None
    );
    assert!(matches!(
        b.magasin.lire_version(&id("r1"), n(1), &ctx()),
        Err(ErreurStockage::CommitInconnu { numero }) if numero == n(1)
    ));
    let vue = reussi(b.magasin.lecture(), "lecture");
    assert!(
        reussi(
            vue.journal(&FiltreJournal::default()),
            "journal de l'instantané"
        )
        .is_empty()
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_un_commit() {
    let mut b = Banc::en_memoire();
    let numero = b.commit(
        "alice",
        "premier",
        1_700_000_000_123,
        vec![ecrit("r1", modele(&[("e0", "uplink")]))],
    );
    assert_eq!(numero, n(1));
    assert_eq!(
        b.journal(),
        vec![ResumeCommit {
            numero: n(1),
            auteur: "alice".to_owned(),
            horodatage: Horodatage(1_700_000_000_123),
            message: "premier".to_owned(),
            equipements: vec![id("r1")],
        }]
    );
    assert_eq!(
        reussi(b.magasin.dernier_commit(), "dernier_commit"),
        Some(n(1))
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_ordre_des_commits() {
    let mut b = Banc::en_memoire();
    let n1 = b.simple(vec![ecrit("r1", modele(&[("e0", "a")]))]);
    let n2 = b.simple(vec![ecrit("r1", modele(&[("e0", "b")]))]);
    let n3 = b.simple(vec![ecrit("r1", modele(&[("e0", "c")]))]);
    assert_eq!((n1, n2, n3), (n(1), n(2), n(3)));
    // Du plus récent au plus ancien (contrat §5, `journal`).
    assert_eq!(numeros(&b.journal()), vec![3, 2, 1]);
    assert_eq!(
        reussi(b.magasin.dernier_commit(), "dernier_commit"),
        Some(n(3))
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_auteur_et_message() {
    let longue = "long ".repeat(2_000);
    let messages = [
        "été déployé — vérifié ✓\nsecond ligne avec \"guillemets\" et <balises> & co",
        "fin de ligne Windows\r\n\ttabulation et emoji 🚀 et e\u{0301} combiné",
        "",
        longue.as_str(),
    ];
    let auteurs = ["bob", "Zoë O'Brien <zoe@example.org>", "bob", "carol-2"];
    let mut b = Banc::en_memoire();
    for (i, (m, a)) in messages.iter().zip(auteurs.iter()).enumerate() {
        let nom = format!("e{i}");
        b.commit(
            a,
            m,
            1_700_000_000_000,
            vec![ecrit("r1", modele(&[(&nom, "x")]))],
        );
    }
    let journal = b.journal();
    assert_eq!(journal.len(), 4);
    for (i, resume) in journal.iter().rev().enumerate() {
        assert_eq!(
            resume.message.as_bytes(),
            messages[i].as_bytes(),
            "message du commit {}",
            i + 1
        );
        assert_eq!(
            resume.auteur.as_bytes(),
            auteurs[i].as_bytes(),
            "auteur du commit {}",
            i + 1
        );
    }
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_horodatage() {
    let mut b = Banc::en_memoire();
    // Horloge injectée par l'appelant : relue à l'identique, à la milliseconde.
    let instants = [1_700_000_000_000u64, 1_700_000_000_001, 1_700_086_400_999];
    for (i, instant) in instants.iter().enumerate() {
        b.commit(
            "alice",
            "horloge",
            *instant,
            vec![ecrit("r1", modele(&[("e0", &format!("v{i}"))]))],
        );
    }
    // Un horodatage plus ancien que celui du commit précédent est permis (contrat §2) ; l'ordre est
    // celui des numéros.
    b.commit(
        "alice",
        "horloge arrière",
        1_600_000_000_000,
        vec![ecrit("r1", modele(&[("e0", "v3")]))],
    );
    let journal = b.journal();
    assert_eq!(numeros(&journal), vec![4, 3, 2, 1]);
    let relus: Vec<u64> = journal.iter().rev().map(|r| r.horodatage.0).collect();
    assert_eq!(
        relus,
        vec![
            1_700_000_000_000,
            1_700_000_000_001,
            1_700_086_400_999,
            1_600_000_000_000
        ]
    );
    let detail = reussi(b.magasin.detail_commit(n(3), &ctx()), "detail_commit");
    match detail {
        Some(d) => assert_eq!(d.resume.horodatage, Horodatage(1_700_086_400_999)),
        None => panic!("le commit 3 existe"),
    }
}

// exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
#[test]
fn historique_lire_version() {
    let mut b = Banc::en_memoire();
    let a = modele(&[("e0", "A"), ("e1", "A1")]);
    let bb = modele(&[("e0", "B"), ("e2", "B2")]);
    let c = modele(&[("e0", "C")]);
    b.simple(vec![ecrit("r1", a.clone())]);
    b.simple(vec![ecrit("r1", bb.clone())]);
    b.simple(vec![ecrit("r1", c.clone())]);
    let schema = ctx();
    let lire = |v: u64| {
        reussi(
            b.magasin.lire_version(&id("r1"), n(v), &schema),
            "lire_version",
        )
    };
    assert_eq!(lire(1), Some(arbre_de(&a)));
    assert_eq!(lire(2), Some(arbre_de(&bb)));
    assert_eq!(lire(3), Some(arbre_de(&c)));
    // La version du dernier commit est la config courante (contrat M7).
    let courante = reussi(b.magasin.lire_config(&id("r1"), &schema), "lire_config");
    assert_eq!(courante.map(|c| c.arbre), lire(3));
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_lire_version_avant_creation() {
    let mut b = Banc::en_memoire();
    b.simple(vec![ecrit("r1", modele(&[("e0", "A")]))]);
    b.simple(vec![ecrit("r1", modele(&[("e0", "B")]))]);
    let x = modele(&[("e0", "X")]);
    b.simple(vec![ecrit("r2", x.clone())]);
    let schema = ctx();
    for v in [1, 2] {
        assert_eq!(
            reussi(
                b.magasin.lire_version(&id("r2"), n(v), &schema),
                "lire_version"
            ),
            None,
            "r2 n'existe pas encore à la version {v}"
        );
    }
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r2"), n(3), &schema),
            "lire_version"
        ),
        Some(arbre_de(&x))
    );
    // Un équipement jamais vu : « absent », pas une erreur, tant que le commit existe.
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("jamais"), n(2), &schema),
            "lire_version"
        ),
        None
    );
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_version_inconnue() {
    let mut b = Banc::en_memoire();
    b.simple(vec![ecrit("r1", modele(&[("e0", "A")]))]);
    b.simple(vec![ecrit("r1", modele(&[("e0", "B")]))]);
    b.simple(vec![ecrit("r1", modele(&[("e0", "C")]))]);
    let schema = ctx();
    for inconnue in [99u64, 0, 4] {
        // Équipement connu ou inconnu : le numéro est contrôlé en premier (contrat §5).
        for e in ["r1", "inconnu"] {
            match b.magasin.lire_version(&id(e), n(inconnue), &schema) {
                Err(erreur @ ErreurStockage::CommitInconnu { numero }) => {
                    assert_eq!(numero, n(inconnue));
                    assert!(
                        erreur.to_string().contains(&inconnue.to_string()),
                        "le message d'erreur contient le numéro"
                    );
                }
                autre => {
                    panic!("version {inconnue} de {e} : CommitInconnu attendue, reçu {autre:?}")
                }
            }
        }
    }
    // Les commits existants restent lisibles.
    assert!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(3), &schema),
            "version 3"
        )
        .is_some()
    );
    // Même règle sur l'instantané.
    let vue = reussi(b.magasin.lecture(), "lecture");
    assert!(matches!(
        vue.lire_version(&id("r1"), n(99), &schema),
        Err(ErreurStockage::CommitInconnu { numero }) if numero == n(99)
    ));
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_persistance() {
    let mut b = Banc::fichier("persistance", 16);
    b.commit(
        "alice",
        "premier\nsur deux lignes",
        1_700_000_000_000,
        vec![ecrit("r1", modele(&[("e0", "A"), ("e1", "A1")]))],
    );
    b.commit(
        "bob",
        "second, accentué : é",
        1_700_000_060_000,
        vec![
            ecrit("r1", modele(&[("e0", "B")])),
            ecrit("r2", modele(&[("e5", "X")])),
        ],
    );
    let avant = b.journal();
    assert_eq!(avant.len(), 2);
    b.rouvrir();
    assert_eq!(b.journal(), avant, "le journal relu après réouverture");
    assert_eq!(
        reussi(b.magasin.dernier_commit(), "dernier_commit"),
        Some(n(2))
    );
    b.verifier_toutes_les_versions();
    // Le numéro suivant continue sans trou après la réouverture.
    b.simple(vec![ecrit("r1", modele(&[("e0", "C")]))]);
    assert_eq!(numeros(&b.journal()), vec![3, 2, 1]);
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_coherent_avec_etat() {
    let mut b = Banc::en_memoire();
    let schema = ctx();
    let suites = [
        vec![ecrit("r1", modele(&[("e0", "A")]))],
        vec![ecrit("r2", modele(&[("e1", "X")]))],
        vec![
            ecrit("r1", modele(&[("e0", "B"), ("e2", "B2")])),
            ecrit("r2", modele(&[("e1", "Y")])),
        ],
        vec![ecrit("r1", modele(&[("e2", "B2")]))],
    ];
    for ops in suites {
        let dernier = b.simple(ops);
        for e in ["r1", "r2"] {
            let courante = reussi(b.magasin.lire_config(&id(e), &schema), "lire_config");
            let a_la_version = reussi(
                b.magasin.lire_version(&id(e), dernier, &schema),
                "lire_version",
            );
            match (&courante, &a_la_version) {
                (Some(c), Some(v)) => assert!(c.arbre == *v, "{e} : courante et version {dernier}"),
                (None, None) => {}
                _ => {
                    panic!("{e} : courante {courante:?}, à la version {dernier} : {a_la_version:?}")
                }
            }
            if let (Some(c), Some(v)) = (&courante, b.etat.versions.get(e)) {
                assert_eq!(c.version, n(*v), "version de la config courante de {e}");
            }
        }
    }
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_par_equipement() {
    let mut b = Banc::en_memoire();
    let a = modele(&[("e0", "A")]);
    let bb = modele(&[("e0", "B")]);
    let x = modele(&[("e1", "X")]);
    b.simple(vec![ecrit("r1", a.clone())]);
    b.simple(vec![ecrit("r2", x.clone())]);
    b.simple(vec![ecrit("r1", bb.clone())]);
    b.simple(vec![ecrit("r2", modele(&[("e1", "Y")]))]);
    b.simple(vec![ecrit("r2", modele(&[("e1", "Z")]))]);
    let schema = ctx();
    let lire = |e: &str, v: u64| {
        reussi(
            b.magasin.lire_version(&id(e), n(v), &schema),
            "lire_version",
        )
    };
    // Aux versions 2, 4 et 5 seul r2 a changé : r1 garde sa dernière config.
    assert_eq!(lire("r1", 2), Some(arbre_de(&a)));
    assert_eq!(lire("r1", 4), Some(arbre_de(&bb)));
    assert_eq!(lire("r1", 5), Some(arbre_de(&bb)));
    assert_eq!(lire("r2", 1), None);
    assert_eq!(lire("r2", 3), Some(arbre_de(&x)));
    // Journal filtré par équipement : seulement les commits qui le touchent, du plus récent au plus ancien.
    let j1 = reussi(
        b.magasin.journal(&filtre(Some("r1"), None, None)),
        "journal r1",
    );
    let j2 = reussi(
        b.magasin.journal(&filtre(Some("r2"), None, None)),
        "journal r2",
    );
    assert_eq!(numeros(&j1), vec![3, 1]);
    assert_eq!(numeros(&j2), vec![5, 4, 2]);
    assert!(j1.iter().all(|r| r.equipements == vec![id("r1")]));
    assert!(j2.iter().all(|r| r.equipements == vec![id("r2")]));
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_auteur_vide_refuse() {
    let mut b = Banc::en_memoire();
    let schema = ctx();
    // Base neuve : aucun commit enregistré après le refus.
    let ops = vec![ecrit("r1", modele(&[("e0", "A")]))];
    assert!(matches!(
        b.essayer("", "sans auteur", 1_700_000_000_000, &ops),
        Err(ErreurStockage::IdentifiantInvalide { .. })
    ));
    assert!(b.journal().is_empty());
    assert_eq!(reussi(b.magasin.dernier_commit(), "dernier_commit"), None);
    assert!(reussi(b.magasin.fiches(), "fiches").is_empty());
    assert!(reussi(b.magasin.equipements(), "equipements").is_empty());
    // Base non vide : état inchangé, et le refus n'a pas consommé de numéro.
    b.simple(ops);
    let journal_avant = b.journal();
    let courante_avant = reussi(b.magasin.lire_config(&id("r1"), &schema), "lire_config");
    let ops2 = vec![
        ecrit("r1", modele(&[("e0", "B")])),
        ecrit("r2", modele(&[("e9", "Z")])),
    ];
    assert!(matches!(
        b.essayer("", "toujours sans auteur", 1_700_000_000_500, &ops2),
        Err(ErreurStockage::IdentifiantInvalide { .. })
    ));
    assert_eq!(b.journal(), journal_avant);
    assert_eq!(
        reussi(b.magasin.dernier_commit(), "dernier_commit"),
        Some(n(1))
    );
    let courante_apres = reussi(b.magasin.lire_config(&id("r1"), &schema), "lire_config");
    assert_eq!(
        courante_apres.map(|c| (c.arbre, c.version)),
        courante_avant.map(|c| (c.arbre, c.version))
    );
    assert!(reussi(b.magasin.lire_fiche(&id("r2")), "lire_fiche").is_none());
    assert_eq!(numeros(&b.journal()), vec![1]);
    // Le commit valide suivant reçoit le numéro 2.
    assert_eq!(b.simple(ops2), n(2));
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_commit_sans_changement() {
    let mut b = Banc::en_memoire();
    let schema = ctx();
    let a = modele(&[("e0", "A"), ("e1", "A1")]);
    b.simple(vec![ecrit("r1", a.clone())]);
    // Commit sans aucun changement : enregistré, numéro suivant, aucun équipement touché.
    let numero = b.commit("alice", "à vide", 1_700_000_001_000, vec![]);
    assert_eq!(numero, n(2));
    let j = b.journal();
    assert_eq!(numeros(&j), vec![2, 1]);
    assert!(j[0].equipements.is_empty());
    assert_eq!(j[0].message, "à vide");
    // Config identique à la précédente (différence vide) : acceptée, compte comme une écriture.
    let numero = b.simple(vec![ecrit("r1", a.clone())]);
    assert_eq!(numero, n(3));
    let j = b.journal();
    assert_eq!(numeros(&j), vec![3, 2, 1]);
    assert_eq!(j[0].equipements, vec![id("r1")]);
    let courante = reussi(b.magasin.lire_config(&id("r1"), &schema), "lire_config");
    match courante {
        Some(c) => {
            assert!(c.arbre == arbre_de(&a), "la config relue est inchangée");
            assert_eq!(c.version, n(3), "la version avance au numéro du commit");
        }
        None => panic!("r1 a une config"),
    }
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_journal_filtres() {
    let mut b = Banc::en_memoire();
    b.simple(vec![ecrit("r1", modele(&[("e0", "A")]))]);
    b.simple(vec![ecrit("r2", modele(&[("e0", "X")]))]);
    b.simple(vec![fiche_seule("r1")]);
    // Un commit qui touche deux équipements, cités dans l'ordre inverse : le résumé les trie.
    b.simple(vec![
        ecrit("r2", modele(&[("e0", "Y")])),
        ecrit("r1", modele(&[("e0", "B")])),
    ]);
    b.simple(vec![ecrit("r2", modele(&[("e0", "Z")]))]);
    let vue = reussi(b.magasin.lecture(), "lecture");
    let cas: Vec<(FiltreJournal, Vec<u64>)> = vec![
        (filtre(None, None, None), vec![5, 4, 3, 2, 1]),
        // Un commit qui ne touche que la fiche compte pour son équipement.
        (filtre(Some("r1"), None, None), vec![4, 3, 1]),
        (filtre(Some("r2"), None, None), vec![5, 4, 2]),
        // `depuis` : borne incluse ; 0 équivaut à 1 ; au-delà du dernier : liste vide, sans erreur.
        (filtre(None, Some(0), None), vec![5, 4, 3, 2, 1]),
        (filtre(None, Some(1), None), vec![5, 4, 3, 2, 1]),
        (filtre(None, Some(3), None), vec![5, 4, 3]),
        (filtre(None, Some(5), None), vec![5]),
        (filtre(None, Some(6), None), vec![]),
        (filtre(None, Some(1_000_000), None), vec![]),
        // `limite` : les plus récents d'abord ; `Some(0)` : liste vide.
        (filtre(None, None, Some(2)), vec![5, 4]),
        (filtre(None, None, Some(0)), vec![]),
        (filtre(None, None, Some(50)), vec![5, 4, 3, 2, 1]),
        // Combinaisons : `limite` s'applique après les autres filtres.
        (filtre(Some("r1"), Some(2), Some(1)), vec![4]),
        (filtre(Some("r2"), Some(3), None), vec![5, 4]),
        (filtre(Some("r1"), Some(0), None), vec![4, 3, 1]),
        (filtre(Some("r1"), None, Some(0)), vec![]),
        (filtre(Some("r2"), Some(6), None), vec![]),
        // Équipement inconnu : liste vide, sans erreur.
        (filtre(Some("inconnu"), None, None), vec![]),
        (filtre(Some("inconnu"), Some(0), Some(3)), vec![]),
    ];
    for (f, attendu) in cas {
        let par_magasin = reussi(b.magasin.journal(&f), "journal");
        assert_eq!(numeros(&par_magasin), attendu, "filtre {f:?}");
        let par_vue = reussi(vue.journal(&f), "journal de l'instantané");
        assert_eq!(par_vue, par_magasin, "instantané et magasin, filtre {f:?}");
    }
    let tout = b.journal();
    assert_eq!(tout[1].equipements, vec![id("r1"), id("r2")]);
    assert_eq!(tout[2].equipements, vec![id("r1")]);
}

// exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
#[test]
fn historique_detail_commit() {
    let mut b = Banc::en_memoire();
    b.commit(
        "alice",
        "création",
        1_700_000_000_000,
        vec![ecrit(
            "r1",
            modele(&[("e0", "A"), ("e1", "A1"), ("e3", "A3")]),
        )],
    );
    // Trois changements dans une même différence (modifié, supprimé, créé), plus un équipement neuf.
    b.commit(
        "bob",
        "évolution\nde plusieurs choses",
        1_700_000_060_000,
        vec![
            ecrit("r1", modele(&[("e0", "B"), ("e3", "A3"), ("e4", "B4")])),
            ecrit("r2", modele(&[("e7", "X")])),
        ],
    );
    b.commit(
        "carol",
        "retrait",
        1_700_000_120_000,
        vec![retire("r2"), fiche_seule("r3")],
    );
    let journal = b.journal();
    let schema = ctx();
    for i in 1..=3usize {
        let detail = match reussi(
            b.magasin.detail_commit(n(i as u64), &schema),
            "detail_commit",
        ) {
            Some(d) => d,
            None => panic!("le commit {i} existe"),
        };
        assert_eq!(detail.resume, journal[3 - i], "résumé du commit {i}");
        let envoyes = &b.envoyes[i - 1];
        assert_eq!(detail.changements.len(), envoyes.len(), "commit {i}");
        for (lu, envoye) in detail.changements.iter().zip(envoyes.iter()) {
            match (lu, envoye) {
                (
                    ChangementEnregistre::Config {
                        equipement,
                        base,
                        empreinte_schema,
                        difference,
                    },
                    ChangementEquipement::Config {
                        equipement: e0,
                        base: b0,
                        difference: d0,
                    },
                ) => {
                    assert_eq!(equipement, e0);
                    assert_eq!(base, b0);
                    assert_eq!(*empreinte_schema, schema.empreinte());
                    assert!(
                        difference == d0,
                        "différence égale (ensemble) au commit {i}"
                    );
                    // L'ordre des changements est écrit tel quel (contrat M5).
                    assert_eq!(difference.changements(), d0.changements());
                    assert!(!d0.est_vide());
                }
                (
                    ChangementEnregistre::Fiche { equipement, fiche },
                    ChangementEquipement::Fiche {
                        equipement: e0,
                        fiche: f0,
                    },
                ) => {
                    assert_eq!(equipement, e0);
                    assert_eq!(fiche, f0);
                }
                (lu, envoye) => panic!("commit {i} : lu {lu:?}, envoyé {envoye:?}"),
            }
        }
    }
    // Numéro inexistant : `Ok(None)`.
    for inexistant in [0u64, 4, 99] {
        assert_eq!(
            reussi(
                b.magasin.detail_commit(n(inexistant), &schema),
                "detail_commit"
            ),
            None
        );
    }
    // Sans le schéma d'un changement de config : `SchemaAbsent` avec l'empreinte demandée.
    assert!(matches!(
        b.magasin.detail_commit(n(2), &SansSchema),
        Err(ErreurStockage::SchemaAbsent { empreinte }) if empreinte == schema.empreinte()
    ));
}

// exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
#[test]
fn historique_retrait_equipement() {
    let mut b = Banc::en_memoire();
    let a = modele(&[("e0", "A")]);
    let bb = modele(&[("e0", "B")]);
    let c = modele(&[("e0", "C"), ("e1", "C1")]);
    b.simple(vec![ecrit("r1", a.clone())]);
    b.simple(vec![ecrit("r1", bb.clone())]);
    b.simple(vec![retire("r1")]);
    let schema = ctx();
    // Avant le retrait la config se relit ; au commit du retrait et après : « absent ».
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(2), &schema),
            "version 2"
        ),
        Some(arbre_de(&bb))
    );
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(3), &schema),
            "version 3"
        ),
        None
    );
    assert!(reussi(b.magasin.lire_config(&id("r1"), &schema), "lire_config").is_none());
    // Recréation : l'historique garde tout.
    b.simple(vec![ecrit("r1", c.clone())]);
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(3), &schema),
            "version 3"
        ),
        None
    );
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(4), &schema),
            "version 4"
        ),
        Some(arbre_de(&c))
    );
    let j = reussi(
        b.magasin.journal(&filtre(Some("r1"), None, None)),
        "journal r1",
    );
    assert_eq!(numeros(&j), vec![4, 3, 2, 1]);
    // Retrait et recréation dans un seul commit : une seule version, la config neuve.
    b.simple(vec![recree("r1", a.clone())]);
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(4), &schema),
            "version 4"
        ),
        Some(arbre_de(&c))
    );
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r1"), n(5), &schema),
            "version 5"
        ),
        Some(arbre_de(&a))
    );
    b.verifier_toutes_les_versions();
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_fiche_retiree_sans_fiche() {
    let mut b = Banc::fichier("fiche-sans-fiche", 16);
    b.simple(vec![ecrit("r1", modele(&[("e0", "A")]))]);
    // `Fiche None` sur un équipement qui n'a pas de fiche : permis (contrat §2), sans effet sur l'état,
    // mais écrit dans le journal.
    let numero = b.simple(vec![retire("r9")]);
    assert_eq!(numero, n(2));
    let j = b.journal();
    assert_eq!(numeros(&j), vec![2, 1]);
    assert_eq!(j[0].equipements, vec![id("r9")]);
    let schema = ctx();
    assert!(reussi(b.magasin.lire_fiche(&id("r9")), "lire_fiche").is_none());
    let fiches = reussi(b.magasin.fiches(), "fiches");
    assert_eq!(
        fiches.iter().map(|(e, _)| e.clone()).collect::<Vec<_>>(),
        vec![id("r1")]
    );
    assert_eq!(
        reussi(b.magasin.equipements(), "equipements"),
        vec![id("r1")]
    );
    assert_eq!(
        reussi(
            b.magasin.lire_version(&id("r9"), n(2), &schema),
            "lire_version"
        ),
        None
    );
    let j9 = reussi(
        b.magasin.journal(&filtre(Some("r9"), None, None)),
        "journal r9",
    );
    assert_eq!(numeros(&j9), vec![2]);
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_instantane_fige() {
    let mut b = Banc::en_memoire();
    let a = modele(&[("e0", "A")]);
    b.simple(vec![ecrit("r1", a.clone())]);
    b.simple(vec![ecrit("r1", modele(&[("e0", "B")]))]);
    let schema = ctx();
    let vue = reussi(b.magasin.lecture(), "lecture");
    reussi(
        b.essayer(
            "test",
            "c",
            1_700_000_000_003,
            &[ecrit("r1", modele(&[("e0", "C")]))],
        ),
        "commit 3",
    );
    // L'instantané ouvert avant le commit 3 voit l'état d'avant.
    assert_eq!(
        numeros(&reussi(vue.journal(&FiltreJournal::default()), "journal")),
        vec![2, 1]
    );
    assert_eq!(
        reussi(vue.detail_commit(n(3), &schema), "detail_commit"),
        None
    );
    assert!(matches!(
        vue.lire_version(&id("r1"), n(3), &schema),
        Err(ErreurStockage::CommitInconnu { numero }) if numero == n(3)
    ));
    assert_eq!(
        reussi(vue.lire_version(&id("r1"), n(1), &schema), "version 1"),
        Some(arbre_de(&a))
    );
    let detail = match reussi(vue.detail_commit(n(1), &schema), "detail_commit") {
        Some(d) => d,
        None => panic!("le commit 1 existe"),
    };
    assert_eq!(detail.resume.numero, n(1));
    // Le magasin, lui, voit le commit 3.
    assert_eq!(numeros(&b.journal()), vec![3, 2, 1]);
    assert!(reussi(b.magasin.detail_commit(n(3), &schema), "detail_commit").is_some());
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_lire_version_ordre_des_controles() {
    let mut b = Banc::en_memoire();
    b.simple(vec![ecrit("r1", modele(&[("e0", "A")]))]);
    b.simple(vec![ecrit("r1", modele(&[("e0", "B")]))]);
    b.simple(vec![ecrit("r2", modele(&[("e1", "X")]))]);
    b.simple(vec![retire("r1")]);
    let bonne = ctx();
    let autre = ctx_autre();
    assert_ne!(bonne.empreinte(), autre.empreinte());
    // (1) Le numéro est contrôlé d'abord, même avec un autre schéma et un équipement inconnu.
    for e in ["r1", "r2", "inconnu"] {
        for inconnu in [0u64, 5, 99] {
            assert!(
                matches!(
                    b.magasin.lire_version(&id(e), n(inconnu), &autre),
                    Err(ErreurStockage::CommitInconnu { numero }) if numero == n(inconnu)
                ),
                "{e} à la version {inconnu}"
            );
        }
    }
    // (2) Pas de config à ce moment : `Ok(None)`, sans contrôle de schéma.
    for (e, v) in [("r2", 1), ("r2", 2), ("inconnu", 3), ("r1", 4)] {
        assert_eq!(
            reussi(b.magasin.lire_version(&id(e), n(v), &autre), "lire_version"),
            None,
            "{e} à la version {v} avec un autre schéma"
        );
    }
    // (3) Une config existe mais a été écrite avec une autre empreinte : `SchemaIncompatible`.
    for (e, v) in [("r1", 1), ("r1", 2), ("r1", 3), ("r2", 3), ("r2", 4)] {
        match b.magasin.lire_version(&id(e), n(v), &autre) {
            Err(ErreurStockage::SchemaIncompatible {
                equipement,
                enregistree,
                demandee,
            }) => {
                assert_eq!(equipement, id(e));
                assert_eq!(enregistree, bonne.empreinte());
                assert_eq!(demandee, autre.empreinte());
            }
            autre_resultat => panic!("{e} à la version {v} : {autre_resultat:?}"),
        }
    }
    // Même ordre sur l'instantané.
    let vue = reussi(b.magasin.lecture(), "lecture");
    assert!(matches!(
        vue.lire_version(&id("r1"), n(99), &autre),
        Err(ErreurStockage::CommitInconnu { .. })
    ));
    assert!(matches!(
        vue.lire_version(&id("r1"), n(4), &autre),
        Ok(None)
    ));
    assert!(matches!(
        vue.lire_version(&id("r1"), n(2), &autre),
        Err(ErreurStockage::SchemaIncompatible { .. })
    ));
}

fn suivant(compteur: &mut u32) -> Modele {
    *compteur += 1;
    let mut m = Modele::new();
    m.insert(format!("e{}", *compteur % 3), format!("v{compteur}"));
    m.insert("fixe".to_owned(), "constante".to_owned());
    m
}

/// Scénario qui franchit plusieurs intervalles d'instantanés, avec fiche seule juste avant la limite
/// et retrait au milieu. Rend (nombre de commits, écarts de relecture sur toutes les versions).
fn scenario_intervalle(intervalle: u32) -> (u64, Vec<String>) {
    let m = intervalle.max(1);
    let mut b = Banc::fichier(&format!("instantanes-{intervalle}"), intervalle);
    let mut k = 0u32;
    // Première vie : `m` écritures de r1 (la suivante tombe sur la limite), r2 intercalé.
    for i in 0..m {
        let mut ops = vec![ecrit("r1", suivant(&mut k))];
        if i % 4 == 0 {
            ops.push(ecrit("r2", suivant(&mut k)));
        }
        b.simple(ops);
    }
    // Fiche seule juste avant la limite : elle ne compte pas pour l'intervalle.
    b.simple(vec![fiche_seule("r1")]);
    // Deux intervalles complets d'écritures, puis une de plus.
    for _ in 0..(2 * m + 1) {
        b.simple(vec![ecrit("r1", suivant(&mut k))]);
    }
    // Retrait au milieu (puis un second sans config), et seconde vie.
    b.simple(vec![retire("r1")]);
    b.simple(vec![retire("r1")]);
    for _ in 0..(m + 2) {
        b.simple(vec![
            ecrit("r1", suivant(&mut k)),
            ecrit("r2", suivant(&mut k)),
        ]);
    }
    b.simple(vec![fiche_seule("r1")]);
    // Retrait puis recréation dans le même commit, et encore deux intervalles.
    b.simple(vec![recree("r1", suivant(&mut k))]);
    for _ in 0..(2 * m + 1) {
        b.simple(vec![ecrit("r1", suivant(&mut k))]);
    }
    let commits = b.ecrits.len() as u64;
    let ecarts = b.ecarts_de_relecture();
    // Même relecture après fermeture et réouverture du fichier.
    b.rouvrir();
    let mut apres = b.ecarts_de_relecture();
    let mut tous = ecarts;
    tous.append(&mut apres);
    (commits, tous)
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_instantanes_intervalle_1() {
    let (commits, ecarts) = scenario_intervalle(1);
    assert!(commits >= 6u64, "au moins deux intervalles franchis");
    assert_eq!(ecarts, Vec::<String>::new());
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_instantanes_intervalle_0_vaut_1() {
    let (commits, ecarts) = scenario_intervalle(0);
    assert!(commits >= 6u64, "au moins deux intervalles franchis");
    assert_eq!(ecarts, Vec::<String>::new());
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_instantanes_intervalle_16() {
    let (commits, ecarts) = scenario_intervalle(16);
    assert!(commits >= 96u64, "au moins deux intervalles franchis");
    assert_eq!(ecarts, Vec::<String>::new());
}

// exigence: BRIEF-SIG-3
#[test]
fn historique_instantanes_intervalle_17() {
    let (commits, ecarts) = scenario_intervalle(17);
    assert!(commits >= 102u64, "au moins deux intervalles franchis");
    assert_eq!(ecarts, Vec::<String>::new());
}

fn strat_modele() -> impl Strategy<Value = Modele> {
    prop::collection::btree_map("[a-z][a-z0-9]{0,3}", "[a-z0-9]{1,6}", 1..=3)
}

/// Un commit : 1 à 3 écritures sur des équipements parmi `r0`, `r1`, `r2`.
fn strat_commit() -> impl Strategy<Value = Vec<(usize, Modele)>> {
    prop::collection::vec((0usize..3, strat_modele()), 1..=3)
}

fn ops_de(ecritures: Vec<(usize, Modele)>) -> Vec<Op> {
    let mut vus = BTreeSet::new();
    let mut ops = Vec::new();
    for (i, m) in ecritures {
        if vus.insert(i) {
            ops.push(Op::Ecrit(format!("r{i}"), m));
        }
    }
    ops
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-SIG-3, BRIEF-TEST-2
    #[test]
    fn prop_historique_relire_chaque_version(
        commits in prop::collection::vec(strat_commit(), 1..=15),
        intervalle in prop::sample::select(vec![1u32, 2, 3, 16]),
    ) {
        let mut b = Banc::fichier("prop-versions", intervalle);
        for ecritures in commits {
            b.simple(ops_de(ecritures));
        }
        // Pour chaque version et chaque équipement : la dernière config écrite à ou avant la version.
        let ecarts = b.ecarts_de_relecture();
        prop_assert_eq!(ecarts, Vec::<String>::new());
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_historique_numeros_croissants(
        commits in prop::collection::vec(prop::option::of(strat_commit()), 1..=30),
    ) {
        let mut b = Banc::en_memoire();
        let total = commits.len() as u64;
        let mut rendus = Vec::new();
        for ecritures in commits {
            let ops = match ecritures {
                Some(e) => ops_de(e),
                None => Vec::new(),
            };
            rendus.push(b.simple(ops).0);
        }
        let attendus: Vec<u64> = (1..=total).collect();
        prop_assert_eq!(&rendus, &attendus);
        let mut journal = numeros(&b.journal());
        journal.reverse();
        prop_assert_eq!(&journal, &attendus);
        prop_assert_eq!(
            reussi(b.magasin.dernier_commit(), "dernier_commit"),
            Some(NumeroCommit(total))
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-SIG-3, BRIEF-TEST-2
    #[test]
    fn prop_historique_relire_chaque_version_en_memoire(
        commits in prop::collection::vec(strat_commit(), 1..=40),
    ) {
        // Magasin en mémoire (intervalle par défaut) : assez de commits pour franchir un instantané.
        let mut b = Banc::en_memoire();
        for ecritures in commits {
            b.simple(ops_de(ecritures));
        }
        let ecarts = b.ecarts_de_relecture();
        prop_assert_eq!(ecarts, Vec::<String>::new());
    }
}
