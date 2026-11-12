//! Tests d'acceptation verrouillés (WP315T) : la mémoire de service de `nos-services` (équivalent de
//! FASTMAP), selon le contrat WP302 §4 (version finale : mémoire **par instance**, annexes `NOSI`,
//! export `NOSM`, `ModificationInstance::position`, dernier effet gagnant, `enregistrer` strict).
//!
//! Le modèle d'équipement `t-equip` est inventé et écrit ci-dessous. Les tests n'utilisent que l'API
//! publique : `MemoireService`, `ModificationInstance`, `ModificationsNettes`, `IdInstance`,
//! `EtatEquipements`, `Effets::nouveau`, `EffetEquipement`, `OperationTemplate`, `ErreurService`, et
//! les types de `nos-data`.
//!
//! Points laissés libres (le contrat ne les fixe pas, les tests ne les regardent donc pas) : le
//! traitement des feuilles clés (`nom`, `seq`) dans `modifications` et `compteur` ; la forme exacte de
//! la position d'origine d'une entrée déplacée ; le compteur d'un nœud préexistant dont la dernière
//! instance vient de partir (`None` ou `Some(1)`) ; les octets au-delà de leur en-tête.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::diff::diff;
use nos_data::valeur::Valeur;
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{
    EtatEquipements, IdInstance, MemoireService, ModificationInstance, ModificationsNettes,
};
use nos_services::template::OperationTemplate;
use nos_services::template::OperationTemplate::{Creation, Fusion, SansCreation, Suppression};
use nos_services::template::evaluation::{EffetEquipement, Effets, PositionInsertion};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const T_EQUIP: &str = r#"
module t-equip {
  yang-version 1.1; namespace "urn:nos:test:equip"; prefix te;
  container systeme { leaf nom-hote { type string; } }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
    leaf mtu { type uint16 { range "68..9216"; } }
    leaf-list groupes { type string; ordered-by user; }
    container surveillance { presence "surveillance active"; leaf seuil { type uint8; } }
  }
  list vrf {
    key nom;
    leaf nom { type string; }
    leaf rd { type string; }
    leaf-list cibles { type string; }
  }
  list regle {
    key seq; ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }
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
            .ajouter_module_texte(T_EQUIP, FormatSource::Yang)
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

fn vide() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx())
}

/// Construit une config d'équipement pas à pas.
struct Cfg(ArbreDonnees);

impl Cfg {
    fn nouveau() -> Cfg {
        Cfg(vide())
    }

    fn feuille(mut self, chemin: &str, texte: &str) -> Cfg {
        self.0.definir_texte(&p(chemin), texte).attendu();
        self
    }

    fn fin(self) -> ArbreDonnees {
        self.0
    }
}

fn configs(items: Vec<(&str, ArbreDonnees)>) -> EtatEquipements {
    items
        .into_iter()
        .map(|(nom, a)| (nom.to_owned(), a))
        .collect()
}

fn ifc(n: &str) -> String {
    format!("/t-equip:interface[nom='{n}']")
}

fn mtu(n: &str) -> String {
    format!("{}/mtu", ifc(n))
}

fn desc(n: &str) -> String {
    format!("{}/description", ifc(n))
}

fn groupe(n: &str, g: &str) -> String {
    format!("{}/groupes[.='{g}']", ifc(n))
}

fn seuil(n: &str) -> String {
    format!("{}/surveillance/seuil", ifc(n))
}

fn vrf(n: &str) -> String {
    format!("/t-equip:vrf[nom='{n}']")
}

fn rd(n: &str) -> String {
    format!("{}/rd", vrf(n))
}

fn cible(n: &str, c: &str) -> String {
    format!("{}/cibles[.='{c}']", vrf(n))
}

fn regle(k: u32) -> String {
    format!("/t-equip:regle[seq='{k}']")
}

fn id(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&p(&format!("/l3vpn:vpn[name='{nom}']")))
}

fn ens(ids: &[&IdInstance]) -> BTreeSet<IdInstance> {
    ids.iter().map(|i| (*i).clone()).collect()
}

fn eff(eq: &str, chemin: &str, op: OperationTemplate, valeur: Option<Valeur>) -> EffetEquipement {
    EffetEquipement {
        equipement: eq.to_owned(),
        chemin: p(chemin),
        operation: op,
        valeur,
        insertion: None,
    }
}

fn eff_pos(
    eq: &str,
    chemin: &str,
    op: OperationTemplate,
    position: PositionInsertion,
) -> EffetEquipement {
    EffetEquipement {
        insertion: Some(position),
        ..eff(eq, chemin, op, None)
    }
}

fn u16v(n: u16) -> Option<Valeur> {
    Some(Valeur::Uint16(n))
}

fn txt(s: &str) -> Option<Valeur> {
    Some(Valeur::Chaine(s.to_owned()))
}

fn enreg(
    m: &mut MemoireService,
    instance: &IdInstance,
    c: &mut EtatEquipements,
    effets: Vec<EffetEquipement>,
) -> ModificationsNettes {
    m.enregistrer(instance, c, &Effets::nouveau(effets))
        .attendu()
}

fn valeur(c: &EtatEquipements, eq: &str, chemin: &str) -> Option<Valeur> {
    c.get(eq)
        .and_then(|a| a.obtenir(&p(chemin)))
        .and_then(|v| v.valeur().cloned())
}

fn existe(c: &EtatEquipements, eq: &str, chemin: &str) -> bool {
    c.get(eq).and_then(|a| a.obtenir(&p(chemin))).is_some()
}

fn compteur(m: &MemoireService, eq: &str, chemin: &str) -> Option<u32> {
    m.compteur(eq, &p(chemin))
}

fn ptrs(m: &MemoireService, eq: &str, chemin: &str) -> BTreeSet<IdInstance> {
    m.pointeurs_arriere(eq, &p(chemin))
}

/// Les numéros `seq` des entrées de `regle`, dans l'ordre de la liste.
fn ordre_regles(c: &EtatEquipements, eq: &str) -> Vec<String> {
    let mut sortie = Vec::new();
    if let Some(a) = c.get(eq) {
        for (chemin, vue) in a.parcourir() {
            if vue.nom() != "regle" || chemin.profondeur() != 1 {
                continue;
            }
            if let Some(Predicat::Cles(cles)) = chemin.derniere_etape().map(|e| e.predicat.clone())
            {
                sortie.extend(cles.into_iter().map(|(_, v)| v));
            }
        }
    }
    sortie
}

/// Retire les feuilles clés (`nom`, `seq`) : le contrat ne dit pas si la mémoire les compte.
fn sans_cles(modifs: Vec<ModificationInstance>) -> Vec<ModificationInstance> {
    modifs
        .into_iter()
        .filter(|m| {
            m.chemin
                .derniere_etape()
                .is_some_and(|e| e.nom != "nom" && e.nom != "seq")
        })
        .collect()
}

fn trouver(
    modifs: &[ModificationInstance],
    eq: &str,
    chemin: &str,
) -> Option<ModificationInstance> {
    let voulu = p(chemin);
    modifs
        .iter()
        .find(|m| m.equipement == eq && m.chemin == voulu)
        .cloned()
}

/// Le résumé comparable d'une modification : équipement, chemin, opération, valeur, valeur d'origine.
type Resume = (
    String,
    CheminDonnees,
    OperationTemplate,
    Option<Valeur>,
    Option<Valeur>,
);

fn resume(modifs: &[ModificationInstance]) -> Vec<Resume> {
    modifs
        .iter()
        .map(|m| {
            (
                m.equipement.clone(),
                m.chemin.clone(),
                m.operation,
                m.valeur.clone(),
                m.valeur_origine.clone(),
            )
        })
        .collect()
}

fn attendu(
    eq: &str,
    chemin: &str,
    op: OperationTemplate,
    v: Option<Valeur>,
    origine: Option<Valeur>,
) -> Resume {
    (eq.to_owned(), p(chemin), op, v, origine)
}

/// Rejoue une liste de modifications sur les configs (vue inverse de `get-modifications`). Les
/// feuilles clés sont sautées (elles naissent avec leur entrée).
fn rejouer(c: &mut EtatEquipements, modifs: &[ModificationInstance]) {
    for m in modifs {
        if m.chemin
            .derniere_etape()
            .is_some_and(|e| e.nom == "nom" || e.nom == "seq")
        {
            continue;
        }
        let Some(a) = c.get_mut(&m.equipement) else {
            panic!("équipement {} absent des configs", m.equipement);
        };
        match (m.operation, &m.valeur) {
            (Suppression, _) => {
                a.supprimer(&m.chemin).attendu();
            }
            (_, Some(v)) => a.definir_feuille(&m.chemin, v.clone()).attendu(),
            (_, None) => {
                a.creer(&m.chemin).attendu();
            }
        }
    }
}

fn corrompue(r: &Result<MemoireService, ErreurService>) -> bool {
    matches!(r, Err(ErreurService::MemoireCorrompue { .. }))
}

fn octets_avec_version(octets: &[u8], version: u16) -> Vec<u8> {
    let mut o = octets.to_vec();
    o[4..6].copy_from_slice(&version.to_be_bytes());
    o
}

/// Une mémoire de deux instances (`v1`, `v2`) qui partagent une VRF et une valeur d'origine, et les
/// configs correspondantes.
fn memoire_exemple() -> (MemoireService, EtatEquipements, IdInstance, IdInstance) {
    let mut c = configs(vec![
        ("r1", Cfg::nouveau().feuille(&mtu("e0"), "1500").fin()),
        ("r2", vide()),
    ]);
    let mut m = MemoireService::nouvelle();
    let (i1, i2) = (id("v1"), id("v2"));
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &mtu("e0"), Fusion, u16v(9000)),
            eff("r2", &vrf("A"), Creation, None),
            eff("r2", &rd("A"), Creation, txt("65000:1")),
        ],
    );
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![
            eff("r2", &vrf("A"), Creation, None),
            eff("r2", &rd("A"), Creation, txt("65000:1")),
            eff("r2", &vrf("B"), Creation, None),
        ],
    );
    (m, c, i1, i2)
}

// --- Création, inverse, partage ---

// exigence: NSO-SERVICE-REFCOUNT-01, NSO-SERVICE-REFCOUNT-04
#[test]
fn memoire_creation_simple() {
    let mut c = configs(vec![("r1", vide())]);
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    let nettes = enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Creation, None),
            eff("r1", &mtu("e0"), Creation, u16v(1500)),
            eff("r1", &desc("e0"), Creation, txt("uplink")),
        ],
    );
    assert!(existe(&c, "r1", &ifc("e0")));
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(1500));
    assert_eq!(valeur(&c, "r1", &desc("e0")), txt("uplink"));
    assert_eq!(compteur(&m, "r1", &ifc("e0")), Some(1));
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(1));
    assert_eq!(compteur(&m, "r1", &desc("e0")), Some(1));
    assert_eq!(ptrs(&m, "r1", &ifc("e0")), ens(&[&i1]));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), ens(&[&i1]));
    assert!(m.contient(&i1));
    assert_eq!(m.instances(), vec![i1.clone()]);
    let touches: Vec<&String> = nettes.differences().keys().collect();
    assert_eq!(touches, vec!["r1"]);
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-SERVICE-DELETE-01
#[test]
fn memoire_inverse_nettoyage() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau()
            .feuille(&rd("autre"), "1:1")
            .feuille(&mtu("e9"), "1500")
            .fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Creation, None),
            eff("r1", &mtu("e0"), Creation, u16v(1500)),
            eff("r1", &desc("e0"), Creation, txt("uplink")),
        ],
    );
    let apres = c.clone();
    assert_ne!(apres, avant);
    let nettes = m.inverse(&i1, &mut c).attendu();
    // La config est exactement celle d'avant : ni reste, ni nœud étranger touché.
    assert_eq!(c, avant);
    assert!(!m.contient(&i1));
    assert!(m.instances().is_empty());
    assert_eq!(compteur(&m, "r1", &ifc("e0")), None);
    assert_eq!(compteur(&m, "r1", &mtu("e0")), None);
    assert_eq!(compteur(&m, "r1", &desc("e0")), None);
    assert!(ptrs(&m, "r1", &ifc("e0")).is_empty());
    assert_eq!(m, MemoireService::nouvelle());
    // La différence nette de l'inverse est celle de `diff(après, avant)`.
    let attendu_diff = diff(&apres["r1"], &avant["r1"]).attendu();
    assert_eq!(nettes.differences().get("r1"), Some(&attendu_diff));
}

// exigence: NSO-SERVICE-REFCOUNT-03, NSO-SERVICE-REFCOUNT-06, NSO-SERVICE-DELETE-02
#[test]
fn memoire_partage_deux_instances() {
    let initial = configs(vec![("r1", vide())]);
    let mut c = initial.clone();
    let mut m = MemoireService::nouvelle();
    let (i1, i2) = (id("v1"), id("v2"));
    let effets = || {
        vec![
            eff("r1", &vrf("A"), Creation, None),
            eff("r1", &rd("A"), Creation, txt("65000:1")),
            eff("r1", &cible("A", "65000:1"), Creation, txt("65000:1")),
        ]
    };
    enreg(&mut m, &i1, &mut c, effets());
    let apres_i1 = c.clone();
    enreg(&mut m, &i2, &mut c, effets());
    // Mêmes valeurs : la config ne change pas ; compteur 2 sur la liste et les feuilles.
    assert_eq!(c, apres_i1);
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(2));
    assert_eq!(compteur(&m, "r1", &rd("A")), Some(2));
    assert_eq!(compteur(&m, "r1", &cible("A", "65000:1")), Some(2));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), ens(&[&i1, &i2]));

    // La première instance partie laisse la VRF en place.
    let nettes = m.inverse(&i1, &mut c).attendu();
    assert_eq!(c, apres_i1);
    assert!(nettes.differences().is_empty());
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(1));
    assert_eq!(compteur(&m, "r1", &rd("A")), Some(1));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), ens(&[&i2]));
    assert!(!m.contient(&i1));

    // La dernière la supprime.
    m.inverse(&i2, &mut c).attendu();
    assert_eq!(c, initial);
    assert_eq!(compteur(&m, "r1", &vrf("A")), None);
    assert_eq!(compteur(&m, "r1", &rd("A")), None);
    assert_eq!(m, MemoireService::nouvelle());
}

// exigence: NSO-SERVICE-REFCOUNT-03
#[test]
fn memoire_partage_trois_instances() {
    let initial = configs(vec![("r1", vide())]);
    let mut c = initial.clone();
    let mut m = MemoireService::nouvelle();
    let (i1, i2, i3) = (id("v1"), id("v2"), id("v3"));
    for i in [&i1, &i2, &i3] {
        enreg(
            &mut m,
            i,
            &mut c,
            vec![
                eff("r1", &vrf("A"), Fusion, None),
                eff("r1", &rd("A"), Fusion, txt("65000:1")),
            ],
        );
    }
    let complete = c.clone();
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(3));
    assert_eq!(compteur(&m, "r1", &rd("A")), Some(3));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), ens(&[&i1, &i2, &i3]));

    m.inverse(&i2, &mut c).attendu();
    assert_eq!(c, complete);
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(2));
    assert_eq!(compteur(&m, "r1", &rd("A")), Some(2));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), ens(&[&i1, &i3]));

    m.inverse(&i1, &mut c).attendu();
    assert_eq!(c, complete);
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(1));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), ens(&[&i3]));

    m.inverse(&i3, &mut c).attendu();
    assert_eq!(c, initial);
    assert_eq!(compteur(&m, "r1", &vrf("A")), None);
    assert_eq!(compteur(&m, "r1", &rd("A")), None);
}

// exigence: NSO-SERVICE-REFCOUNT-01
#[test]
fn memoire_noeud_preexistant_jamais_supprime() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau()
            .feuille(&mtu("e0"), "1500")
            .feuille(&desc("e0"), "d")
            .fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    let nettes = enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Fusion, None),
            eff("r1", &mtu("e0"), Fusion, u16v(1500)),
        ],
    );
    // Mêmes valeurs : rien ne change, rien n'est modifié par l'instance.
    assert_eq!(c, avant);
    assert!(nettes.differences().is_empty());
    assert!(sans_cles(m.modifications(&i1).attendu()).is_empty());
    // Une référence hors service (le nœud existait) plus l'instance.
    assert_eq!(compteur(&m, "r1", &ifc("e0")), Some(2));
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(2));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), ens(&[&i1]));

    // Une seconde instance : 3.
    let i2 = id("v2");
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(1500))],
    );
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(3));
    m.inverse(&i2, &mut c).attendu();
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(2));

    // L'inverse ne supprime rien de ce qui existait.
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(c, avant);
    assert!(existe(&c, "r1", &ifc("e0")));
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(1500));
    assert_eq!(valeur(&c, "r1", &desc("e0")), txt("d"));
    assert!(ptrs(&m, "r1", &mtu("e0")).is_empty());
    assert!(matches!(compteur(&m, "r1", &mtu("e0")), None | Some(1)));
}

// exigence: NSO-SERVICE-FASTMAP-02, BRIEF-SIG-1
#[test]
fn memoire_ecrasement_valeur_origine() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau().feuille(&mtu("e0"), "1500").fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &mtu("e0"), Fusion, u16v(9000)),
            eff("r1", &desc("e0"), Fusion, txt("nouvelle")),
        ],
    );
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(2));
    assert_eq!(compteur(&m, "r1", &desc("e0")), Some(1));
    let modifs = m.modifications(&i1).attendu();
    // La valeur d'origine est consignée ; une feuille qui n'existait pas n'en a pas.
    assert_eq!(
        trouver(&modifs, "r1", &mtu("e0")).map(|x| (x.operation, x.valeur, x.valeur_origine)),
        Some((Fusion, u16v(9000), u16v(1500)))
    );
    assert_eq!(
        trouver(&modifs, "r1", &desc("e0")).map(|x| (x.operation, x.valeur, x.valeur_origine)),
        Some((Creation, txt("nouvelle"), None))
    );

    m.inverse(&i1, &mut c).attendu();
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(1500));
    assert!(!existe(&c, "r1", &desc("e0")));
    assert_eq!(c, avant);
}

// exigence: NSO-SERVICE-DELETE-01, BRIEF-SIG-1
#[test]
fn memoire_suppression_sous_arbre_existant() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau()
            .feuille(&mtu("e0"), "1500")
            .feuille(&desc("e0"), "d")
            .feuille(&groupe("e0", "a"), "a")
            .feuille(&groupe("e0", "b"), "b")
            .feuille(&groupe("e0", "c"), "c")
            .feuille(&seuil("e0"), "3")
            .feuille(&mtu("e1"), "9000")
            .fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Suppression, None),
            eff("r1", &mtu("e1"), Suppression, None),
        ],
    );
    assert!(!existe(&c, "r1", &ifc("e0")));
    assert!(!existe(&c, "r1", &mtu("e0")));
    assert!(existe(&c, "r1", &ifc("e1")));
    assert!(!existe(&c, "r1", &mtu("e1")));
    assert_eq!(ptrs(&m, "r1", &ifc("e0")), ens(&[&i1]));

    // Vue directe : une seule entrée pour le sous-arbre supprimé.
    let modifs = m.modifications(&i1).attendu();
    assert_eq!(
        trouver(&modifs, "r1", &ifc("e0")).map(|x| x.operation),
        Some(Suppression)
    );
    assert_eq!(
        trouver(&modifs, "r1", &mtu("e1")).map(|x| x.operation),
        Some(Suppression)
    );
    assert!(trouver(&modifs, "r1", &mtu("e0")).is_none());

    // Vue inverse : le sous-arbre est recréé nœud par nœud, parents avant enfants, valeurs comprises.
    let inverse = m.modifications_inverses(&i1).attendu();
    assert_eq!(
        trouver(&inverse, "r1", &ifc("e0")).map(|x| x.operation),
        Some(Creation)
    );
    assert_eq!(
        trouver(&inverse, "r1", &mtu("e0")).map(|x| (x.operation, x.valeur)),
        Some((Creation, u16v(1500)))
    );
    assert_eq!(
        trouver(&inverse, "r1", &desc("e0")).map(|x| (x.operation, x.valeur)),
        Some((Creation, txt("d")))
    );
    assert_eq!(
        trouver(&inverse, "r1", &groupe("e0", "b")).map(|x| (x.operation, x.valeur)),
        Some((Creation, txt("b")))
    );
    assert_eq!(
        trouver(&inverse, "r1", &seuil("e0")).map(|x| (x.operation, x.valeur)),
        Some((Creation, Some(Valeur::Uint8(3))))
    );
    assert_eq!(
        trouver(&inverse, "r1", &mtu("e1")).map(|x| (x.operation, x.valeur)),
        Some((Creation, u16v(9000)))
    );
    let pos = |chemin: &str| {
        let voulu = p(chemin);
        inverse.iter().position(|x| x.chemin == voulu)
    };
    assert!(pos(&ifc("e0")) < pos(&mtu("e0")));
    // Rejouée, la vue inverse redonne les configs d'avant.
    let mut rejoue = c.clone();
    rejouer(&mut rejoue, &inverse);
    assert_eq!(rejoue, avant);

    // L'inverse restaure tout : feuilles, entrées de liste, ordre de la liste de feuilles.
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(c, avant);
    assert_eq!(valeur(&c, "r1", &seuil("e0")), Some(Valeur::Uint8(3)));
    assert_eq!(valeur(&c, "r1", &groupe("e0", "c")), txt("c"));
}

// exigence: NSO-SERVICE-REFCOUNT-08, NSO-SERVICE-MODIFY-04
#[test]
fn memoire_valeurs_differentes_derniere_appliquee() {
    // A. La feuille préexiste (1500) : I1 pose 1400, puis I2 pose 9000.
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau().feuille(&mtu("e0"), "1500").fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let (i1, i2) = (id("v1"), id("v2"));
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(1400))],
    );
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(1400));
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(9000))],
    );
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(3));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), ens(&[&i1, &i2]));

    // I1 référence encore la feuille : retirer I2 ne la ramène pas à 1400 (ni à 1500).
    m.inverse(&i2, &mut c).attendu();
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(2));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), ens(&[&i1]));

    // La valeur d'origine revient quand la dernière instance part.
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(1500));
    assert_eq!(c, avant);

    // B. La feuille n'existait pas : retirer l'écrivain le plus récent laisse la valeur, puis tout part.
    let initial_b = configs(vec![("r1", vide())]);
    let mut cb = initial_b.clone();
    let mut mb = MemoireService::nouvelle();
    let (i3, i4) = (id("v3"), id("v4"));
    enreg(
        &mut mb,
        &i3,
        &mut cb,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(1400))],
    );
    enreg(
        &mut mb,
        &i4,
        &mut cb,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(9000))],
    );
    assert_eq!(valeur(&cb, "r1", &mtu("e0")), u16v(9000));
    mb.inverse(&i4, &mut cb).attendu();
    assert_eq!(valeur(&cb, "r1", &mtu("e0")), u16v(9000));
    mb.inverse(&i3, &mut cb).attendu();
    assert_eq!(cb, initial_b);

    // C. Même chose en retirant d'abord le premier écrivain : la valeur reste 9000 jusqu'au bout.
    let mut cc = initial_b.clone();
    let mut mc = MemoireService::nouvelle();
    enreg(
        &mut mc,
        &i3,
        &mut cc,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(1400))],
    );
    enreg(
        &mut mc,
        &i4,
        &mut cc,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(9000))],
    );
    mc.inverse(&i3, &mut cc).attendu();
    assert_eq!(valeur(&cc, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(ptrs(&mc, "r1", &mtu("e0")), ens(&[&i4]));
    mc.inverse(&i4, &mut cc).attendu();
    assert_eq!(cc, initial_b);
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-SERVICE-REFCOUNT-08
#[test]
fn memoire_meme_noeud_deux_effets_dernier_gagne() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau().feuille(&mtu("e0"), "1500").fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &mtu("e0"), Fusion, u16v(1400)),
            eff("r1", &mtu("e0"), Fusion, u16v(9000)),
        ],
    );
    // Le dernier effet gagne ; la valeur d'origine est celle d'avant l'instance ; une seule entrée ;
    // un seul pointeur, donc compteur 2 (et non 3).
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(compteur(&m, "r1", &mtu("e0")), Some(2));
    let modifs = m.modifications(&i1).attendu();
    let sur_la_feuille: Vec<Resume> = resume(&modifs)
        .into_iter()
        .filter(|r| r.1 == p(&mtu("e0")))
        .collect();
    assert_eq!(
        sur_la_feuille,
        vec![attendu("r1", &mtu("e0"), Fusion, u16v(9000), u16v(1500))]
    );
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(c, avant);
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-SERVICE-REFCOUNT-01
#[test]
fn memoire_sans_creation() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau().feuille(&mtu("e0"), "1500").fin(),
    )]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            // Le nœud existe : l'effet s'applique et l'instance le référence.
            eff("r1", &mtu("e0"), SansCreation, u16v(9000)),
            // Le nœud n'existe pas : l'effet est ignoré, rien n'est créé ni référencé.
            eff("r1", &desc("e0"), SansCreation, txt("x")),
            eff("r1", &ifc("e5"), SansCreation, None),
        ],
    );
    assert_eq!(valeur(&c, "r1", &mtu("e0")), u16v(9000));
    assert!(!existe(&c, "r1", &desc("e0")));
    assert!(!existe(&c, "r1", &ifc("e5")));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), ens(&[&i1]));
    assert!(ptrs(&m, "r1", &desc("e0")).is_empty());
    assert_eq!(compteur(&m, "r1", &desc("e0")), None);
    assert_eq!(compteur(&m, "r1", &ifc("e5")), None);
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(c, avant);
}

// --- get-modifications ---

// exigence: NSO-SERVICE-GETMODS-01, NSO-SERVICE-GETMODS-02
#[test]
fn memoire_get_modifications() {
    let mut c = configs(vec![
        ("r1", vide()),
        ("r2", vide()),
        ("r3", Cfg::nouveau().feuille(&mtu("e1"), "1500").fin()),
    ]);
    let mut m = MemoireService::nouvelle();
    let (i1, i2) = (id("v1"), id("v2"));
    // I2 crée la VRF A en premier : I1 la partage ensuite.
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![
            eff("r2", &vrf("A"), Creation, None),
            eff("r2", &rd("A"), Creation, txt("65000:1")),
        ],
    );
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Creation, None),
            eff("r1", &mtu("e0"), Creation, u16v(1500)),
            eff("r2", &vrf("A"), Fusion, None),
            eff("r2", &rd("A"), Fusion, txt("65000:1")),
            eff("r3", &mtu("e1"), Fusion, u16v(9000)),
            eff("r3", &desc("e1"), Fusion, txt("x")),
        ],
    );
    let modifs = m.modifications(&i1).attendu();
    // Triée par (équipement, chemin).
    assert!(
        modifs
            .windows(2)
            .all(|w| (&w[0].equipement, &w[0].chemin) <= (&w[1].equipement, &w[1].chemin))
    );
    // Comme si I1 était seule : la VRF partagée y est, en création, avec I2 déjà passée.
    assert_eq!(
        resume(&sans_cles(modifs)),
        vec![
            attendu("r1", &ifc("e0"), Creation, None, None),
            attendu("r1", &mtu("e0"), Creation, u16v(1500), None),
            attendu("r2", &vrf("A"), Creation, None, None),
            attendu("r2", &rd("A"), Creation, txt("65000:1"), None),
            attendu("r3", &desc("e1"), Creation, txt("x"), None),
            attendu("r3", &mtu("e1"), Fusion, u16v(9000), u16v(1500)),
        ]
    );
    // Et rien de ce que fait I2 seule.
    let modifs_i2 = sans_cles(m.modifications(&i2).attendu());
    assert_eq!(
        resume(&modifs_i2),
        vec![
            attendu("r2", &vrf("A"), Creation, None, None),
            attendu("r2", &rd("A"), Creation, txt("65000:1"), None),
        ]
    );
}

// exigence: NSO-SERVICE-GETMODS-04
#[test]
fn memoire_get_modifications_inverse() {
    let mut c = configs(vec![
        ("r1", vide()),
        ("r2", Cfg::nouveau().feuille(&rd("B"), "1").fin()),
    ]);
    let mut m = MemoireService::nouvelle();
    let (i1, i2) = (id("v1"), id("v2"));
    // I2 touche d'autres nœuds : son travail n'est pas dans la vue inverse de I1.
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![eff("r2", &vrf("C"), Creation, None)],
    );
    let avant_i1 = c.clone();
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Creation, None),
            eff("r1", &mtu("e0"), Creation, u16v(1500)),
            eff("r2", &rd("B"), Fusion, txt("9")),
            eff("r2", &cible("B", "t"), Creation, txt("t")),
            eff("r2", &vrf("D"), Creation, None),
            eff("r2", &rd("D"), Creation, txt("7")),
        ],
    );
    let apres_i1 = c.clone();
    let memoire_avant = m.clone();
    let inverse = m.modifications_inverses(&i1).attendu();
    // Ne change rien.
    assert_eq!(m, memoire_avant);
    assert_eq!(c, apres_i1);
    // Chaque nœud créé devient une suppression ; chaque valeur changée revient à son origine.
    let ops: Vec<(String, CheminDonnees, OperationTemplate)> = sans_cles(inverse.clone())
        .into_iter()
        .map(|x| (x.equipement, x.chemin, x.operation))
        .collect();
    let attendu_ops: Vec<(String, CheminDonnees, OperationTemplate)> = vec![
        ("r1".to_owned(), p(&ifc("e0")), Suppression),
        ("r1".to_owned(), p(&mtu("e0")), Suppression),
        ("r2".to_owned(), p(&cible("B", "t")), Suppression),
        ("r2".to_owned(), p(&rd("B")), Fusion),
        ("r2".to_owned(), p(&vrf("D")), Suppression),
        ("r2".to_owned(), p(&rd("D")), Suppression),
    ];
    assert_eq!(ops, attendu_ops);
    assert_eq!(
        trouver(&inverse, "r2", &rd("B")).map(|x| x.valeur),
        Some(txt("1"))
    );
    // Appliquée aux configs, la vue inverse ramène à l'état d'avant I1 (I2 y est toujours).
    rejouer(&mut c, &inverse);
    assert_eq!(c, avant_i1);
}

// exigence: NSO-SERVICE-REFCOUNT-04, NSO-SERVICE-REFCOUNT-07
#[test]
fn memoire_pointeurs_arriere_et_compteur() {
    let mut c = configs(vec![("r1", vide()), ("r2", vide())]);
    let mut m = MemoireService::nouvelle();
    let (i1, i2) = (id("v1"), id("v2"));
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &vrf("A"), Creation, None),
            eff("r1", &rd("A"), Creation, txt("1")),
            eff("r1", &vrf("B"), Creation, None),
            eff("r1", "/t-equip:systeme/nom-hote", Fusion, txt("r1")),
        ],
    );
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![
            eff("r1", &vrf("A"), Creation, None),
            eff("r1", &rd("A"), Creation, txt("1")),
        ],
    );
    // Nœud partagé : les deux instances ; nœud d'une seule instance : celle-là.
    assert_eq!(ptrs(&m, "r1", &vrf("A")), ens(&[&i1, &i2]));
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(2));
    assert_eq!(ptrs(&m, "r1", &rd("A")), ens(&[&i1, &i2]));
    assert_eq!(ptrs(&m, "r1", &vrf("B")), ens(&[&i1]));
    assert_eq!(compteur(&m, "r1", &vrf("B")), Some(1));
    // Nœud inconnu, équipement inconnu, équipement qui n'a pas ce nœud : ensemble vide et aucun compteur.
    assert!(ptrs(&m, "r1", &vrf("Z")).is_empty());
    assert_eq!(compteur(&m, "r1", &vrf("Z")), None);
    assert!(ptrs(&m, "r9", &vrf("A")).is_empty());
    assert_eq!(compteur(&m, "r9", &vrf("A")), None);
    assert!(ptrs(&m, "r2", &vrf("A")).is_empty());
    assert_eq!(compteur(&m, "r2", &vrf("A")), None);
    // Un conteneur sans présence n'est jamais compté.
    assert_eq!(compteur(&m, "r1", "/t-equip:systeme"), None);
    assert_eq!(compteur(&m, "r1", "/t-equip:systeme/nom-hote"), Some(1));
}

// exigence: NSO-TEMPLATE-ORDRE-02
#[test]
fn memoire_liste_ordonnee_position_restituee() {
    let base = || {
        configs(vec![(
            "r1",
            Cfg::nouveau()
                .feuille(&format!("{}/action", regle(1)), "a")
                .feuille(&format!("{}/action", regle(2)), "b")
                .feuille(&format!("{}/action", regle(3)), "c")
                .fin(),
        )])
    };
    let voisine = |k: u32| {
        Etape::nouvelle(
            Some("t-equip"),
            "regle",
            Predicat::Cles(vec![("seq".to_owned(), k.to_string())]),
        )
    };
    let initial = base();
    assert_eq!(ordre_regles(&initial, "r1"), ["1", "2", "3"]);

    // A. Une entrée neuve insérée en tête ; la position demandée figure dans `modifications`.
    let mut c = base();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![eff_pos("r1", &regle(9), Fusion, PositionInsertion::Premier)],
    );
    assert_eq!(ordre_regles(&c, "r1"), ["9", "1", "2", "3"]);
    assert_eq!(
        trouver(&m.modifications(&i1).attendu(), "r1", &regle(9))
            .map(|x| (x.operation, x.position)),
        Some((Creation, Some(PositionInsertion::Premier)))
    );
    // Un second service en tête passe devant le premier (comportement de NSO).
    let i2 = id("v2");
    enreg(
        &mut m,
        &i2,
        &mut c,
        vec![eff_pos("r1", &regle(8), Fusion, PositionInsertion::Premier)],
    );
    assert_eq!(ordre_regles(&c, "r1"), ["8", "9", "1", "2", "3"]);
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(ordre_regles(&c, "r1"), ["8", "1", "2", "3"]);
    m.inverse(&i2, &mut c).attendu();
    assert_eq!(ordre_regles(&c, "r1"), ["1", "2", "3"]);
    assert_eq!(c, initial);

    // B. Une entrée préexistante déplacée en tête retrouve sa place.
    let mut c = base();
    let mut m = MemoireService::nouvelle();
    let i3 = id("v3");
    enreg(
        &mut m,
        &i3,
        &mut c,
        vec![eff_pos("r1", &regle(3), Fusion, PositionInsertion::Premier)],
    );
    assert_eq!(ordre_regles(&c, "r1"), ["3", "1", "2"]);
    let inverse = m.modifications_inverses(&i3).attendu();
    assert!(
        trouver(&inverse, "r1", &regle(3))
            .and_then(|x| x.position)
            .is_some()
    );
    m.inverse(&i3, &mut c).attendu();
    assert_eq!(ordre_regles(&c, "r1"), ["1", "2", "3"]);
    assert_eq!(c, initial);

    // C. `Apres` et `Avant` une entrée désignée ; `Dernier`.
    let mut c = base();
    let mut m = MemoireService::nouvelle();
    let i4 = id("v4");
    enreg(
        &mut m,
        &i4,
        &mut c,
        vec![
            eff_pos(
                "r1",
                &regle(9),
                Fusion,
                PositionInsertion::Apres(voisine(1)),
            ),
            eff_pos(
                "r1",
                &regle(8),
                Fusion,
                PositionInsertion::Avant(voisine(3)),
            ),
            eff_pos("r1", &regle(7), Fusion, PositionInsertion::Dernier),
            eff_pos("r1", &regle(1), Fusion, PositionInsertion::Dernier),
        ],
    );
    assert_eq!(ordre_regles(&c, "r1"), ["9", "2", "8", "3", "7", "1"]);
    m.inverse(&i4, &mut c).attendu();
    assert_eq!(ordre_regles(&c, "r1"), ["1", "2", "3"]);
    assert_eq!(c, initial);
}

// --- Erreurs ---

// exigence: BRIEF-TEST-1
#[test]
fn memoire_inverse_instance_inconnue() {
    let mut c = configs(vec![("r1", vide())]);
    let mut m = MemoireService::nouvelle();
    let (i1, i9) = (id("v1"), id("v9"));
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![eff("r1", &vrf("A"), Creation, None)],
    );
    let (c_avant, m_avant) = (c.clone(), m.clone());
    let r = m.inverse(&i9, &mut c);
    assert!(matches!(r, Err(ErreurService::InstanceInconnue { ref instance }) if *instance == i9));
    assert_eq!(c, c_avant);
    assert_eq!(m, m_avant);
    assert!(matches!(
        m.modifications(&i9),
        Err(ErreurService::InstanceInconnue { .. })
    ));
    assert!(matches!(
        m.modifications_inverses(&i9),
        Err(ErreurService::InstanceInconnue { .. })
    ));
    assert!(matches!(
        m.octets_instance(&i9),
        Err(ErreurService::InstanceInconnue { .. })
    ));
}

// exigence: BRIEF-TEST-1
#[test]
fn memoire_instance_deja_enregistree() {
    let mut c = configs(vec![("r1", vide())]);
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![eff("r1", &vrf("A"), Creation, None)],
    );
    let (c_avant, m_avant) = (c.clone(), m.clone());
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![
            eff("r1", &vrf("B"), Creation, None),
            eff("r1", &vrf("A"), Fusion, None),
        ]),
    );
    assert!(
        matches!(r, Err(ErreurService::InstanceDejaExistante { ref instance }) if *instance == i1)
    );
    assert_eq!(c, c_avant);
    assert_eq!(m, m_avant);
    assert_eq!(compteur(&m, "r1", &vrf("A")), Some(1));
    assert_eq!(compteur(&m, "r1", &vrf("B")), None);
}

// exigence: BRIEF-TEST-1, NSO-SERVICE-FASTMAP-02
#[test]
fn memoire_enregistrer_strict_et_ordre_des_erreurs() {
    let mut c = configs(vec![("r1", vide())]);
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    let (c0, m0) = (c.clone(), m.clone());

    // Équipement absent de `configs` : `SchemaEquipementAbsent`, jamais une config créée.
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![eff("r9", &vrf("A"), Creation, None)]),
    );
    assert!(
        matches!(r, Err(ErreurService::SchemaEquipementAbsent { ref equipement }) if equipement == "r9")
    );
    assert_eq!(c, c0);
    assert_eq!(m, m0);
    assert!(!c.contains_key("r9"));

    // Même quand un effet valide le précède : rien n'est appliqué (atomique).
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![
            eff("r1", &vrf("A"), Creation, None),
            eff("r9", &vrf("A"), Creation, None),
        ]),
    );
    assert!(matches!(
        r,
        Err(ErreurService::SchemaEquipementAbsent { .. })
    ));
    assert_eq!(c, c0);
    assert_eq!(m, m0);

    // Chemin hors schéma, valeur refusée : `Donnees`, rien n'est appliqué.
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![
            eff("r1", &vrf("A"), Creation, None),
            eff("r1", "/t-equip:inexistant", Fusion, txt("x")),
        ]),
    );
    assert!(matches!(r, Err(ErreurService::Donnees(_))));
    assert_eq!(c, c0);
    assert_eq!(m, m0);
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![
            eff("r1", &vrf("A"), Creation, None),
            eff("r1", &mtu("e0"), Fusion, txt("pas un nombre")),
        ]),
    );
    assert!(matches!(r, Err(ErreurService::Donnees(_))));
    assert_eq!(c, c0);
    assert_eq!(m, m0);

    // L'équipement absent est signalé avant la donnée refusée qui le suit.
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![
            eff("r9", &vrf("A"), Creation, None),
            eff("r1", "/t-equip:inexistant", Fusion, txt("x")),
        ]),
    );
    assert!(matches!(
        r,
        Err(ErreurService::SchemaEquipementAbsent { .. })
    ));

    // `InstanceDejaExistante` passe avant les deux autres.
    enreg(
        &mut m,
        &i1,
        &mut c,
        vec![eff("r1", &vrf("A"), Creation, None)],
    );
    let r = m.enregistrer(
        &i1,
        &mut c,
        &Effets::nouveau(vec![eff("r9", &vrf("A"), Creation, None)]),
    );
    assert!(matches!(
        r,
        Err(ErreurService::InstanceDejaExistante { .. })
    ));
}

// exigence: BRIEF-TEST-1
#[test]
fn memoire_debug_sans_valeurs() {
    let mut c = configs(vec![(
        "r1",
        Cfg::nouveau().feuille(&mtu("e0"), "1500").fin(),
    )]);
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    let effets = Effets::nouveau(vec![
        eff("r1", &mtu("e0"), Fusion, u16v(6789)),
        eff("r1", &desc("e0"), Fusion, txt("motsecretxyz")),
    ]);
    m.enregistrer(&i1, &mut c, &effets).attendu();
    let modifs = m.modifications(&i1).attendu();
    let sorties = [
        format!("{m:?}"),
        format!("{modifs:?}"),
        format!("{effets:?}"),
        format!("{:?}", m.modifications_inverses(&i1).attendu()),
    ];
    // Ni valeur de config, ni valeur d'origine dans les sorties de débogage.
    for s in &sorties {
        assert!(!s.contains("motsecretxyz"), "{s}");
        assert!(!s.contains("6789"), "{s}");
        assert!(!s.contains("1500"), "{s}");
    }
    assert!(sorties[1].contains("mtu"));
}

// --- Modifications nettes ---

// exigence: NSO-SERVICE-FASTMAP-04
#[test]
fn memoire_modifications_nettes_par_equipement() {
    let mut c = configs(vec![
        ("r1", vide()),
        ("r2", Cfg::nouveau().feuille(&rd("A"), "1").fin()),
        ("r3", Cfg::nouveau().feuille(&mtu("e0"), "1500").fin()),
    ]);
    let avant = c.clone();
    let mut m = MemoireService::nouvelle();
    let i1 = id("v1");
    let nettes = enreg(
        &mut m,
        &i1,
        &mut c,
        vec![
            eff("r1", &ifc("e0"), Creation, None),
            eff("r1", &mtu("e0"), Creation, u16v(1500)),
            eff("r2", &rd("A"), Fusion, txt("2")),
            // Même valeur que l'existante : aucun changement net sur r3.
            eff("r3", &mtu("e0"), Fusion, u16v(1500)),
        ],
    );
    let touches: Vec<&String> = nettes.differences().keys().collect();
    assert_eq!(touches, vec!["r1", "r2"]);
    assert_eq!(
        nettes.differences().get("r1"),
        Some(&diff(&avant["r1"], &c["r1"]).attendu())
    );
    assert_eq!(
        nettes.differences().get("r2"),
        Some(&diff(&avant["r2"], &c["r2"]).attendu())
    );
    assert!(nettes.differences().get("r3").is_none());

    // L'inverse : mêmes équipements, différence inverse.
    let apres = c.clone();
    let nettes_inv = m.inverse(&i1, &mut c).attendu();
    let touches_inv: Vec<&String> = nettes_inv.differences().keys().collect();
    assert_eq!(touches_inv, vec!["r1", "r2"]);
    assert_eq!(
        nettes_inv.differences().get("r1"),
        Some(&diff(&apres["r1"], &avant["r1"]).attendu())
    );
    assert_eq!(
        nettes_inv.differences().get("r2"),
        Some(&diff(&apres["r2"], &avant["r2"]).attendu())
    );
}

// --- Octets ---

// exigence: BRIEF-TEST-1
#[test]
fn memoire_aller_retour_octets() {
    let (m, c, i1, i2) = memoire_exemple();
    let octets = m.vers_octets();
    // En-tête : `NOSM` puis la version 1 en gros-boutiste.
    assert_eq!(&octets[..4], b"NOSM");
    assert_eq!(&octets[4..6], &[0u8, 1u8]);
    // Déterministe.
    assert_eq!(m.vers_octets(), octets);
    assert_eq!(m.clone().vers_octets(), octets);

    let relue = MemoireService::depuis_octets(&octets).attendu();
    assert_eq!(relue, m);
    assert_eq!(relue.vers_octets(), octets);
    assert_eq!(relue.instances(), vec![i1.clone(), i2.clone()]);
    assert_eq!(
        compteur(&relue, "r2", &vrf("A")),
        compteur(&m, "r2", &vrf("A"))
    );
    assert_eq!(compteur(&relue, "r2", &vrf("A")), Some(2));
    assert_eq!(compteur(&relue, "r1", &mtu("e0")), Some(2));
    assert_eq!(ptrs(&relue, "r2", &vrf("A")), ens(&[&i1, &i2]));
    assert_eq!(
        relue.modifications(&i1).attendu(),
        m.modifications(&i1).attendu()
    );
    assert_eq!(
        relue.modifications_inverses(&i2).attendu(),
        m.modifications_inverses(&i2).attendu()
    );

    // La mémoire relue défait l'instance comme l'originale.
    let (mut c_a, mut c_b) = (c.clone(), c.clone());
    let (mut m_a, mut m_b) = (m.clone(), relue);
    m_a.inverse(&i1, &mut c_a).attendu();
    m_b.inverse(&i1, &mut c_b).attendu();
    assert_eq!(c_a, c_b);
    assert_eq!(m_a, m_b);

    // Mémoire vide.
    let vide_octets = MemoireService::nouvelle().vers_octets();
    assert_eq!(&vide_octets[..4], b"NOSM");
    assert_eq!(
        MemoireService::depuis_octets(&vide_octets).attendu(),
        MemoireService::nouvelle()
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn memoire_octets_independants_de_l_ordre_d_insertion() {
    let base = || {
        configs(vec![
            ("r1", vide()),
            ("r2", Cfg::nouveau().feuille(&mtu("e0"), "1500").fin()),
        ])
    };
    let e1 = || {
        vec![
            eff("r1", &ifc("e1"), Creation, None),
            eff("r1", &mtu("e1"), Creation, u16v(1400)),
            eff("r2", &vrf("A"), Creation, None),
        ]
    };
    let e2 = || {
        vec![
            eff("r1", &ifc("e2"), Creation, None),
            eff("r2", &vrf("A"), Creation, None),
            eff("r2", &mtu("e0"), Fusion, u16v(9000)),
        ]
    };
    let (i1, i2) = (id("v1"), id("v2"));
    let (mut c_a, mut m_a) = (base(), MemoireService::nouvelle());
    enreg(&mut m_a, &i1, &mut c_a, e1());
    enreg(&mut m_a, &i2, &mut c_a, e2());
    let (mut c_b, mut m_b) = (base(), MemoireService::nouvelle());
    enreg(&mut m_b, &i2, &mut c_b, e2());
    enreg(&mut m_b, &i1, &mut c_b, e1());
    // Les valeurs écrites sur un même nœud diffèrent ici (mtu de r2 : seule I2 y touche, VRF A :
    // mêmes effets) : les configs et les mémoires sont les mêmes quel que soit l'ordre.
    assert_eq!(c_a, c_b);
    assert_eq!(m_a, m_b);
    assert_eq!(m_a.vers_octets(), m_b.vers_octets());
    assert_eq!(
        m_a.octets_instance(&i1).attendu(),
        m_b.octets_instance(&i1).attendu()
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn memoire_octets_corrompus() {
    let (m, _, i1, _) = memoire_exemple();
    let octets = m.vers_octets();
    // Vides et tronqués : toute troncature d'octets valides est détectée.
    assert!(corrompue(&MemoireService::depuis_octets(&[])));
    assert!(
        (0..octets.len()).all(|n| corrompue(&MemoireService::depuis_octets(&octets[..n]))),
        "une troncature a été acceptée"
    );
    // Sans l'en-tête `NOSM`.
    let mut mauvais = octets.clone();
    mauvais[0] = b'X';
    assert!(corrompue(&MemoireService::depuis_octets(&mauvais)));
    assert!(corrompue(&MemoireService::depuis_octets(b"NOSM")));
    assert!(corrompue(&MemoireService::depuis_octets(b"pas un format")));
    // Les octets d'une annexe d'instance ne sont pas ceux d'une mémoire entière.
    let annexe = m.octets_instance(&i1).attendu();
    assert!(corrompue(&MemoireService::depuis_octets(&annexe)));
    // Version 0.
    assert!(corrompue(&MemoireService::depuis_octets(
        &octets_avec_version(&octets, 0)
    )));
}

// exigence: BRIEF-TEST-1
#[test]
fn memoire_octets_version_inconnue() {
    let (m, _, _, _) = memoire_exemple();
    let octets = m.vers_octets();
    // La version est aux octets 4 et 5, gros-boutiste, et la raison la cite.
    for version in [2u16, 4242, u16::MAX] {
        let r = MemoireService::depuis_octets(&octets_avec_version(&octets, version));
        assert!(
            matches!(r, Err(ErreurService::MemoireCorrompue { ref raison }) if raison.contains(&version.to_string())),
            "version {version} : {r:?}"
        );
    }
    // Et la version courante, elle, est lue.
    assert_eq!(
        MemoireService::depuis_octets(&octets_avec_version(&octets, 1)).attendu(),
        m
    );
}

// --- Annexes par instance (contrat WP302 §4.5, décision B1) ---

// exigence: BRIEF-TEST-1, NSO-SERVICE-REFCOUNT-07
#[test]
fn memoire_annexes_par_instance() {
    let (mut m, mut c, i1, i2) = memoire_exemple();
    let annexe_i1 = m.octets_instance(&i1).attendu();
    // En-tête `NOSI` + version 1 ; déterministe.
    assert_eq!(&annexe_i1[..4], b"NOSI");
    assert_eq!(&annexe_i1[4..6], &[0u8, 1u8]);
    assert_eq!(m.octets_instance(&i1).attendu(), annexe_i1);
    assert_ne!(m.octets_instance(&i2).attendu(), annexe_i1);

    // Toute la mémoire se reconstruit à partir des annexes de toutes les instances.
    let annexes: Vec<(IdInstance, Vec<u8>)> = m
        .instances()
        .into_iter()
        .map(|i| {
            let o = m.octets_instance(&i).attendu();
            (i, o)
        })
        .collect();
    assert_eq!(annexes.len(), 2);
    assert_eq!(MemoireService::depuis_annexes(&annexes).attendu(), m);
    assert_eq!(
        MemoireService::depuis_annexes(&[]).attendu(),
        MemoireService::nouvelle()
    );

    // Chaque annexe est autonome : une autre instance qui arrive ou qui part ne la réécrit pas.
    let i3 = id("v3");
    enreg(
        &mut m,
        &i3,
        &mut c,
        vec![
            eff("r2", &vrf("A"), Fusion, None),
            eff("r2", &rd("A"), Fusion, txt("65000:1")),
            eff("r1", &mtu("e0"), Fusion, u16v(1400)),
        ],
    );
    assert_eq!(m.octets_instance(&i1).attendu(), annexe_i1);
    let annexe_i2 = m.octets_instance(&i2).attendu();
    m.inverse(&i1, &mut c).attendu();
    assert_eq!(m.octets_instance(&i2).attendu(), annexe_i2);
}

// exigence: BRIEF-TEST-1, NSO-SERVICE-REFCOUNT-03, NSO-SERVICE-FASTMAP-02
#[test]
fn memoire_depuis_annexes_apres_inverse() {
    let (mut m, mut c, i1, i2) = memoire_exemple();
    let base = configs(vec![
        ("r1", Cfg::nouveau().feuille(&mtu("e0"), "1500").fin()),
        ("r2", vide()),
    ]);
    // Le nœud partagé est retiré de la première instance ; l'annexe de l'autre porte déjà l'origine.
    m.inverse(&i1, &mut c).attendu();
    let annexes = vec![(i2.clone(), m.octets_instance(&i2).attendu())];
    let mut relue = MemoireService::depuis_annexes(&annexes).attendu();
    assert_eq!(relue, m);
    assert_eq!(compteur(&relue, "r2", &vrf("A")), Some(1));
    assert_eq!(ptrs(&relue, "r2", &vrf("B")), ens(&[&i2]));
    assert_eq!(
        relue.modifications(&i2).attendu(),
        m.modifications(&i2).attendu()
    );
    // La mémoire reconstruite défait l'instance comme l'originale : les configs redeviennent celles d'avant.
    let mut c_relue = c.clone();
    relue.inverse(&i2, &mut c_relue).attendu();
    m.inverse(&i2, &mut c).attendu();
    assert_eq!(c_relue, c);
    assert_eq!(c, base);
    assert_eq!(relue, MemoireService::nouvelle());
}

// exigence: BRIEF-TEST-1
#[test]
fn memoire_depuis_annexes_refuse_incoherences() {
    let (m, _, i1, i2) = memoire_exemple();
    let a1 = m.octets_instance(&i1).attendu();
    let a2 = m.octets_instance(&i2).attendu();

    // Une clé qui n'est pas l'instance de l'annexe.
    let r = MemoireService::depuis_annexes(&[(i2.clone(), a1.clone())]);
    assert!(corrompue(&r), "{r:?}");
    let r = MemoireService::depuis_annexes(&[(i1.clone(), a1.clone()), (i2.clone(), a1.clone())]);
    assert!(corrompue(&r), "{r:?}");

    // Annexes contradictoires : le même nœud est dit préexistant par l'une, créé par l'autre.
    let mut c_pre = configs(vec![(
        "r1",
        Cfg::nouveau().feuille(&mtu("e0"), "1500").fin(),
    )]);
    let mut m_pre = MemoireService::nouvelle();
    enreg(
        &mut m_pre,
        &i1,
        &mut c_pre,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(9000))],
    );
    let mut c_neuf = configs(vec![("r1", vide())]);
    let mut m_neuf = MemoireService::nouvelle();
    enreg(
        &mut m_neuf,
        &i2,
        &mut c_neuf,
        vec![eff("r1", &mtu("e0"), Fusion, u16v(9000))],
    );
    let contradictoires = vec![
        (i1.clone(), m_pre.octets_instance(&i1).attendu()),
        (i2.clone(), m_neuf.octets_instance(&i2).attendu()),
    ];
    let r = MemoireService::depuis_annexes(&contradictoires);
    assert!(corrompue(&r), "{r:?}");

    // En-tête absent ou inconnu : `NOSM` n'est pas `NOSI`.
    let mut mauvais = a1.clone();
    mauvais[0] = b'X';
    assert!(corrompue(&MemoireService::depuis_annexes(&[(
        i1.clone(),
        mauvais
    )])));
    let r = MemoireService::depuis_annexes(&[(i1.clone(), m.vers_octets())]);
    assert!(corrompue(&r), "{r:?}");

    // Version 0 et version plus grande que celle connue (citée dans la raison).
    assert!(corrompue(&MemoireService::depuis_annexes(&[(
        i1.clone(),
        octets_avec_version(&a1, 0)
    )])));
    let r = MemoireService::depuis_annexes(&[(i1.clone(), octets_avec_version(&a1, 4242))]);
    assert!(
        matches!(r, Err(ErreurService::MemoireCorrompue { ref raison }) if raison.contains("4242")),
        "{r:?}"
    );

    // Troncature : toute annexe coupée est refusée, y compris l'annexe vide.
    assert!(
        (0..a2.len()).all(|n| corrompue(&MemoireService::depuis_annexes(&[(
            i2.clone(),
            a2[..n].to_vec()
        )]))),
        "une annexe tronquée a été acceptée"
    );
}
