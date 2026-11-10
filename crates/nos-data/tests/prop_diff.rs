//! Propriétés (`proptest`) de la différence et de la fusion (WP114T, contrat WP102).
//!
//! Chaque propriété est vérifiée sur deux formes de paires d'arbres : `proche` (B = A modifié par
//! 1 à 8 opérations) et `libre` (A et B tirés indépendamment). Le module de test `t-donnees` /
//! `t-aug` est inventé (même texte que WP112T). Aucun fichier `proptest-regressions/` : un cas de
//! régression trouvé devient un test ordinaire.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::{ArbreDonnees, Position};
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::diff::{GenreChangement, appliquer, diff};
use nos_data::fusion::{
    Edition, GenreOperation, Insertion, NoeudEdition, OperationParDefaut, Suppression,
    appliquer_edition,
};
use nos_data::valeur::Valeur;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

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

const T_AUG: &str = r#"
module t-aug {
  yang-version 1.1; namespace "urn:nos:test:aug"; prefix ta;
  import t-donnees { prefix td; }
  identity rapide { base td:type-if; }
  augment "/td:racine/td:interface" { leaf cout { type uint32; } }
}
"#;

const RACINE: &str = "/t-donnees:racine";

/// Extraction qui fait échouer le test avec un message clair (les aides hors `#[test]` n'ont pas
/// droit à `unwrap`).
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

impl<T> Attendu<T> for Option<T> {
    fn attendu(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

fn ctx() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_DONNEES, FormatSource::Yang)
            .attendu()
            .ajouter_module_texte(T_AUG, FormatSource::Yang)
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

fn i(n: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{n}']")
}

fn r(k: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{k}']")
}

fn g(n: &str, v: &str) -> String {
    format!("{}/groupes[.='{v}']", i(n))
}

fn mtu_de(n: &str) -> String {
    format!("{}/mtu", i(n))
}

fn vide() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx())
}

fn texte(a: &mut ArbreDonnees, chemin: &str, t: &str) {
    a.definir_texte(&p(chemin), t).attendu();
}

fn creer(a: &mut ArbreDonnees, chemin: &str) {
    a.creer(&p(chemin)).attendu();
}

fn echec<E: Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

/// Valeurs de clé (ou de feuille) des enfants `nom` de `parent`, dans l'ordre de l'arbre.
fn ordre(a: &ArbreDonnees, parent: &str, nom: &str) -> Vec<String> {
    let Some(v) = a.obtenir(&p(parent)) else {
        return Vec::new();
    };
    v.enfants()
        .iter()
        .filter(|e| e.nom() == nom)
        .map(|e| match e.etape().predicat {
            Predicat::Cles(c) => c.into_iter().map(|(_, x)| x).collect::<Vec<_>>().join("/"),
            Predicat::Valeur(s) => s,
            Predicat::Aucun => String::new(),
        })
        .collect()
}

fn distincts<T: Clone + Ord>(xs: &[T]) -> Vec<T> {
    let mut vus = BTreeSet::new();
    xs.iter()
        .filter(|x| vus.insert((*x).clone()))
        .cloned()
        .collect()
}

// --- Générateur d'arbres ---

#[derive(Debug, Clone)]
enum CasChoix {
    Aucun,
    Acces(u16),
    Tronc(Vec<u16>),
}

#[derive(Debug, Clone)]
struct SpecIf {
    nom: u8,
    mtu: Option<u16>,
    description: Option<String>,
    groupes: Vec<u8>,
    etiquettes: Vec<u8>,
    cas: CasChoix,
    surveillance: Option<Option<u8>>,
    cout: Option<u32>,
}

#[derive(Debug, Clone)]
struct SpecArbre {
    nom_hote: Option<String>,
    actif: Option<bool>,
    interfaces: Vec<SpecIf>,
    regles: Vec<(u32, Option<bool>)>,
}

fn cas_choix() -> impl Strategy<Value = CasChoix> {
    prop_oneof![
        Just(CasChoix::Aucun),
        (1u16..100).prop_map(CasChoix::Acces),
        prop::collection::vec(1u16..100, 1..=4).prop_map(CasChoix::Tronc),
    ]
}

fn spec_if() -> impl Strategy<Value = SpecIf> {
    (
        0u8..24,
        prop::option::of(68u16..=9216),
        prop::option::of("[a-z]{0,10}"),
        prop::collection::vec(0u8..12, 0..=8),
        prop::collection::vec(0u8..12, 0..=6),
        cas_choix(),
        prop::option::of(prop::option::of(any::<u8>())),
        prop::option::of(any::<u32>()),
    )
        .prop_map(
            |(nom, mtu, description, groupes, etiquettes, cas, surveillance, cout)| SpecIf {
                nom,
                mtu,
                description,
                groupes,
                etiquettes,
                cas,
                surveillance,
                cout,
            },
        )
}

fn spec_arbre() -> impl Strategy<Value = SpecArbre> {
    (
        prop::option::of("[a-z]{1,8}"),
        prop::option::of(any::<bool>()),
        prop::collection::vec(spec_if(), 0..=30),
        prop::collection::vec((1u32..=20, prop::option::of(any::<bool>())), 0..=15),
    )
        .prop_map(|(nom_hote, actif, interfaces, regles)| SpecArbre {
            nom_hote,
            actif,
            interfaces,
            regles,
        })
}

fn remplir(a: &mut ArbreDonnees, f: &SpecIf, inverse: bool) {
    let n = format!("e{}", f.nom);
    creer(a, &i(&n));
    if let Some(m) = f.mtu {
        texte(a, &mtu_de(&n), &m.to_string());
    }
    if let Some(d) = &f.description {
        texte(a, &format!("{}/description", i(&n)), d);
    }
    for gp in distincts(&f.groupes) {
        let v = format!("g{gp}");
        texte(a, &g(&n, &v), &v);
    }
    let mut etiq = distincts(&f.etiquettes);
    if inverse {
        etiq.reverse();
    }
    for e in etiq {
        let v = format!("s{e}");
        texte(a, &format!("{}/etiquettes[.='{v}']", i(&n)), &v);
    }
    match &f.cas {
        CasChoix::Aucun => {}
        CasChoix::Acces(v) => texte(a, &format!("{}/vlan", i(&n)), &v.to_string()),
        CasChoix::Tronc(vs) => {
            let mut vlans = distincts(vs);
            if inverse {
                vlans.reverse();
            }
            for v in vlans {
                texte(a, &format!("{}/vlans[.='{v}']", i(&n)), &v.to_string());
            }
        }
    }
    match f.surveillance {
        None => {}
        Some(None) => creer(a, &format!("{}/surveillance", i(&n))),
        Some(Some(s)) => texte(a, &format!("{}/surveillance/seuil", i(&n)), &s.to_string()),
    }
    if let Some(c) = f.cout {
        texte(a, &format!("{}/t-aug:cout", i(&n)), &c.to_string());
    }
}

/// Construit l'arbre de la spécification ; `inverse` change l'ordre d'insertion des listes
/// `ordered-by system` (l'arbre obtenu est égal).
fn construire(s: &SpecArbre, inverse: bool) -> ArbreDonnees {
    let mut a = vide();
    if let Some(h) = &s.nom_hote {
        texte(&mut a, &format!("{RACINE}/nom-hote"), h);
    }
    if let Some(x) = s.actif {
        texte(
            &mut a,
            &format!("{RACINE}/actif"),
            if x { "true" } else { "false" },
        );
    }
    let mut vus = BTreeSet::new();
    let mut ifs: Vec<&SpecIf> = s.interfaces.iter().filter(|f| vus.insert(f.nom)).collect();
    if inverse {
        ifs.reverse();
    }
    for f in ifs {
        remplir(&mut a, f, inverse);
    }
    let mut vues = BTreeSet::new();
    for (k, action) in &s.regles {
        if !vues.insert(*k) {
            continue;
        }
        creer(&mut a, &r(*k));
        if let Some(x) = action {
            texte(
                &mut a,
                &format!("{}/action", r(*k)),
                if *x { "accepter" } else { "refuser" },
            );
        }
    }
    a
}

// --- Opérations qui font passer de A à un B proche ---

#[derive(Debug, Clone)]
enum Op {
    Mtu(usize, u16),
    AjoutIf(u8, u16),
    SuppIf(usize),
    Deplace(usize, usize, u8),
    AjoutRegle(u32),
    SuppRegle(usize),
    ActionRegle(usize, bool),
    Bascule(usize, bool, u16),
    Presence(usize, bool),
    NomHote(Option<String>),
    Groupe(usize, u8, u8),
}

fn op_strat() -> impl Strategy<Value = Op> {
    prop_oneof![
        (any::<usize>(), 68u16..=9216).prop_map(|(s, v)| Op::Mtu(s, v)),
        (0u8..24, 68u16..=9216).prop_map(|(n, v)| Op::AjoutIf(n, v)),
        any::<usize>().prop_map(Op::SuppIf),
        (any::<usize>(), any::<usize>(), 0u8..3).prop_map(|(a, b, m)| Op::Deplace(a, b, m)),
        (1u32..=20).prop_map(Op::AjoutRegle),
        any::<usize>().prop_map(Op::SuppRegle),
        (any::<usize>(), any::<bool>()).prop_map(|(s, x)| Op::ActionRegle(s, x)),
        (any::<usize>(), any::<bool>(), 1u16..100).prop_map(|(s, t, v)| Op::Bascule(s, t, v)),
        (any::<usize>(), any::<bool>()).prop_map(|(s, o)| Op::Presence(s, o)),
        prop::option::of("[a-z]{1,8}").prop_map(Op::NomHote),
        (any::<usize>(), 0u8..12, 0u8..3).prop_map(|(s, v, m)| Op::Groupe(s, v, m)),
    ]
}

fn choisir(xs: &[String], s: usize) -> Option<&String> {
    if xs.is_empty() {
        None
    } else {
        xs.get(s % xs.len())
    }
}

/// Applique une opération, au mieux : une opération sans objet (liste vide) ne fait rien.
fn operation(a: &mut ArbreDonnees, o: &Op) {
    let ifs = ordre(a, RACINE, "interface");
    let rs = ordre(a, RACINE, "regle");
    match o {
        Op::Mtu(s, v) => {
            if let Some(n) = choisir(&ifs, *s) {
                let _ = a.definir_feuille(&p(&mtu_de(n)), Valeur::Uint16(*v));
            }
        }
        Op::AjoutIf(n, v) => {
            let _ = a.definir_feuille(&p(&mtu_de(&format!("e{n}"))), Valeur::Uint16(*v));
        }
        Op::SuppIf(s) => {
            if let Some(n) = choisir(&ifs, *s) {
                let _ = a.supprimer(&p(&i(n)));
            }
        }
        Op::Deplace(s1, s2, m) => {
            if let (Some(k), Some(autre)) = (choisir(&rs, *s1), choisir(&rs, *s2)) {
                let position = match (*m, k == autre) {
                    (0, _) => Position::Premier,
                    (2, false) => {
                        Position::Avant(Predicat::Cles(vec![("seq".to_owned(), autre.clone())]))
                    }
                    _ => Position::Dernier,
                };
                let _ = a.placer(&p(&format!("{RACINE}/regle[seq='{k}']")), position);
            }
        }
        Op::AjoutRegle(k) => {
            let _ = a.creer(&p(&r(*k)));
        }
        Op::SuppRegle(s) => {
            if let Some(k) = choisir(&rs, *s) {
                let _ = a.supprimer(&p(&format!("{RACINE}/regle[seq='{k}']")));
            }
        }
        Op::ActionRegle(s, x) => {
            if let Some(k) = choisir(&rs, *s) {
                let _ = a.definir_texte(
                    &p(&format!("{RACINE}/regle[seq='{k}']/action")),
                    if *x { "accepter" } else { "refuser" },
                );
            }
        }
        Op::Bascule(s, tronc, v) => {
            if let Some(n) = choisir(&ifs, *s) {
                let chemin = if *tronc {
                    format!("{}/vlans[.='{v}']", i(n))
                } else {
                    format!("{}/vlan", i(n))
                };
                let _ = a.definir_feuille(&p(&chemin), Valeur::Uint16(*v));
            }
        }
        Op::Presence(s, on) => {
            if let Some(n) = choisir(&ifs, *s) {
                let chemin = p(&format!("{}/surveillance", i(n)));
                if *on {
                    let _ = a.creer(&chemin);
                } else {
                    let _ = a.supprimer(&chemin);
                }
            }
        }
        Op::NomHote(Some(h)) => {
            let _ = a.definir_texte(&p(&format!("{RACINE}/nom-hote")), h);
        }
        Op::NomHote(None) => {
            let _ = a.supprimer(&p(&format!("{RACINE}/nom-hote")));
        }
        Op::Groupe(s, v, m) => {
            if let Some(n) = choisir(&ifs, *s) {
                let val = format!("g{v}");
                let chemin = p(&g(n, &val));
                let _ = match *m {
                    0 => a.definir_feuille(&chemin, Valeur::Chaine(val)),
                    1 => a.placer(&chemin, Position::Dernier),
                    _ => a.placer(&chemin, Position::Premier),
                };
            }
        }
    }
}

/// Un tirage : trois spécifications d'arbres et deux suites d'opérations.
#[derive(Debug, Clone)]
struct Cas {
    s1: SpecArbre,
    s2: SpecArbre,
    s3: SpecArbre,
    ops1: Vec<Op>,
    ops2: Vec<Op>,
}

fn cas() -> impl Strategy<Value = Cas> {
    (
        spec_arbre(),
        spec_arbre(),
        spec_arbre(),
        prop::collection::vec(op_strat(), 1..=8),
        prop::collection::vec(op_strat(), 1..=8),
    )
        .prop_map(|(s1, s2, s3, ops1, ops2)| Cas {
            s1,
            s2,
            s3,
            ops1,
            ops2,
        })
}

fn modifie(a: &ArbreDonnees, ops: &[Op]) -> ArbreDonnees {
    let mut b = a.clone();
    for o in ops {
        operation(&mut b, o);
    }
    b
}

impl Cas {
    /// B = A modifié par 1 à 8 opérations.
    fn proche(&self) -> (ArbreDonnees, ArbreDonnees) {
        let a = construire(&self.s1, false);
        let b = modifie(&a, &self.ops1);
        (a, b)
    }

    /// A et B tirés indépendamment.
    fn libre(&self) -> (ArbreDonnees, ArbreDonnees) {
        (construire(&self.s1, false), construire(&self.s2, false))
    }

    fn trio_proche(&self) -> [ArbreDonnees; 3] {
        let a = construire(&self.s1, false);
        let b = modifie(&a, &self.ops1);
        let c = modifie(&b, &self.ops2);
        [a, b, c]
    }

    fn trio_libre(&self) -> [ArbreDonnees; 3] {
        [
            construire(&self.s1, false),
            construire(&self.s2, false),
            construire(&self.s3, false),
        ]
    }
}

// --- Éditions tirées (Q09, Q10) ---

#[derive(Debug, Clone)]
enum Item {
    Mtu(u8, u16, u8),
    NomHote(String, u8),
    Regle(u32, u8, bool),
    Etiq(u8, u8, u8),
    Vlan(u8, bool, u16, u8),
}

fn item() -> impl Strategy<Value = Item> {
    prop_oneof![
        (0u8..24, 68u16..=9216, 0u8..3).prop_map(|(n, v, o)| Item::Mtu(n, v, o)),
        ("[a-z]{1,8}", 0u8..3).prop_map(|(s, o)| Item::NomHote(s, o)),
        (1u32..=20, 0u8..3, any::<bool>()).prop_map(|(k, o, x)| Item::Regle(k, o, x)),
        (0u8..24, 0u8..12, 0u8..3).prop_map(|(n, e, o)| Item::Etiq(n, e, o)),
        (0u8..24, any::<bool>(), 1u16..100, 0u8..3).prop_map(|(n, t, v, o)| Item::Vlan(n, t, v, o)),
    ]
}

/// 0 : pas d'opération ; 1 : `merge` ; 2 : `replace`. Jamais `create`, `delete` ni `insert`.
fn code_operation(c: u8) -> Option<GenreOperation> {
    match c {
        0 => None,
        1 => Some(GenreOperation::Fusion),
        _ => Some(GenreOperation::Remplacement),
    }
}

/// Ajoute l'élément à l'édition ; un doublon de chemin est ignoré.
fn ajouter_item(e: &mut Edition, it: &Item) {
    match it {
        Item::Mtu(n, v, o) => {
            let _ = e.ajouter(
                &p(&mtu_de(&format!("e{n}"))),
                code_operation(*o),
                Some(Valeur::Uint16(*v)),
                None,
            );
        }
        Item::NomHote(s, o) => {
            let _ = e.ajouter(
                &p(&format!("{RACINE}/nom-hote")),
                code_operation(*o),
                Some(Valeur::Chaine(s.clone())),
                None,
            );
        }
        Item::Regle(k, o, avec_action) => {
            let _ = e.ajouter(&p(&r(*k)), code_operation(*o), None, None);
            if *avec_action {
                let _ = e.ajouter(
                    &p(&format!("{}/action", r(*k))),
                    None,
                    Some(Valeur::Enumeration("accepter".to_owned())),
                    None,
                );
            }
        }
        Item::Etiq(n, x, o) => {
            let v = format!("s{x}");
            let _ = e.ajouter(
                &p(&format!("{}/etiquettes[.='{v}']", i(&format!("e{n}")))),
                code_operation(*o),
                Some(Valeur::Chaine(v)),
                None,
            );
        }
        Item::Vlan(n, tronc, v, o) => {
            let nom = format!("e{n}");
            let chemin = if *tronc {
                format!("{}/vlans[.='{v}']", i(&nom))
            } else {
                format!("{}/vlan", i(&nom))
            };
            let _ = e.ajouter(
                &p(&chemin),
                code_operation(*o),
                Some(Valeur::Uint16(*v)),
                None,
            );
        }
    }
}

// --- Propriétés ---

fn q01(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(echec)?;
    let mut c = a.clone();
    appliquer(&mut c, &d).map_err(echec)?;
    prop_assert_eq!(&c, b);
    prop_assert_eq!(c.taille(), b.taille());
    Ok(())
}

fn q02(a: &ArbreDonnees, b: &ArbreDonnees, remove: bool) -> Result<(), TestCaseError> {
    let s = if remove {
        Suppression::Remove
    } else {
        Suppression::Delete
    };
    let d = diff(a, b).map_err(echec)?;
    let mut c = a.clone();
    appliquer_edition(&mut c, &d.en_edition(s), OperationParDefaut::Fusion).map_err(echec)?;
    prop_assert_eq!(&c, b);
    prop_assert_eq!(c.taille(), b.taille());
    Ok(())
}

fn q03(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(echec)?;
    prop_assert_eq!(d.est_vide(), a == b);
    prop_assert_eq!(d.changements().is_empty(), d.est_vide());
    prop_assert!(diff(a, a).map_err(echec)?.est_vide());
    Ok(())
}

fn q04(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(echec)?;
    let di = diff(b, a).map_err(echec)?;
    prop_assert_eq!(d.inverse(), di);
    let mut c = b.clone();
    appliquer(&mut c, &d.inverse()).map_err(echec)?;
    prop_assert_eq!(&c, a);
    Ok(())
}

fn q05(c: &Cas) -> Result<(), TestCaseError> {
    let a = construire(&c.s1, false);
    let a2 = construire(&c.s1, true);
    prop_assert_eq!(&a, &a2);
    for b in [c.proche().1, c.libre().1] {
        let d1 = diff(&a, &b).map_err(echec)?;
        let d2 = diff(&a2, &b).map_err(echec)?;
        prop_assert_eq!(d1.changements(), d2.changements());
        let e1 = diff(&b, &a).map_err(echec)?;
        let e2 = diff(&b, &a2).map_err(echec)?;
        prop_assert_eq!(e1.changements(), e2.changements());
    }
    Ok(())
}

fn lcs(x: &[String], y: &[String]) -> usize {
    let mut t = vec![vec![0usize; y.len() + 1]; x.len() + 1];
    for (ix, ex) in x.iter().enumerate() {
        for (iy, ey) in y.iter().enumerate() {
            t[ix + 1][iy + 1] = if ex == ey {
                t[ix][iy] + 1
            } else {
                t[ix][iy + 1].max(t[ix + 1][iy])
            };
        }
    }
    t[x.len()][y.len()]
}

/// Entrées communes moins longueur de la plus longue sous-suite commune des deux ordres.
fn deplacements_attendus(ordre_a: &[String], ordre_b: &[String]) -> usize {
    let sa: Vec<String> = ordre_a
        .iter()
        .filter(|x| ordre_b.contains(x))
        .cloned()
        .collect();
    let sb: Vec<String> = ordre_b
        .iter()
        .filter(|x| ordre_a.contains(x))
        .cloned()
        .collect();
    sa.len() - lcs(&sa, &sb)
}

fn q06(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(echec)?;
    let compte = |parent: &str, nom: &str| {
        let parent = p(parent);
        d.changements()
            .iter()
            .filter(|c| {
                matches!(c.genre, GenreChangement::Deplace { .. })
                    && c.chemin.parent().as_ref() == Some(&parent)
                    && c.chemin.derniere_etape().map(|e| e.nom.as_str()) == Some(nom)
            })
            .count()
    };
    prop_assert_eq!(
        compte(RACINE, "regle"),
        deplacements_attendus(&ordre(a, RACINE, "regle"), &ordre(b, RACINE, "regle"))
    );
    let ifs_b = ordre(b, RACINE, "interface");
    for n in ordre(a, RACINE, "interface") {
        if ifs_b.contains(&n) {
            let parent = i(&n);
            prop_assert_eq!(
                compte(&parent, "groupes"),
                deplacements_attendus(&ordre(a, &parent, "groupes"), &ordre(b, &parent, "groupes"))
            );
        }
    }
    Ok(())
}

fn prefixe_strict(x: &CheminDonnees, y: &CheminDonnees) -> bool {
    x.etapes().len() < y.etapes().len() && y.etapes().starts_with(x.etapes())
}

fn q07(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(echec)?;
    let tous: Vec<CheminDonnees> = d.changements().iter().map(|c| c.chemin.clone()).collect();
    for c in d.changements() {
        if matches!(
            c.genre,
            GenreChangement::Cree { .. } | GenreChangement::Supprime { .. }
        ) {
            for autre in &tous {
                prop_assert!(
                    !prefixe_strict(&c.chemin, autre),
                    "{} est un descendant de {}",
                    autre,
                    c.chemin
                );
            }
        }
    }
    let uniques: HashSet<&CheminDonnees> = tous.iter().collect();
    prop_assert_eq!(uniques.len(), tous.len());
    let touches = d.chemins_touches();
    prop_assert!(touches.windows(2).all(|w| w[0] < w[1]));
    prop_assert_eq!(touches.len(), tous.len());
    prop_assert!(touches.iter().all(|t| uniques.contains(t)));
    Ok(())
}

struct Contexte08 {
    touches: HashSet<CheminDonnees>,
    ancetres: HashSet<CheminDonnees>,
    crees: Vec<CheminDonnees>,
    modifies: HashSet<CheminDonnees>,
}

impl Contexte08 {
    fn sur_le_chemin(&self, c: &CheminDonnees) -> bool {
        self.touches.contains(c) || self.ancetres.contains(c)
    }

    fn sous_cree(&self, c: &CheminDonnees) -> bool {
        self.crees
            .iter()
            .any(|cree| c.etapes().starts_with(cree.etapes()))
    }
}

fn est_cle_de(parent: &CheminDonnees, n: &CheminDonnees) -> bool {
    let direct = n.parent().as_ref() == Some(parent);
    let nom_cle = match (parent.derniere_etape(), n.derniere_etape()) {
        (Some(pa), Some(e)) => match &pa.predicat {
            Predicat::Cles(cs) => cs.iter().any(|(k, _)| *k == e.nom),
            _ => false,
        },
        _ => false,
    };
    direct && nom_cle
}

fn visiter(
    c: &Contexte08,
    parent: Option<&CheminDonnees>,
    n: &NoeudEdition,
    vus: &mut HashSet<CheminDonnees>,
) -> Result<(), TestCaseError> {
    vus.insert(n.chemin.clone());
    let cle = parent.is_some_and(|pa| est_cle_de(pa, &n.chemin) && c.sur_le_chemin(pa));
    let en_place = c.sur_le_chemin(&n.chemin) || c.sous_cree(&n.chemin) || cle;
    prop_assert!(en_place, "nœud en trop dans l'édition : {}", n.chemin);
    if n.valeur.is_some() && !c.sous_cree(&n.chemin) {
        let suppression = matches!(
            n.operation,
            Some(GenreOperation::Effacement | GenreOperation::Retrait)
        );
        prop_assert!(
            cle || c.modifies.contains(&n.chemin) || (suppression && c.touches.contains(&n.chemin)),
            "feuille avec valeur en trop dans l'édition : {}",
            n.chemin
        );
    }
    for e in &n.enfants {
        visiter(c, Some(&n.chemin), e, vus)?;
    }
    Ok(())
}

fn q08(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(echec)?;
    let e = d.en_edition(Suppression::Delete);
    let touches: HashSet<CheminDonnees> = d.chemins_touches().into_iter().collect();
    let mut ancetres = HashSet::new();
    for t in &touches {
        let mut courant = t.parent();
        while let Some(x) = courant {
            if x.est_racine() {
                break;
            }
            courant = x.parent();
            ancetres.insert(x);
        }
    }
    let crees = d
        .changements()
        .iter()
        .filter(|c| matches!(c.genre, GenreChangement::Cree { .. }))
        .map(|c| c.chemin.clone())
        .collect();
    let modifies = d
        .changements()
        .iter()
        .filter(|c| {
            // Une entrée déplacée d'une liste de feuilles porte sa valeur (E3).
            matches!(
                c.genre,
                GenreChangement::ValeurModifiee { .. } | GenreChangement::Deplace { .. }
            )
        })
        .map(|c| c.chemin.clone())
        .collect();
    let ctx08 = Contexte08 {
        touches,
        ancetres,
        crees,
        modifies,
    };
    let mut vus = HashSet::new();
    for racine in &e.racines {
        visiter(&ctx08, None, racine, &mut vus)?;
    }
    for t in &ctx08.touches {
        prop_assert!(vus.contains(t), "chemin touché absent de l'édition : {}", t);
    }
    Ok(())
}

fn q09(a: &ArbreDonnees, items: &[Item], remplacement: bool) -> Result<(), TestCaseError> {
    let mut e = Edition::nouvelle(ctx());
    for it in items {
        ajouter_item(&mut e, it);
    }
    let defaut = if remplacement {
        OperationParDefaut::Remplacement
    } else {
        OperationParDefaut::Fusion
    };
    let mut une = a.clone();
    appliquer_edition(&mut une, &e, defaut).map_err(echec)?;
    let mut deux = une.clone();
    appliquer_edition(&mut deux, &e, defaut).map_err(echec)?;
    prop_assert_eq!(&deux, &une);
    prop_assert_eq!(deux.taille(), une.taille());
    Ok(())
}

fn q10(a: &ArbreDonnees, items: &[Item], pos: usize, genre: u8) -> Result<(), TestCaseError> {
    let mut a = a.clone();
    texte(&mut a, &mtu_de("zz"), "1500");
    let k = pos % (items.len() + 1);
    let mut e = Edition::nouvelle(ctx());
    for it in &items[..k] {
        ajouter_item(&mut e, it);
    }
    let (etiquette, ajout) = match genre % 3 {
        0 => (
            "data-exists",
            e.ajouter(&p(&i("zz")), Some(GenreOperation::Creation), None, None),
        ),
        1 => (
            "data-missing",
            e.ajouter(&p(&i("qq")), Some(GenreOperation::Effacement), None, None),
        ),
        _ => (
            "bad-attribute",
            e.ajouter(
                &p(&r(777)),
                None,
                None,
                Some(Insertion {
                    position: Position::Avant(Predicat::Cles(vec![(
                        "seq".to_owned(),
                        "998".to_owned(),
                    )])),
                }),
            ),
        ),
    };
    ajout.map_err(echec)?;
    for it in &items[k..] {
        ajouter_item(&mut e, it);
    }
    let avant = a.clone();
    let resultat = appliquer_edition(&mut a, &e, OperationParDefaut::Fusion);
    prop_assert!(resultat.is_err(), "l'édition invalide a été acceptée");
    if let Err(err) = resultat {
        prop_assert_eq!(err.etiquette_netconf(), etiquette);
    }
    prop_assert_eq!(&a, &avant);
    prop_assert_eq!(a.taille(), avant.taille());
    Ok(())
}

fn q11(a: &ArbreDonnees, b: &ArbreDonnees, c: &ArbreDonnees) -> Result<(), TestCaseError> {
    let d1 = diff(a, b).map_err(echec)?;
    let d2 = diff(b, c).map_err(echec)?;
    let mut x = a.clone();
    appliquer(&mut x, &d1).map_err(echec)?;
    appliquer(&mut x, &d2).map_err(echec)?;
    prop_assert_eq!(&x, c);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_appliquer_diff_donne_b(c in cas()) {
        let (a, b) = c.proche();
        q01(&a, &b)?;
        let (a, b) = c.libre();
        q01(&a, &b)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}

    // exigence: BRIEF-TEST-2, BRIEF-SIG-1
    #[test]
    fn prop_edition_du_diff_donne_b(c in cas(), remove in any::<bool>()) {
        let (a, b) = c.proche();
        q02(&a, &b, remove)?;
        let (a, b) = c.libre();
        q02(&a, &b, remove)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_vide_ssi_egaux(c in cas()) {
        let (a, b) = c.proche();
        q03(&a, &b)?;
        let (a, b) = c.libre();
        q03(&a, &b)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_inverse(c in cas()) {
        let (a, b) = c.proche();
        q04(&a, &b)?;
        let (a, b) = c.libre();
        q04(&a, &b)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_deterministe(c in cas()) {
        q05(&c)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}

    // exigence: BRIEF-TEST-2, RFC7950-7.8.6-MUST-1
    #[test]
    fn prop_deplacements_minimaux(c in cas()) {
        let (a, b) = c.proche();
        q06(&a, &b)?;
        let (a, b) = c.libre();
        q06(&a, &b)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_pas_de_redondance(c in cas()) {
        let (a, b) = c.proche();
        q07(&a, &b)?;
        let (a, b) = c.libre();
        q07(&a, &b)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}

    // exigence: BRIEF-TEST-2, BRIEF-SIG-1
    #[test]
    fn prop_edition_minimale(c in cas()) {
        let (a, b) = c.proche();
        q08(&a, &b)?;
        let (a, b) = c.libre();
        q08(&a, &b)?;
            prop_assert_eq!(a.est_vide(), a.taille() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_fusion_idempotente(
        c in cas(),
        items in prop::collection::vec(item(), 0..=12),
        remplacement in any::<bool>()
    ) {
        q09(&c.proche().0, &items, remplacement)?;
        q09(&c.libre().1, &items, remplacement)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}

    // exigence: BRIEF-TEST-2, BRIEF-TEST-3
    #[test]
    fn prop_atomicite(
        c in cas(),
        items in prop::collection::vec(item(), 0..=12),
        pos in any::<usize>(),
        genre in 0u8..3
    ) {
        q10(&c.proche().0, &items, pos, genre)?;
        q10(&c.libre().1, &items, pos, genre)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_composition(c in cas()) {
        let [a, b, x] = c.trio_proche();
        q11(&a, &b, &x)?;
        let [a, b, x] = c.trio_libre();
        q11(&a, &b, &x)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}
}
