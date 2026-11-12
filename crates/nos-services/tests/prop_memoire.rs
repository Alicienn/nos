//! Propriétés (`proptest`) de la mémoire de service (WP315T, contrat WP302 §4 et invariants M1 à M5).
//!
//! Modèle d'équipement `t-equip` inventé (écrit ci-dessous). 1 à 4 équipements, 1 à 5 instances, 0 à
//! 20 effets par instance. Vocabulaire des effets : `Fusion`, `Creation`, `SansCreation` sur des
//! entrées, feuilles et conteneur de présence ; `Suppression` d'une entrée ou d'une feuille (seulement
//! quand la propriété le permet) ; insertion `Premier` / `Dernier` dans la liste ordonnée `regle`.
//! Chaque instance ne touche une « région » (une entrée de liste d'un équipement) que par un seul
//! élément : le contrat ne fixe pas l'inverse de plusieurs opérations de suppression ou de
//! remplacement qui se recouvrent, ni `Remplacement` d'un conteneur ou d'une entrée : ils sont exclus
//! ici. Aucun fichier `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_data::valeur::Valeur;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService, ModificationsNettes};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{EffetEquipement, Effets, PositionInsertion};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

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
  list regle {
    key seq; ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }
}
"#;

const MTUS: [u16; 3] = [1400, 1500, 9000];
const DESCS: [&str; 3] = ["x", "y", "z"];
const GROUPES: [&str; 4] = ["a", "b", "c", "d"];
const ACTIONS: [&str; 2] = ["a", "b"];

// --- Aides (aucune assertion : elles sont dans les propriétés) ---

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

fn echec<E: Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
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

fn ifc(cle: u8) -> String {
    format!("/t-equip:interface[nom='e{cle}']")
}

fn regle(seq: u8) -> String {
    format!("/t-equip:regle[seq='{seq}']")
}

fn id(i: usize) -> IdInstance {
    IdInstance::depuis_chemin(&p(&format!("/l3vpn:vpn[name='v{i}']")))
}

fn nom_eq(i: usize) -> String {
    format!("r{}", i + 1)
}

// --- Générateurs ---

#[derive(Debug, Clone)]
struct SpecIf {
    mtu: Option<u8>,
    desc: Option<u8>,
    groupes: Vec<u8>,
    seuil: Option<u8>,
}

#[derive(Debug, Clone)]
struct SpecBase {
    interfaces: BTreeMap<u8, SpecIf>,
    regles: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
enum OpSpec {
    Fusion,
    Creation,
    Sans,
}

impl OpSpec {
    fn op(self) -> OperationTemplate {
        match self {
            OpSpec::Fusion => OperationTemplate::Fusion,
            OpSpec::Creation => OperationTemplate::Creation,
            OpSpec::Sans => OperationTemplate::SansCreation,
        }
    }
}

#[derive(Debug, Clone)]
enum ItemSpec {
    Ecritures {
        eq: usize,
        cle: u8,
        entree: Option<OpSpec>,
        mtu: Option<(OpSpec, u8)>,
        desc: Option<(OpSpec, u8)>,
        surv: Option<OpSpec>,
        seuil: Option<(OpSpec, u8)>,
    },
    SupprEntree {
        eq: usize,
        cle: u8,
    },
    SupprFeuille {
        eq: usize,
        cle: u8,
        mtu: bool,
    },
    Regle {
        eq: usize,
        seq: u8,
        op: OpSpec,
        pos: u8,
        action: Option<u8>,
    },
}

impl ItemSpec {
    fn est_suppression(&self) -> bool {
        matches!(
            self,
            ItemSpec::SupprEntree { .. } | ItemSpec::SupprFeuille { .. }
        )
    }

    /// La région touchée : (équipement, famille, clé).
    fn region(&self, neq: usize) -> (usize, u8, u8) {
        match self {
            ItemSpec::Ecritures { eq, cle, .. }
            | ItemSpec::SupprEntree { eq, cle }
            | ItemSpec::SupprFeuille { eq, cle, .. } => (eq % neq, 0, *cle),
            ItemSpec::Regle { eq, seq, .. } => (eq % neq, 1, *seq),
        }
    }
}

fn spec_if() -> impl Strategy<Value = SpecIf> {
    (
        prop::option::of(0u8..3),
        prop::option::of(0u8..3),
        prop::sample::subsequence(vec![0u8, 1, 2, 3], 0..=3).prop_shuffle(),
        prop::option::of(0u8..3),
    )
        .prop_map(|(mtu, desc, groupes, seuil)| SpecIf {
            mtu,
            desc,
            groupes,
            seuil,
        })
}

fn spec_base() -> impl Strategy<Value = SpecBase> {
    (
        prop::collection::btree_map(0u8..3, spec_if(), 0..=3),
        prop::sample::subsequence(vec![1u8, 2, 3, 4], 0..=4).prop_shuffle(),
    )
        .prop_map(|(interfaces, regles)| SpecBase { interfaces, regles })
}

fn bases() -> impl Strategy<Value = Vec<SpecBase>> {
    prop::collection::vec(spec_base(), 1..=4)
}

fn op_spec() -> impl Strategy<Value = OpSpec> {
    prop_oneof![
        3 => Just(OpSpec::Fusion),
        2 => Just(OpSpec::Creation),
        1 => Just(OpSpec::Sans),
    ]
}

fn item(suppr: bool) -> BoxedStrategy<ItemSpec> {
    let ecritures = (
        0usize..4,
        0u8..3,
        prop::option::of(op_spec()),
        prop::option::of((op_spec(), 0u8..3)),
        prop::option::of((op_spec(), 0u8..3)),
        prop::option::of(op_spec()),
        prop::option::of((op_spec(), 0u8..3)),
    )
        .prop_map(
            |(eq, cle, entree, mtu, desc, surv, seuil)| ItemSpec::Ecritures {
                eq,
                cle,
                entree,
                mtu,
                desc,
                surv,
                seuil,
            },
        );
    let regles = (
        0usize..4,
        1u8..=7,
        op_spec(),
        0u8..3,
        prop::option::of(0u8..2),
    )
        .prop_map(|(eq, seq, op, pos, action)| ItemSpec::Regle {
            eq,
            seq,
            op,
            pos,
            action,
        });
    if suppr {
        let suppr_entree =
            (0usize..4, 0u8..3).prop_map(|(eq, cle)| ItemSpec::SupprEntree { eq, cle });
        let suppr_feuille = (0usize..4, 0u8..3, any::<bool>())
            .prop_map(|(eq, cle, mtu)| ItemSpec::SupprFeuille { eq, cle, mtu });
        prop_oneof![
            6 => ecritures,
            3 => regles,
            2 => suppr_entree,
            1 => suppr_feuille,
        ]
        .boxed()
    } else {
        prop_oneof![
            6 => ecritures,
            3 => regles,
        ]
        .boxed()
    }
}

fn items(suppr: bool) -> impl Strategy<Value = Vec<ItemSpec>> {
    prop::collection::vec(item(suppr), 0..=7)
}

fn cles_ordre() -> impl Strategy<Value = Vec<u32>> {
    prop::collection::vec(any::<u32>(), 5)
}

/// Permutation de `0..n` déduite des clés.
fn permutation(cles: &[u32], n: usize) -> Vec<usize> {
    let mut v: Vec<usize> = (0..n).collect();
    v.sort_by_key(|i| (cles.get(*i).copied().unwrap_or(0), *i));
    v
}

// --- Construction des configs et des effets ---

fn config_de(spec: &SpecBase) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (cle, i) in &spec.interfaces {
        a.creer(&p(&ifc(*cle))).attendu();
        if let Some(m) = i.mtu {
            let t = MTUS[usize::from(m)].to_string();
            a.definir_texte(&p(&format!("{}/mtu", ifc(*cle))), &t)
                .attendu();
        }
        if let Some(d) = i.desc {
            a.definir_texte(
                &p(&format!("{}/description", ifc(*cle))),
                DESCS[usize::from(d)],
            )
            .attendu();
        }
        for g in &i.groupes {
            let g = GROUPES[usize::from(*g)];
            a.definir_texte(&p(&format!("{}/groupes[.='{g}']", ifc(*cle))), g)
                .attendu();
        }
        if let Some(s) = i.seuil {
            let t = (u32::from(s) + 1).to_string();
            a.definir_texte(&p(&format!("{}/surveillance/seuil", ifc(*cle))), &t)
                .attendu();
        }
    }
    for seq in &spec.regles {
        a.creer(&p(&regle(*seq))).attendu();
    }
    a
}

fn etat(bases: &[SpecBase]) -> EtatEquipements {
    bases
        .iter()
        .enumerate()
        .map(|(i, b)| (nom_eq(i), config_de(b)))
        .collect()
}

fn effet(
    eq: &str,
    chemin: &str,
    op: OperationTemplate,
    valeur: Option<Valeur>,
    insertion: Option<PositionInsertion>,
) -> EffetEquipement {
    EffetEquipement {
        equipement: eq.to_owned(),
        chemin: p(chemin),
        operation: op,
        valeur,
        insertion,
    }
}

fn effets_item(it: &ItemSpec, neq: usize) -> Vec<EffetEquipement> {
    let mut sortie = Vec::new();
    match it {
        ItemSpec::Ecritures {
            eq,
            cle,
            entree,
            mtu,
            desc,
            surv,
            seuil,
        } => {
            let e = nom_eq(eq % neq);
            let base = ifc(*cle);
            if let Some(op) = entree {
                sortie.push(effet(&e, &base, op.op(), None, None));
            }
            if let Some((op, v)) = mtu {
                let val = Valeur::Uint16(MTUS[usize::from(*v)]);
                sortie.push(effet(&e, &format!("{base}/mtu"), op.op(), Some(val), None));
            }
            if let Some((op, v)) = desc {
                let val = Valeur::Chaine(DESCS[usize::from(*v)].to_owned());
                sortie.push(effet(
                    &e,
                    &format!("{base}/description"),
                    op.op(),
                    Some(val),
                    None,
                ));
            }
            if let Some(op) = surv {
                sortie.push(effet(
                    &e,
                    &format!("{base}/surveillance"),
                    op.op(),
                    None,
                    None,
                ));
            }
            if let Some((op, v)) = seuil {
                sortie.push(effet(
                    &e,
                    &format!("{base}/surveillance/seuil"),
                    op.op(),
                    Some(Valeur::Uint8(*v + 1)),
                    None,
                ));
            }
        }
        ItemSpec::SupprEntree { eq, cle } => {
            sortie.push(effet(
                &nom_eq(eq % neq),
                &ifc(*cle),
                OperationTemplate::Suppression,
                None,
                None,
            ));
        }
        ItemSpec::SupprFeuille { eq, cle, mtu } => {
            let feuille = if *mtu { "mtu" } else { "description" };
            sortie.push(effet(
                &nom_eq(eq % neq),
                &format!("{}/{feuille}", ifc(*cle)),
                OperationTemplate::Suppression,
                None,
                None,
            ));
        }
        ItemSpec::Regle {
            eq,
            seq,
            op,
            pos,
            action,
        } => {
            let e = nom_eq(eq % neq);
            let insertion = match (op, pos) {
                (OpSpec::Sans, _) | (_, 0) => None,
                (_, 1) => Some(PositionInsertion::Premier),
                _ => Some(PositionInsertion::Dernier),
            };
            sortie.push(effet(&e, &regle(*seq), op.op(), None, insertion));
            if let Some(a) = action {
                let val = Valeur::Chaine(ACTIONS[usize::from(*a)].to_owned());
                sortie.push(effet(
                    &e,
                    &format!("{}/action", regle(*seq)),
                    op.op(),
                    Some(val),
                    None,
                ));
            }
        }
    }
    sortie
}

/// Effets d'une instance : une seule écriture par région, au plus 20 effets.
fn effets_instance(items: &[ItemSpec], neq: usize, suppr: bool) -> Effets {
    let mut vus = BTreeSet::new();
    let mut tous = Vec::new();
    for it in items {
        if !suppr && it.est_suppression() {
            continue;
        }
        if !vus.insert(it.region(neq)) {
            continue;
        }
        tous.extend(effets_item(it, neq));
    }
    tous.truncate(20);
    Effets::nouveau(tous)
}

/// Ramène un élément à la région du profil `profil` : interface `e<profil>`, règle `5 + profil`
/// (une entrée absente de toute config de départ).
fn normaliser(it: &ItemSpec, profil: usize) -> ItemSpec {
    let cle = u8::try_from(profil).unwrap_or(0);
    let mut it = it.clone();
    match &mut it {
        ItemSpec::Ecritures { cle: c, .. }
        | ItemSpec::SupprEntree { cle: c, .. }
        | ItemSpec::SupprFeuille { cle: c, .. } => *c = cle,
        ItemSpec::Regle { seq, .. } => *seq = 5 + cle,
    }
    it
}

/// Tous les nœuds comptés que les effets peuvent toucher (sans les feuilles clés).
fn univers(neq: usize) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in 0..neq {
        for cle in 0u8..3 {
            for suffixe in [
                "",
                "/mtu",
                "/description",
                "/surveillance",
                "/surveillance/seuil",
            ] {
                v.push((nom_eq(e), format!("{}{suffixe}", ifc(cle))));
            }
        }
        for seq in 1u8..=7 {
            v.push((nom_eq(e), regle(seq)));
            v.push((nom_eq(e), format!("{}/action", regle(seq))));
        }
    }
    v
}

/// Écarts à l'invariant des compteurs (M2) ; `None` si tout va bien.
fn violation_compteurs(
    m: &MemoireService,
    base: &EtatEquipements,
    vivantes: &BTreeSet<IdInstance>,
) -> Option<String> {
    for (eq, chemin) in univers(base.len()) {
        let c = p(&chemin);
        let pointeurs = m.pointeurs_arriere(&eq, &c);
        let prexistait = base.get(&eq).and_then(|a| a.obtenir(&c)).is_some();
        if !pointeurs.is_subset(vivantes) {
            return Some(format!(
                "{eq} {chemin} : pointeur vers une instance retirée"
            ));
        }
        let attendu = pointeurs.len() + usize::from(prexistait);
        match m.compteur(&eq, &c) {
            Some(n) if n >= 1 && n as usize == attendu => {}
            Some(n) => {
                return Some(format!(
                    "{eq} {chemin} : compteur {n}, attendu {attendu} ({} pointeurs, préexistant {prexistait})",
                    pointeurs.len()
                ));
            }
            None if pointeurs.is_empty() => {}
            None => {
                return Some(format!(
                    "{eq} {chemin} : pas de compteur malgré {} pointeurs",
                    pointeurs.len()
                ));
            }
        }
    }
    None
}

/// `true` si `nettes` est exactement `diff(avant, après)` pour les équipements qui ont changé.
fn nettes_conformes(
    avant: &EtatEquipements,
    apres: &EtatEquipements,
    nettes: &ModificationsNettes,
) -> Result<bool, TestCaseError> {
    let mut attendu = BTreeMap::new();
    for (eq, a) in avant {
        let Some(b) = apres.get(eq) else {
            return Ok(false);
        };
        let d = diff(a, b).map_err(echec)?;
        if !d.est_vide() {
            attendu.insert(eq.clone(), d);
        }
    }
    let obtenu = nettes.differences();
    Ok(obtenu.len() == attendu.len() && attendu.iter().all(|(k, d)| obtenu.get(k) == Some(d)))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-SIG-1, NSO-SERVICE-FASTMAP-02
    #[test]
    fn prop_inverse_defait_exactement(base in bases(), elements in items(true)) {
        let mut configs = etat(&base);
        let avant = configs.clone();
        let effets = effets_instance(&elements, base.len(), true);
        let i = id(0);
        let mut m = MemoireService::nouvelle();
        let _nettes = m.enregistrer(&i, &mut configs, &effets).map_err(echec)?;
        prop_assert!(m.contient(&i));
        m.inverse(&i, &mut configs).map_err(echec)?;
        prop_assert_eq!(&configs, &avant);
        prop_assert!(!m.contient(&i));
        prop_assert_eq!(&m, &MemoireService::nouvelle());
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REFCOUNT-03
    #[test]
    fn prop_partage_inverses_ordre_indifferent(
        base in bases(),
        profils in prop::collection::vec(items(false), 1..=3),
        choix in prop::collection::vec(0usize..3, 1..=5),
        cles in cles_ordre(),
    ) {
        let neq = base.len();
        let mut configs = etat(&base);
        let avant = configs.clone();
        let mut m = MemoireService::nouvelle();
        let n = choix.len();
        // Chaque instance reprend les effets d'un profil : deux instances du même profil ont des
        // effets identiques, deux profils différents touchent des nœuds disjoints.
        for (k, c) in choix.iter().enumerate() {
            let profil = c % profils.len();
            let elements: Vec<ItemSpec> =
                profils[profil].iter().map(|it| normaliser(it, profil)).collect();
            let effets = effets_instance(&elements, neq, false);
            m.enregistrer(&id(k), &mut configs, &effets).map_err(echec)?;
        }
        let ordre_a = permutation(&cles, n);
        let mut ordre_b = ordre_a.clone();
        ordre_b.reverse();
        let (mut c_a, mut m_a) = (configs.clone(), m.clone());
        for k in &ordre_a {
            m_a.inverse(&id(*k), &mut c_a).map_err(echec)?;
        }
        let (mut c_b, mut m_b) = (configs, m);
        for k in &ordre_b {
            m_b.inverse(&id(*k), &mut c_b).map_err(echec)?;
        }
        prop_assert_eq!(&c_a, &avant);
        prop_assert_eq!(&c_b, &avant);
        prop_assert_eq!(&m_a, &MemoireService::nouvelle());
        prop_assert_eq!(&m_b, &MemoireService::nouvelle());
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REFCOUNT-04
    #[test]
    fn prop_invariance_compteurs_references(
        base in bases(),
        instances in prop::collection::vec(items(false), 1..=5),
        cles in cles_ordre(),
    ) {
        let neq = base.len();
        let mut configs = etat(&base);
        let depart = configs.clone();
        let mut m = MemoireService::nouvelle();
        let mut vivantes = BTreeSet::new();
        prop_assert_eq!(violation_compteurs(&m, &depart, &vivantes), None);
        for (k, elements) in instances.iter().enumerate() {
            let effets = effets_instance(elements, neq, false);
            m.enregistrer(&id(k), &mut configs, &effets).map_err(echec)?;
            vivantes.insert(id(k));
            prop_assert_eq!(violation_compteurs(&m, &depart, &vivantes), None);
        }
        for k in permutation(&cles, instances.len()) {
            m.inverse(&id(k), &mut configs).map_err(echec)?;
            vivantes.remove(&id(k));
            prop_assert_eq!(violation_compteurs(&m, &depart, &vivantes), None);
        }
        prop_assert_eq!(&configs, &depart);
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_serialisation_aller_retour(
        base in bases(),
        instances in prop::collection::vec(items(true), 0..=5),
        cles in cles_ordre(),
        suppr in any::<bool>(),
        nb_inverses in 0usize..=3,
    ) {
        let neq = base.len();
        let mut configs = etat(&base);
        let mut m = MemoireService::nouvelle();
        for (k, elements) in instances.iter().enumerate() {
            let effets = effets_instance(elements, neq, suppr);
            m.enregistrer(&id(k), &mut configs, &effets).map_err(echec)?;
        }
        if !suppr {
            for k in permutation(&cles, instances.len()).into_iter().take(nb_inverses) {
                m.inverse(&id(k), &mut configs).map_err(echec)?;
            }
        }
        let octets = m.vers_octets();
        prop_assert_eq!(&octets[..4], b"NOSM");
        prop_assert_eq!(&octets[4..6], &[0u8, 1u8]);
        prop_assert_eq!(&m.vers_octets(), &octets);
        let relue = MemoireService::depuis_octets(&octets).map_err(echec)?;
        prop_assert_eq!(&relue, &m);
        prop_assert_eq!(&relue.vers_octets(), &octets);
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-FASTMAP-04
    #[test]
    fn prop_modifications_nettes_egales_diff(
        base in bases(),
        instances in prop::collection::vec(items(true), 1..=5),
        cles in cles_ordre(),
        suppr in any::<bool>(),
    ) {
        let neq = base.len();
        let mut configs = etat(&base);
        let mut m = MemoireService::nouvelle();
        for (k, elements) in instances.iter().enumerate() {
            let avant = configs.clone();
            let effets = effets_instance(elements, neq, suppr);
            let nettes = m.enregistrer(&id(k), &mut configs, &effets).map_err(echec)?;
            prop_assert!(nettes_conformes(&avant, &configs, &nettes)?);
        }
        // L'inverse : toutes les instances sans suppression, ou l'instance seule.
        if !suppr || instances.len() == 1 {
            for k in permutation(&cles, instances.len()) {
                let avant = configs.clone();
                let nettes = m.inverse(&id(k), &mut configs).map_err(echec)?;
                prop_assert!(nettes_conformes(&avant, &configs, &nettes)?);
            }
        }
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REFCOUNT-07
    #[test]
    fn prop_annexes_aller_retour(
        base in bases(),
        instances in prop::collection::vec(items(false), 1..=5),
        cles in cles_ordre(),
        nb_inverses in 0usize..=3,
    ) {
        let neq = base.len();
        let mut configs = etat(&base);
        let mut m = MemoireService::nouvelle();
        for (k, elements) in instances.iter().enumerate() {
            let effets = effets_instance(elements, neq, false);
            m.enregistrer(&id(k), &mut configs, &effets).map_err(echec)?;
        }
        let ordre = permutation(&cles, instances.len());
        for k in ordre.iter().take(nb_inverses) {
            m.inverse(&id(*k), &mut configs).map_err(echec)?;
        }
        let mut annexes = Vec::new();
        for i in m.instances() {
            let octets = m.octets_instance(&i).map_err(echec)?;
            prop_assert_eq!(&octets[..4], b"NOSI");
            annexes.push((i, octets));
        }
        let mut relue = MemoireService::depuis_annexes(&annexes).map_err(echec)?;
        prop_assert_eq!(&relue, &m);
        // La mémoire reconstruite défait les instances restantes comme l'originale.
        let (mut c_a, mut c_b) = (configs.clone(), configs);
        for k in ordre.iter().skip(nb_inverses) {
            m.inverse(&id(*k), &mut c_a).map_err(echec)?;
            relue.inverse(&id(*k), &mut c_b).map_err(echec)?;
        }
        prop_assert_eq!(&c_a, &c_b);
        prop_assert_eq!(&relue, &m);
    }
}
