//! Propriétés (`proptest`) du calcul du plan (WP123T, contrat WP106).
//!
//! Configs A et B tirées sur le module de test `t-plan` / `t-plan-aug` (inventé, écrit ci-dessous) :
//! 0 à 20 interfaces, 0 à 5 règles `ordered-by user`, valeurs dans de petits ensembles pour que A et B
//! se recoupent. Réglages : `{candidate avec verrou, running avec verrou, running sans verrou}`
//! × `{delete, remove}` × `mode_defauts` `{Reduire, Explicite}` (la cible `candidate` sans verrou est
//! refusée, elle a son test dans `plan.rs`). Aucun fichier `proptest-regressions/` : un cas de
//! régression trouvé devient un test ordinaire.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_connect::netconf_client::Capacites;
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::codec_xml::{
    OptionsDecodage, OptionsEncodage, decoder_edition_xml, encoder_edition_xml,
};
use nos_data::defauts::{ModeDefauts, forme_explicite, forme_reduite};
use nos_data::diff::diff;
use nos_data::fusion::{NoeudEdition, appliquer_edition};
use nos_devices::ecarts::comparer;
use nos_store::moteur::{ConfigStockee, IdEquipement, NumeroCommit};
use nos_txn::plan::{Plan, calculer_plan};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const T_PLAN: &str = r#"
module t-plan {
  yang-version 1.1; namespace "urn:nos:test:plan"; prefix tp;
  container systeme { leaf nom { type string; } }
  list interface {
    key nom;
    leaf description { type string { length "0..80"; } }
    leaf nom { type string; }
    leaf mtu { type uint16 { range "68..9000"; } default 1500; }
    leaf actif { type boolean; }
    leaf-list etiquette { type string; }
  }
  list regle {
    key id; ordered-by user;
    leaf id { type uint32; }
    leaf action { type string; }
  }
}
"#;

const T_PLAN_AUG: &str = r#"
module t-plan-aug {
  yang-version 1.1; namespace "urn:nos:test:plan-aug"; prefix tpa;
  import t-plan { prefix tp; }
  augment "/tp:interface" { leaf couleur { type string; } }
}
"#;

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
            .ajouter_module_texte(T_PLAN, FormatSource::Yang)
            .attendu()
            .ajouter_module_texte(T_PLAN_AUG, FormatSource::Yang)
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

fn echec<E: Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

// --- Générateur ---

#[derive(Debug, Clone)]
struct SpecIf {
    description: Option<u8>,
    mtu: Option<u8>,
    actif: Option<bool>,
    etiquettes: BTreeSet<u8>,
    couleur: Option<u8>,
}

#[derive(Debug, Clone)]
struct Spec {
    systeme: Option<u8>,
    interfaces: BTreeMap<u8, SpecIf>,
    regles: Vec<u32>,
}

#[derive(Debug, Clone)]
struct Cas {
    a: Spec,
    /// `None` : B = A.
    b: Option<Spec>,
    /// 0 : candidate avec verrou ; 1 : running avec verrou ; 2 : running sans verrou.
    cible: u8,
    remove: bool,
    explicite: bool,
}

fn spec_if() -> impl Strategy<Value = SpecIf> {
    (
        prop::option::of(0u8..3),
        prop::option::of(0u8..4),
        prop::option::of(any::<bool>()),
        prop::collection::btree_set(0u8..4, 0..=3),
        prop::option::of(0u8..3),
    )
        .prop_map(|(description, mtu, actif, etiquettes, couleur)| SpecIf {
            description,
            mtu,
            actif,
            etiquettes,
            couleur,
        })
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        prop::option::of(0u8..3),
        prop::collection::btree_map(0u8..24, spec_if(), 0..=20),
        prop::collection::vec(1u32..8, 0..=5),
    )
        .prop_map(|(systeme, interfaces, regles)| {
            let mut vues = BTreeSet::new();
            let regles = regles.into_iter().filter(|k| vues.insert(*k)).collect();
            Spec {
                systeme,
                interfaces,
                regles,
            }
        })
}

fn cas() -> impl Strategy<Value = Cas> {
    (
        spec(),
        prop::option::of(spec()),
        0u8..3,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(a, b, cible, remove, explicite)| Cas {
            a,
            b,
            cible,
            remove,
            explicite,
        })
}

const MTUS: [&str; 4] = ["68", "1400", "1500", "9000"];

fn texte(a: &mut ArbreDonnees, chemin: &str, t: &str) {
    a.definir_texte(&p(chemin), t).attendu();
}

fn construire(s: &Spec) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    if let Some(n) = s.systeme {
        texte(&mut a, "/t-plan:systeme/nom", &format!("s{n}"));
    }
    for (k, f) in &s.interfaces {
        let i = format!("/t-plan:interface[nom='if{k:02}']");
        a.creer(&p(&i)).attendu();
        if let Some(d) = f.description {
            texte(&mut a, &format!("{i}/description"), &format!("d{d}"));
        }
        if let Some(m) = f.mtu {
            texte(&mut a, &format!("{i}/mtu"), MTUS[m as usize]);
        }
        if let Some(x) = f.actif {
            texte(
                &mut a,
                &format!("{i}/actif"),
                if x { "true" } else { "false" },
            );
        }
        for e in &f.etiquettes {
            let v = format!("e{e}");
            texte(&mut a, &format!("{i}/etiquette[.='{v}']"), &v);
        }
        if let Some(c) = f.couleur {
            texte(&mut a, &format!("{i}/t-plan-aug:couleur"), &format!("c{c}"));
        }
    }
    for k in &s.regles {
        a.creer(&p(&format!("/t-plan:regle[id='{k}']"))).attendu();
    }
    a
}

fn reglages(c: &Cas) -> ReglagesEffectifs {
    let (cible, verrou) = match c.cible {
        0 => ("candidate", true),
        1 => ("running", true),
        _ => ("running", false),
    };
    let yaml = format!(
        r#"nom: t-profil
marque: exemple
modele: banc
famille: test
niveau_support: communautaire
reconnaissance:
  - "urn:ietf:params:netconf:base:*"
modules:
  depart: ["t-plan"]
datastore_cible: {cible}
verrouiller: {verrou}
valider_avant_commit: true
suppression: {}
operation_par_defaut: merge
mode_defauts: {}
filtres_lecture:
  - '<systeme xmlns="urn:nos:test:plan"/>'
"#,
        if c.remove { "remove" } else { "delete" },
        if c.explicite { "explicit" } else { "trim" },
    );
    let uris: Vec<String> = [
        "urn:ietf:params:netconf:base:1.0",
        "urn:ietf:params:netconf:base:1.1",
        "urn:ietf:params:netconf:capability:candidate:1.0",
        "urn:ietf:params:netconf:capability:validate:1.1",
        "urn:ietf:params:netconf:capability:writable-running:1.0",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let caps = Capacites::depuis_uris(&uris).attendu();
    ProfilEquipement::depuis_yaml(&yaml)
        .attendu()
        .reglages_effectifs(&caps)
        .attendu()
}

fn forme(a: &ArbreDonnees, mode: ModeDefauts) -> ArbreDonnees {
    match mode {
        ModeDefauts::Explicite => forme_explicite(a),
        _ => forme_reduite(a),
    }
}

fn stockee(a: &ArbreDonnees) -> ConfigStockee {
    ConfigStockee {
        arbre: a.clone(),
        version: NumeroCommit(12),
        empreinte_schema: a.empreinte_schema(),
    }
}

fn calculer(
    a: &ArbreDonnees,
    b: &ArbreDonnees,
    r: &ReglagesEffectifs,
) -> Result<Plan, TestCaseError> {
    let id = IdEquipement::nouveau("r1").map_err(echec)?;
    calculer_plan(&id, &stockee(a), b, r).map_err(echec)
}

fn appliquer(a: &ArbreDonnees, plan: &Plan) -> Result<ArbreDonnees, TestCaseError> {
    let edition =
        decoder_edition_xml(&ctx(), &plan.charge, &OptionsDecodage::default()).map_err(echec)?;
    let mut resultat = a.clone();
    appliquer_edition(&mut resultat, &edition, plan.operation_defaut).map_err(echec)?;
    Ok(resultat)
}

fn arbres(c: &Cas) -> (ArbreDonnees, ArbreDonnees) {
    let a = construire(&c.a);
    let b = match &c.b {
        Some(s) => construire(s),
        None => a.clone(),
    };
    (a, b)
}

/// Vérifie la minimalité sur les nœuds de l'édition (récursif).
fn minimal(
    noeuds: &[NoeudEdition],
    na: &ArbreDonnees,
    nb: &ArbreDonnees,
) -> Result<(), TestCaseError> {
    for n in noeuds {
        if let Some(v) = &n.valeur {
            let est_cle = match (n.chemin.parent(), n.chemin.derniere_etape()) {
                (Some(parent), Some(etape)) => match parent.derniere_etape().map(|e| &e.predicat) {
                    Some(Predicat::Cles(cles)) => cles.iter().any(|(nom, _)| *nom == etape.nom),
                    _ => false,
                },
                _ => false,
            };
            if !est_cle {
                let va = na.obtenir(&n.chemin).and_then(|x| x.valeur().cloned());
                let vb = nb.obtenir(&n.chemin).and_then(|x| x.valeur().cloned());
                prop_assert!(va != vb, "feuille inchangée envoyée : {} = {v:?}", n.chemin);
            }
        }
        minimal(&n.enfants, na, nb)?;
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_applique_donne_la_cible(c in cas()) {
        let (a, b) = arbres(&c);
        let r = reglages(&c);
        let plan = calculer(&a, &b, &r)?;
        let resultat = appliquer(&a, &plan)?;
        let mode = plan.mode_defauts;
        // À la normalisation du mode près : `comparer` est vide.
        let ecart = comparer(&resultat, &b, mode).map_err(echec)?;
        prop_assert!(ecart.est_vide());
        prop_assert_eq!(forme(&resultat, mode), forme(&b, mode));
        // Exactement B quand A et B sont déjà normalisés.
        if forme(&a, mode) == a && forme(&b, mode) == b {
            prop_assert_eq!(resultat, b);
        }
    }

    // exigence: NSO-TXN-DRYRUN-01, BRIEF-TEST-2
    #[test]
    fn prop_plan_vide_si_et_seulement_si_egal(c in cas()) {
        let (a, b) = arbres(&c);
        let r = reglages(&c);
        let plan = calculer(&a, &b, &r)?;
        let ecart = comparer(&a, &b, plan.mode_defauts).map_err(echec)?;
        prop_assert_eq!(plan.etapes.is_empty(), ecart.est_vide());
        prop_assert_eq!(plan.charge.is_empty(), plan.etapes.is_empty());
        prop_assert_eq!(plan.est_vide(), plan.etapes.is_empty());
        if c.b.is_none() {
            prop_assert!(plan.etapes.is_empty());
        }
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_deterministe(c in cas()) {
        let (a, b) = arbres(&c);
        let r = reglages(&c);
        let p1 = calculer(&a, &b, &r)?;
        let p2 = calculer(&a, &b, &r)?;
        prop_assert_eq!(&p1.charge, &p2.charge);
        prop_assert_eq!(&p1.etapes, &p2.etapes);
        prop_assert_eq!(p1.empreinte, p2.empreinte);
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_minimal(c in cas()) {
        let (a, b) = arbres(&c);
        let r = reglages(&c);
        let plan = calculer(&a, &b, &r)?;
        let mode = plan.mode_defauts;
        let edition = decoder_edition_xml(&ctx(), &plan.charge, &OptionsDecodage::default()).map_err(echec)?;
        let (na, nb) = (forme(&a, mode), forme(&b, mode));
        minimal(&edition.racines, &na, &nb)?;
        // Et rien n'est envoyé quand les formes normalisées sont égales.
        let d = diff(&na, &nb).map_err(echec)?;
        prop_assert_eq!(edition.racines.is_empty(), d.est_vide());
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_aller_retour(c in cas()) {
        let (a, b) = arbres(&c);
        let r = reglages(&c);
        let aller = calculer(&a, &b, &r)?;
        let retour = calculer(&b, &a, &r)?;
        let milieu = appliquer(&a, &aller)?;
        let fin = appliquer(&milieu, &retour)?;
        let mode = aller.mode_defauts;
        prop_assert_eq!(forme(&fin, mode), forme(&a, mode));
    }

    // exigence: RFC6241-7.2-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_document_decodable(c in cas()) {
        let (a, b) = arbres(&c);
        let r = reglages(&c);
        let plan = calculer(&a, &b, &r)?;
        prop_assert!(std::str::from_utf8(&plan.charge).is_ok());
        let edition = decoder_edition_xml(&ctx(), &plan.charge, &OptionsDecodage::default()).map_err(echec)?;
        prop_assert_eq!(&edition, &plan.edition_envoyee);
        let encodee = encoder_edition_xml(&edition, &OptionsEncodage::default()).map_err(echec)?;
        prop_assert_eq!(encodee.as_bytes(), plan.charge.as_slice());
    }
}
