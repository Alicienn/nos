//! Tests de propriétés (WP115T) : validation minimale et valeurs par défaut de `nos_data` (L17, L18,
//! T21, T22, T23). Les modules YANG sont inventés pour ces tests.
//!
//! Écart à la spec, tranché en faveur du contrat : le `chemin` d'une erreur « obligatoire manquant »
//! est celui du nœud sous lequel la feuille devrait se trouver (son parent), voir `validation.rs`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::defauts::{forme_complete, forme_reduite};
use nos_data::erreurs::GenreValidation;
use nos_data::valeur::Valeur;
use nos_data::validation::{OptionsValidation, valider};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use nos_yang::schema::GenreNoeud;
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

const T_VALID: &str = r#"
module t-valid {
  yang-version 1.1; namespace "urn:nos:test:valid"; prefix tv;
  container systeme { leaf contact { type string; mandatory true; } leaf fuseau { type string; default "UTC"; } }
  container services { presence "services actifs";
    choice transport { mandatory true;
      case tcp { leaf port-tcp { type uint16; } }
      case udp { leaf port-udp { type uint16; } } } }
  container options {
    choice mode {
      case a { leaf a1 { type string; mandatory true; } leaf a2 { type string; } }
      case b { leaf b1 { type string; } } } }
}
"#;

const T_DEFAUTS: &str = r#"
module t-defauts {
  yang-version 1.1; namespace "urn:nos:test:defauts"; prefix tdf;
  typedef vitesse { type enumeration { enum lent; enum rapide; } default lent; }
  container reglages {
    choice style { default simple;
      case simple { leaf niveau { type uint8; default 1; } }
      case avance { leaf profondeur { type uint8; default 5; } leaf trace { type boolean; } } }
    container journal { presence "journal actif"; leaf taille { type uint32; default 1024; } }
    leaf allure { type vitesse; }
    leaf allure-imposee { type vitesse; mandatory true; }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn construire(modules: &[&str]) -> Arc<ContexteYang> {
    let mut b = ConstructeurContexte::nouveau();
    for m in modules {
        b = reussi(
            b.ajouter_module_texte(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

fn ctx_v() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[T_DONNEES, T_VALID])))
}

fn ctx_d() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| construire(&[T_DONNEES, T_DEFAUTS])))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn i(nom: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{nom}']")
}

fn regle(seq: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{seq}']")
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&ch(chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&ch(chemin)), chemin);
}

fn mot() -> BoxedStrategy<String> {
    "[a-z]{1,6}".boxed()
}

// Générateur de arbres valides dans V ---------------------------------------------------------------

#[derive(Debug, Clone)]
enum OptV {
    /// Cas `a` : `a1` toujours présent, `a2` facultatif.
    A(String, Option<String>),
    /// Cas `b`.
    B(String),
}

#[derive(Debug, Clone)]
struct IfV {
    mtu: Option<u16>,
    /// `surveillance` présent avec son `seuil` et une `periode` facultative.
    surveillance: Option<(u8, Option<u16>)>,
}

#[derive(Debug, Clone)]
struct PlanV {
    contact: String,
    fuseau: Option<String>,
    interfaces: BTreeMap<String, IfV>,
    regles: BTreeMap<u32, Option<String>>,
    /// `services` présent avec un cas `tcp` (`true`) ou `udp` (`false`).
    services: Option<(bool, u16)>,
    options: Option<OptV>,
}

fn plan_v() -> impl Strategy<Value = PlanV> {
    let opt = prop_oneof![
        (mot(), prop::option::of(mot())).prop_map(|(a1, a2)| OptV::A(a1, a2)),
        mot().prop_map(OptV::B),
    ];
    let interface = (
        prop::option::of(68u16..=9216),
        prop::option::of((any::<u8>(), prop::option::of(any::<u16>()))),
    )
        .prop_map(|(mtu, surveillance)| IfV { mtu, surveillance });
    (
        mot(),
        prop::option::of(mot()),
        prop::collection::btree_map("[a-z]{1,4}", interface, 0..6),
        prop::collection::btree_map(1u32..1000, prop::option::of(mot()), 0..6),
        prop::option::of((any::<bool>(), any::<u16>())),
        prop::option::of(opt),
    )
        .prop_map(
            |(contact, fuseau, interfaces, regles, services, options)| PlanV {
                contact,
                fuseau,
                interfaces,
                regles,
                services,
                options,
            },
        )
}

fn construire_v(p: &PlanV) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx_v());
    txt(&mut a, "/t-valid:systeme/contact", &p.contact);
    if let Some(f) = &p.fuseau {
        txt(&mut a, "/t-valid:systeme/fuseau", f);
    }
    for (nom, itf) in &p.interfaces {
        cree(&mut a, &i(nom));
        if let Some(m) = itf.mtu {
            txt(&mut a, &format!("{}/mtu", i(nom)), &m.to_string());
        }
        if let Some((seuil, periode)) = itf.surveillance {
            txt(
                &mut a,
                &format!("{}/surveillance/seuil", i(nom)),
                &seuil.to_string(),
            );
            if let Some(per) = periode {
                txt(
                    &mut a,
                    &format!("{}/surveillance/periode", i(nom)),
                    &per.to_string(),
                );
            }
        }
    }
    for (seq, commentaire) in &p.regles {
        txt(&mut a, &format!("{}/action", regle(*seq)), "accepter");
        if let Some(c) = commentaire {
            txt(&mut a, &format!("{}/commentaire", regle(*seq)), c);
        }
    }
    if let Some((tcp, port)) = p.services {
        let feuille = if tcp { "port-tcp" } else { "port-udp" };
        txt(
            &mut a,
            &format!("/t-valid:services/{feuille}"),
            &port.to_string(),
        );
    }
    match &p.options {
        Some(OptV::A(a1, a2)) => {
            txt(&mut a, "/t-valid:options/a1", a1);
            if let Some(v) = a2 {
                txt(&mut a, "/t-valid:options/a2", v);
            }
        }
        Some(OptV::B(b1)) => txt(&mut a, "/t-valid:options/b1", b1),
        None => {}
    }
    a
}

/// Feuilles obligatoires présentes dont le retrait laisse une erreur : (chemin de la feuille, chemin
/// du parent attendu dans l'erreur, nom de la feuille).
fn obligatoires_retirables(p: &PlanV) -> Vec<(String, String, &'static str)> {
    let mut v = vec![(
        "/t-valid:systeme/contact".to_owned(),
        "/t-valid:systeme".to_owned(),
        "contact",
    )];
    for seq in p.regles.keys() {
        v.push((format!("{}/action", regle(*seq)), regle(*seq), "action"));
    }
    for (nom, itf) in &p.interfaces {
        if itf.surveillance.is_some() {
            v.push((
                format!("{}/surveillance/seuil", i(nom)),
                format!("{}/surveillance", i(nom)),
                "seuil",
            ));
        }
    }
    // Retirer `a1` seul ferait disparaître le cas `a` : on ne le retire que si `a2` reste.
    if let Some(OptV::A(_, Some(_))) = &p.options {
        v.push((
            "/t-valid:options/a1".to_owned(),
            "/t-valid:options".to_owned(),
            "a1",
        ));
    }
    v
}

// Générateur d'arbres dans D ---------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ModeD {
    Vlan(u16),
    Vlans(Vec<u16>),
}

#[derive(Debug, Clone)]
struct IfD {
    mtu: Option<u16>,
    etat: Option<&'static str>,
    mode: Option<ModeD>,
    /// `surveillance` créé, avec une `periode` facultative.
    surveillance: Option<Option<u16>>,
    description: Option<String>,
}

#[derive(Debug, Clone)]
enum StyleD {
    Niveau(u8),
    Avance(Option<u8>, Option<bool>),
}

#[derive(Debug, Clone)]
struct RegD {
    style: Option<StyleD>,
    /// `journal` créé, avec une `taille` facultative.
    journal: Option<Option<u32>>,
    allure: Option<&'static str>,
    imposee: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct PlanD {
    actif: Option<bool>,
    serveurs: Vec<&'static str>,
    interfaces: BTreeMap<String, IfD>,
    reglages: Option<RegD>,
}

fn plan_d() -> impl Strategy<Value = PlanD> {
    let mode = prop_oneof![
        prop::sample::select(vec![1u16, 2]).prop_map(ModeD::Vlan),
        prop::collection::vec(prop::sample::select(vec![1u16, 2, 3]), 1..3).prop_map(ModeD::Vlans),
    ];
    let interface = (
        prop::option::of(prop::sample::select(vec![1500u16, 9000, 1400])),
        prop::option::of(prop::sample::select(vec!["active", "inactive"])),
        prop::option::of(mode),
        prop::option::of(prop::option::of(prop::sample::select(vec![30u16, 60]))),
        prop::option::of(mot()),
    )
        .prop_map(|(mtu, etat, mode, surveillance, description)| IfD {
            mtu,
            etat,
            mode,
            surveillance,
            description,
        });
    let style = prop_oneof![
        prop::sample::select(vec![1u8, 2]).prop_map(StyleD::Niveau),
        (
            prop::option::of(prop::sample::select(vec![5u8, 6])),
            prop::option::of(any::<bool>())
        )
            .prop_map(|(p, t)| StyleD::Avance(p, t)),
    ];
    let reglages = (
        prop::option::of(style),
        prop::option::of(prop::option::of(prop::sample::select(vec![1024u32, 2048]))),
        prop::option::of(prop::sample::select(vec!["lent", "rapide"])),
        prop::option::of(prop::sample::select(vec!["lent", "rapide"])),
    )
        .prop_map(|(style, journal, allure, imposee)| RegD {
            style,
            journal,
            allure,
            imposee,
        });
    (
        prop::option::of(any::<bool>()),
        prop::collection::vec(prop::sample::select(vec!["ntp1", "ntp2", "ntp9"]), 0..4),
        prop::collection::btree_map("[a-z]{1,3}", interface, 0..4),
        prop::option::of(reglages),
    )
        .prop_map(|(actif, serveurs, interfaces, reglages)| PlanD {
            actif,
            serveurs,
            interfaces,
            reglages,
        })
}

fn construire_d(p: &PlanD) -> ArbreDonnees {
    let g = "/t-defauts:reglages";
    let r = "/t-donnees:racine";
    let mut a = ArbreDonnees::nouveau(ctx_d());
    if let Some(b) = p.actif {
        txt(&mut a, &format!("{r}/actif"), &b.to_string());
    }
    for s in &p.serveurs {
        cree(&mut a, &format!("{r}/serveurs[.='{s}']"));
    }
    for (nom, itf) in &p.interfaces {
        let base = i(nom);
        cree(&mut a, &base);
        if let Some(m) = itf.mtu {
            txt(&mut a, &format!("{base}/mtu"), &m.to_string());
        }
        if let Some(e) = itf.etat {
            txt(&mut a, &format!("{base}/etat"), e);
        }
        match &itf.mode {
            Some(ModeD::Vlan(v)) => txt(&mut a, &format!("{base}/vlan"), &v.to_string()),
            Some(ModeD::Vlans(vs)) => {
                for v in vs {
                    cree(&mut a, &format!("{base}/vlans[.='{v}']"));
                }
            }
            None => {}
        }
        match itf.surveillance {
            Some(Some(per)) => txt(
                &mut a,
                &format!("{base}/surveillance/periode"),
                &per.to_string(),
            ),
            Some(None) => cree(&mut a, &format!("{base}/surveillance")),
            None => {}
        }
        if let Some(d) = &itf.description {
            txt(&mut a, &format!("{base}/description"), d);
        }
    }
    if let Some(rg) = &p.reglages {
        match &rg.style {
            Some(StyleD::Niveau(n)) => txt(&mut a, &format!("{g}/niveau"), &n.to_string()),
            Some(StyleD::Avance(prof, trace)) => {
                if let Some(pr) = prof {
                    txt(&mut a, &format!("{g}/profondeur"), &pr.to_string());
                }
                if let Some(t) = trace {
                    txt(&mut a, &format!("{g}/trace"), &t.to_string());
                }
            }
            None => {}
        }
        match rg.journal {
            Some(Some(t)) => txt(&mut a, &format!("{g}/journal/taille"), &t.to_string()),
            Some(None) => cree(&mut a, &format!("{g}/journal")),
            None => {}
        }
        if let Some(al) = rg.allure {
            txt(&mut a, &format!("{g}/allure"), al);
        }
        if let Some(im) = rg.imposee {
            txt(&mut a, &format!("{g}/allure-imposee"), im);
        }
    }
    a
}

/// Contenu avec les marques, dans l'ordre du parcours.
fn contenu(a: &ArbreDonnees) -> Vec<(String, Option<String>, bool)> {
    a.parcourir()
        .map(|(c, v)| {
            (
                c.to_string(),
                v.valeur().map(Valeur::canonique),
                v.est_defaut(),
            )
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // L17
    // exigence: RFC7950-7.6.5-MUST-1, RFC7950-7.6.5-MUST-2, RFC7950-7.6.5-MUST-3, RFC7950-7.9.4-MUST-1
    #[test]
    fn l17_prop_arbres_valides(plan in plan_v()) {
        let a = construire_v(&plan);
        let r = valider(&a, &OptionsValidation::default());
        prop_assert!(r.is_ok(), "arbre refusé : {:?}\nplan : {:?}", r, plan);
    }

    // L18
    // exigence: RFC7950-7.6.5-MUST-1, RFC7950-7.6.5-MUST-2, RFC7950-7.6.5-MUST-3
    #[test]
    fn l18_prop_retrait_obligatoire_detecte(plan in plan_v(), choix in any::<usize>()) {
        let mut a = construire_v(&plan);
        let candidats = obligatoires_retirables(&plan);
        let (feuille, parent, nom) = &candidats[choix % candidats.len()];
        let retire = a.supprimer(&ch(feuille));
        prop_assert_eq!(retire.as_ref().ok(), Some(&true), "retrait de {}", feuille);

        let r = valider(&a, &OptionsValidation::default());
        match r {
            Ok(()) => prop_assert!(false, "retrait de {} non détecté", feuille),
            Err(rapport) => {
                prop_assert_eq!(rapport.erreurs.len(), 1, "rapport : {:?}", rapport);
                let e = &rapport.erreurs[0];
                prop_assert_eq!(&e.chemin, &ch(parent));
                prop_assert_eq!(
                    &e.genre,
                    &GenreValidation::ObligatoireManquant { nom: (*nom).to_owned() }
                );
            }
        }
    }

    // T21
    // exigence: RFC6243-2.2-MUST-1, RFC7950-7.6.1-MUST-2
    #[test]
    fn t21_prop_reduite_idempotente(plan in plan_d()) {
        let a = construire_d(&plan);
        let r = forme_reduite(&a);
        prop_assert_eq!(contenu(&forme_reduite(&r)), contenu(&r));
        let c = forme_complete(&a);
        prop_assert_eq!(contenu(&forme_complete(&c)), contenu(&c));
    }

    // T22
    // exigence: RFC6243-2.2.1-MUST-1, RFC6243-3.1-MUST-1
    #[test]
    fn t22_prop_equivalences(plan in plan_d()) {
        let a = construire_d(&plan);
        prop_assert!(forme_reduite(&forme_complete(&a)) == forme_reduite(&a));
        prop_assert!(forme_complete(&forme_reduite(&a)) == forme_complete(&a));
    }

    // T23
    // exigence: RFC7950-7.6.1-MUST-4, RFC7950-7.7.2-MUST-1
    #[test]
    fn t23_prop_complete_ne_change_que_des_defauts(plan in plan_d()) {
        let a = construire_d(&plan);
        let c = forme_complete(&a);

        // Tout nœud de A est dans la forme complète, avec la même valeur.
        for (chemin, v) in a.parcourir() {
            let n = c.obtenir(&chemin);
            prop_assert!(n.is_some(), "nœud perdu : {}", chemin);
            prop_assert_eq!(
                n.and_then(|x| x.valeur().cloned()),
                v.valeur().cloned(),
                "valeur changée : {}", chemin
            );
        }

        // Tout nœud ajouté est un défaut marqué et effectif, ou un conteneur nécessaire à un défaut.
        for (chemin, v) in c.parcourir() {
            if a.obtenir(&chemin).is_some() {
                continue;
            }
            match v.valeur() {
                Some(val) => {
                    prop_assert!(v.est_defaut(), "ajout non marqué : {}", chemin);
                    prop_assert!(
                        v.schema().defauts().contains(&val.canonique()),
                        "{} n'est pas un défaut de son nœud", chemin
                    );
                }
                None => {
                    prop_assert!(
                        matches!(v.schema().genre(), GenreNoeud::Conteneur { .. }),
                        "ajout inattendu : {}", chemin
                    );
                }
            }
        }
    }
}
