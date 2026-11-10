//! Tests de propriétés (WP112T) : arbre, chemins et valeurs de `nos_data` (V15, V16, P09, P10,
//! A27, A28, A29). Le module YANG est inventé pour ces tests.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::valeur::Valeur;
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

const T_AUG: &str = r#"
module t-aug {
  yang-version 1.1; namespace "urn:nos:test:aug"; prefix ta;
  import t-donnees { prefix td; }
  identity rapide { base td:type-if; }
  augment "/td:racine/td:interface" { leaf cout { type uint32; } }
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
            ConstructeurContexte::nouveau().ajouter_module_texte(T_DONNEES, FormatSource::Yang),
            "module t-donnees",
        );
        let b = reussi(
            b.ajouter_module_texte(T_AUG, FormatSource::Yang),
            "module t-aug",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

// ---------------------------------------------------------------- chemins

fn racine() -> CheminDonnees {
    CheminDonnees::racine().joindre(Etape::simple(Some("t-donnees"), "racine"))
}

fn fille(parent: &CheminDonnees, nom: &str) -> CheminDonnees {
    parent.joindre(Etape::simple(Some("t-donnees"), nom))
}

fn entree(parent: &CheminDonnees, nom: &str, p: Predicat) -> CheminDonnees {
    parent.joindre(Etape::nouvelle(Some("t-donnees"), nom, p))
}

fn cle1(nom: &str, valeur: &str) -> Predicat {
    Predicat::Cles(vec![(nom.to_owned(), valeur.to_owned())])
}

fn p_iface(nom: &str) -> CheminDonnees {
    entree(&racine(), "interface", cle1("nom", nom))
}

fn chemin_de_forme(forme: usize, a: &str, b: &str) -> CheminDonnees {
    let r = racine();
    match forme {
        0 => r,
        1 => fille(&p_iface(a), "mtu"),
        2 => entree(
            &r,
            "voisin",
            Predicat::Cles(vec![
                ("adresse".to_owned(), a.to_owned()),
                ("vrf".to_owned(), b.to_owned()),
            ]),
        ),
        3 => entree(&p_iface(a), "groupes", Predicat::Valeur(b.to_owned())),
        4 => p_iface(a),
        5 => p_iface(a).joindre(Etape::simple(Some("t-aug"), "cout")),
        6 => entree(&r, "regle", cle1("seq", a)),
        _ => fille(&entree(&r, "port", cle1("id", a)), "principal"),
    }
}

fn chemin_avec(valeur: BoxedStrategy<String>) -> BoxedStrategy<CheminDonnees> {
    (valeur.clone(), valeur, 0usize..8)
        .prop_map(|(a, b, forme)| chemin_de_forme(forme, &a, &b))
        .boxed()
}

fn valeur_cle_quelconque() -> BoxedStrategy<String> {
    prop_oneof![
        "\\PC{0,8}",
        "[a-z'\"/\\\\\\]\\[ é€😀]{0,8}",
        Just(String::new()),
        Just("'\"".to_owned()),
    ]
    .boxed()
}

// ---------------------------------------------------------------- valeurs

const FEUILLES: &[&str] = &[
    "/t-donnees:racine/nom-hote",
    "/t-donnees:racine/actif",
    "/t-donnees:racine/interface/nom",
    "/t-donnees:racine/interface/description",
    "/t-donnees:racine/interface/mtu",
    "/t-donnees:racine/interface/etat",
    "/t-donnees:racine/interface/genre",
    "/t-donnees:racine/interface/vitesse",
    "/t-donnees:racine/interface/poids",
    "/t-donnees:racine/interface/drapeaux",
    "/t-donnees:racine/interface/boucle-locale",
    "/t-donnees:racine/interface/cle-publique",
    "/t-donnees:racine/interface/groupes",
    "/t-donnees:racine/interface/etiquettes",
    "/t-donnees:racine/interface/surveillance/seuil",
    "/t-donnees:racine/interface/surveillance/periode",
    "/t-donnees:racine/interface/compteurs/entrees",
    "/t-donnees:racine/interface/vlan",
    "/t-donnees:racine/interface/vlans",
    "/t-donnees:racine/interface/t-aug:cout",
    "/t-donnees:racine/voisin/vrf",
    "/t-donnees:racine/voisin/adresse",
    "/t-donnees:racine/voisin/poids",
    "/t-donnees:racine/regle/seq",
    "/t-donnees:racine/regle/action",
    "/t-donnees:racine/regle/commentaire",
    "/t-donnees:racine/port/id",
    "/t-donnees:racine/port/principal",
    "/t-donnees:racine/port/cible",
    "/t-donnees:racine/serveurs",
    "/t-donnees:racine/ports-libres",
];

fn texte_lexical() -> BoxedStrategy<String> {
    prop_oneof![
        "[-+0-9]{0,6}",
        "[a-z]{0,6}",
        "[0-9]{0,3}\\.[0-9]{0,4}",
        "-?[0-9]{1,3}",
        (0u32..70000).prop_map(|n| n.to_string()),
        "t-(donnees|aug):[a-z-]{0,8}",
        "[abc ]{0,6}",
        "[A-Za-z0-9+/=*]{0,8}",
        "(true|false|TRUE)",
        "(active|inactive|auto)",
        "/t-donnees:racine/interface\\[nom='[a-z]{0,3}'\\]",
        "\\PC{0,10}",
    ]
    .boxed()
}

const ENTIERS: &[(&str, i128, i128)] = &[
    ("/t-donnees:racine/voisin/poids", 0, 255),
    ("/t-donnees:racine/interface/vlan", 0, 65_535),
    ("/t-donnees:racine/interface/mtu", 68, 9_216),
    ("/t-donnees:racine/regle/seq", 0, 4_294_967_295),
    (
        "/t-donnees:racine/interface/compteurs/entrees",
        0,
        18_446_744_073_709_551_615,
    ),
];

fn entier_tire() -> BoxedStrategy<i128> {
    prop_oneof![
        any::<i128>(),
        -10i128..300,
        60i128..75,
        9_210i128..9_225,
        65_530i128..65_540,
        4_294_967_290i128..4_294_967_300,
        18_446_744_073_709_551_610i128..18_446_744_073_709_551_620,
    ]
    .boxed()
}

// ---------------------------------------------------------------- arbres

#[derive(Debug, Clone)]
enum Mode {
    Aucun,
    Acces(u16),
    Tronc(Vec<u16>),
}

#[derive(Debug, Clone)]
struct Iface {
    nom: String,
    mtu: Option<u16>,
    description: Option<String>,
    etat: Option<bool>,
    poids: Option<i32>,
    drapeaux: Option<u8>,
    boucle: bool,
    groupes: Vec<String>,
    etiquettes: Vec<String>,
    mode: Mode,
    surveillance: Option<(u8, Option<u16>)>,
    cout: Option<u32>,
}

#[derive(Debug, Clone)]
struct Regle {
    seq: u32,
    action: Option<bool>,
    commentaire: Option<String>,
}

#[derive(Debug, Clone)]
struct Voisin {
    adresse: String,
    vrf: String,
    poids: Option<u8>,
}

#[derive(Debug, Clone)]
struct Port {
    id: u32,
    principal: Option<String>,
}

#[derive(Debug, Clone)]
struct Modele {
    ifaces: Vec<Iface>,
    regles: Vec<Regle>,
    voisins: Vec<Voisin>,
    ports: Vec<Port>,
    serveurs: Vec<String>,
    libres: Vec<u16>,
    hote: Option<String>,
    actif: Option<bool>,
}

fn dedup_par<T, K: Ord>(v: Vec<T>, cle: impl Fn(&T) -> K) -> Vec<T> {
    let mut vus = BTreeSet::new();
    v.into_iter().filter(|x| vus.insert(cle(x))).collect()
}

fn mode() -> BoxedStrategy<Mode> {
    prop_oneof![
        Just(Mode::Aucun),
        any::<u16>().prop_map(Mode::Acces),
        prop::collection::vec(any::<u16>(), 0..4).prop_map(Mode::Tronc),
    ]
    .boxed()
}

fn iface() -> BoxedStrategy<Iface> {
    let petit = "[a-z0-9é€' ]{1,4}";
    let court = "[a-z]{1,3}";
    (
        (
            petit,
            prop::option::of(68u16..=9216),
            prop::option::of("[a-z é]{0,10}"),
            prop::option::of(any::<bool>()),
            prop::option::of(-100_000i32..100_000),
            prop::option::of(0u8..8),
        ),
        (
            any::<bool>(),
            prop::collection::vec(court, 0..4),
            prop::collection::vec(court, 0..4),
            mode(),
            prop::option::of((any::<u8>(), prop::option::of(any::<u16>()))),
            prop::option::of(any::<u32>()),
        ),
    )
        .prop_map(
            |(
                (nom, mtu, description, etat, poids, drapeaux),
                (boucle, groupes, etiquettes, mode, surveillance, cout),
            )| Iface {
                nom,
                mtu,
                description,
                etat,
                poids,
                drapeaux,
                boucle,
                groupes: dedup_par(groupes, Clone::clone),
                etiquettes,
                mode,
                surveillance,
                cout,
            },
        )
        .boxed()
}

fn modele() -> BoxedStrategy<Modele> {
    let court = "[a-z]{1,3}";
    (
        (
            prop::collection::vec(iface(), 0..=40),
            prop::collection::vec(
                (
                    any::<u32>(),
                    prop::option::of(any::<bool>()),
                    prop::option::of(court),
                ),
                0..=20,
            ),
            prop::collection::vec(("[0-9]{1,2}", "[a-c]", prop::option::of(any::<u8>())), 0..6),
            prop::collection::vec((any::<u32>(), prop::option::of(court)), 0..6),
        ),
        (
            prop::collection::vec(court, 0..4),
            prop::collection::vec(any::<u16>(), 0..5),
            prop::option::of("[a-z]{1,10}"),
            prop::option::of(any::<bool>()),
        ),
    )
        .prop_map(
            |((ifaces, regles, voisins, ports), (serveurs, libres, hote, actif))| Modele {
                ifaces: dedup_par(ifaces, |i| i.nom.clone()),
                regles: dedup_par(
                    regles
                        .into_iter()
                        .map(|(seq, action, commentaire)| Regle {
                            seq,
                            action,
                            commentaire,
                        })
                        .collect(),
                    |r| r.seq,
                ),
                voisins: dedup_par(
                    voisins
                        .into_iter()
                        .map(|(adresse, vrf, poids)| Voisin {
                            adresse,
                            vrf,
                            poids,
                        })
                        .collect(),
                    |v| (v.adresse.clone(), v.vrf.clone()),
                ),
                ports: dedup_par(
                    ports
                        .into_iter()
                        .map(|(id, principal)| Port { id, principal })
                        .collect(),
                    |p| p.id,
                ),
                serveurs: dedup_par(serveurs, Clone::clone),
                libres,
                hote,
                actif,
            },
        )
        .boxed()
}

fn texte(a: &mut ArbreDonnees, chemin: &CheminDonnees, t: &str) {
    reussi(a.definir_texte(chemin, t), &chemin.to_string());
}

fn cree(a: &mut ArbreDonnees, chemin: &CheminDonnees) {
    reussi(a.creer(chemin), &chemin.to_string());
}

fn ecrire_iface(a: &mut ArbreDonnees, f: &Iface) {
    let e = p_iface(&f.nom);
    cree(a, &e);
    if let Some(m) = f.mtu {
        texte(a, &fille(&e, "mtu"), &m.to_string());
    }
    if let Some(d) = &f.description {
        texte(a, &fille(&e, "description"), d);
    }
    if let Some(s) = f.etat {
        texte(a, &fille(&e, "etat"), if s { "active" } else { "inactive" });
    }
    if let Some(m) = f.poids {
        let signe = if m < 0 { "-" } else { "" };
        let t = format!("{signe}{}.{:02}", m.abs() / 100, m.abs() % 100);
        texte(a, &fille(&e, "poids"), &t);
    }
    if let Some(masque) = f.drapeaux {
        let noms: Vec<&str> = ["a", "b", "c"]
            .iter()
            .enumerate()
            .filter(|(k, _)| masque & (1 << k) != 0)
            .map(|(_, n)| *n)
            .collect();
        texte(a, &fille(&e, "drapeaux"), &noms.join(" "));
    }
    if f.boucle {
        cree(a, &fille(&e, "boucle-locale"));
    }
    for g in &f.groupes {
        cree(a, &entree(&e, "groupes", Predicat::Valeur(g.clone())));
    }
    for t in &f.etiquettes {
        cree(a, &entree(&e, "etiquettes", Predicat::Valeur(t.clone())));
    }
    match &f.mode {
        Mode::Aucun => {}
        Mode::Acces(v) => texte(a, &fille(&e, "vlan"), &v.to_string()),
        Mode::Tronc(vs) => {
            for v in vs {
                cree(a, &entree(&e, "vlans", Predicat::Valeur(v.to_string())));
            }
        }
    }
    if let Some((seuil, periode)) = f.surveillance {
        let s = fille(&e, "surveillance");
        cree(a, &s);
        texte(a, &fille(&s, "seuil"), &seuil.to_string());
        if let Some(p) = periode {
            texte(a, &fille(&s, "periode"), &p.to_string());
        }
    }
    if let Some(c) = f.cout {
        texte(
            a,
            &e.joindre(Etape::simple(Some("t-aug"), "cout")),
            &c.to_string(),
        );
    }
}

fn construire(m: &Modele) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    let r = racine();
    if let Some(h) = &m.hote {
        texte(&mut a, &fille(&r, "nom-hote"), h);
    }
    if let Some(b) = m.actif {
        texte(
            &mut a,
            &fille(&r, "actif"),
            if b { "true" } else { "false" },
        );
    }
    for f in &m.ifaces {
        ecrire_iface(&mut a, f);
    }
    for v in &m.voisins {
        let e = entree(
            &r,
            "voisin",
            Predicat::Cles(vec![
                ("adresse".to_owned(), v.adresse.clone()),
                ("vrf".to_owned(), v.vrf.clone()),
            ]),
        );
        cree(&mut a, &e);
        if let Some(p) = v.poids {
            texte(&mut a, &fille(&e, "poids"), &p.to_string());
        }
    }
    for g in &m.regles {
        let e = entree(&r, "regle", cle1("seq", &g.seq.to_string()));
        cree(&mut a, &e);
        if let Some(b) = g.action {
            texte(
                &mut a,
                &fille(&e, "action"),
                if b { "accepter" } else { "refuser" },
            );
        }
        if let Some(c) = &g.commentaire {
            texte(&mut a, &fille(&e, "commentaire"), c);
        }
    }
    for p in &m.ports {
        let e = entree(&r, "port", cle1("id", &p.id.to_string()));
        cree(&mut a, &e);
        if let Some(x) = &p.principal {
            texte(&mut a, &fille(&e, "principal"), x);
        }
    }
    for s in &m.serveurs {
        cree(&mut a, &entree(&r, "serveurs", Predicat::Valeur(s.clone())));
    }
    for v in &m.libres {
        cree(
            &mut a,
            &entree(&r, "ports-libres", Predicat::Valeur(v.to_string())),
        );
    }
    a
}

/// Rejoue chaque nœud de `a` (ordre préfixe) dans un arbre neuf.
fn rejouer(a: &ArbreDonnees) -> ArbreDonnees {
    let mut b = ArbreDonnees::nouveau(Arc::clone(a.schema()));
    for (chemin, v) in a.parcourir() {
        match v.valeur() {
            Some(Valeur::Vide) => {
                reussi(b.creer(&chemin), &chemin.to_string());
            }
            Some(val) => reussi(b.definir_feuille(&chemin, val.clone()), &chemin.to_string()),
            None => {
                if matches!(
                    v.schema().genre(),
                    GenreNoeud::Conteneur { presence: true } | GenreNoeud::Liste
                ) {
                    reussi(b.creer(&chemin), &chemin.to_string());
                }
            }
        }
    }
    b
}

fn contenu(a: &ArbreDonnees) -> Vec<(String, Option<String>)> {
    a.parcourir()
        .map(|(c, v)| (c.to_string(), v.valeur().map(Valeur::canonique)))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn v15_prop_canonique_idempotente(
        chemin in prop::sample::select(FEUILLES),
        t in texte_lexical(),
    ) {
        let c = ctx();
        let n = reussi(c.noeud(chemin), chemin);
        if let Ok(v) = Valeur::depuis_lexical(n, &t) {
            let canon = v.canonique();
            let relu = Valeur::depuis_lexical(n, &canon);
            prop_assert_eq!(relu.as_ref(), Ok(&v), "relecture de {:?} ({})", canon, chemin);
            prop_assert_eq!(v.canonique(), canon);
        }
    }

    // exigence: RFC7950-9.2.4-MUST-4
    #[test]
    fn v16_prop_entiers(i in entier_tire()) {
        let c = ctx();
        for (chemin, min, max) in ENTIERS {
            let n = reussi(c.noeud(chemin), chemin);
            let lu = Valeur::depuis_lexical(n, &i.to_string());
            if (*min..=*max).contains(&i) {
                match lu {
                    Ok(v) => prop_assert_eq!(v.canonique(), i.to_string()),
                    Err(e) => prop_assert!(false, "{} refusé pour {} : {:?}", i, chemin, e),
                }
            } else {
                prop_assert!(lu.is_err(), "{} accepté pour {}", i, chemin);
            }
        }
    }

    // exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2
    #[test]
    fn p09_prop_aller_retour(p in chemin_avec(valeur_cle_quelconque())) {
        let t = p.to_string();
        prop_assert_eq!(CheminDonnees::analyser(&t), Ok(p.clone()), "texte {}", t);
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn p10_prop_ordre_total(
        a in chemin_avec("[ab]{0,2}".boxed()),
        b in chemin_avec("[ab]{0,2}".boxed()),
        c in chemin_avec("[ab]{0,2}".boxed()),
    ) {
        if a <= b && b <= c {
            prop_assert!(a <= c);
        }
        if a <= b && b <= a {
            prop_assert_eq!(&a, &b);
        }
        prop_assert!(a <= b || b <= a);
        prop_assert_eq!(a.cmp(&b) == Ordering::Equal, a == b);
        prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        // L'ordre ne change pas après un aller-retour par le texte.
        let a2 = CheminDonnees::analyser(&a.to_string());
        let b2 = CheminDonnees::analyser(&b.to_string());
        match (a2, b2) {
            (Ok(a2), Ok(b2)) => prop_assert_eq!(a2.cmp(&b2), a.cmp(&b)),
            (x, y) => prop_assert!(false, "analyse impossible : {:?} {:?}", x, y),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn a27_prop_reconstruction(m in modele()) {
        let a = construire(&m);
        let b = rejouer(&a);
        prop_assert_eq!(b.taille(), a.taille());
        prop_assert_eq!(contenu(&b), contenu(&a));
        prop_assert!(b == a);
        prop_assert_eq!(a.parcourir().count(), a.taille());
    }

    // exigence: RFC7950-7.8.5-MUST-1
    #[test]
    fn a28_prop_insertion_systeme_indifferente(
        (m, ordre) in modele().prop_flat_map(|m| {
            let ifaces = m.ifaces.clone();
            (Just(m), Just(ifaces).prop_shuffle())
        })
    ) {
        let a = construire(&m);
        let melange = Modele { ifaces: ordre, ..m.clone() };
        let b = construire(&melange);
        prop_assert!(a == b);
        prop_assert_eq!(contenu(&a), contenu(&b));
        // Listes `ordered-by user` : un autre ordre donne un autre arbre.
        if m.regles.len() >= 2 {
            let mut regles = m.regles.clone();
            regles.reverse();
            let c = construire(&Modele { regles, ..m.clone() });
            prop_assert!(a != c);
        }
    }

    // exigence: RFC7950-8.1-MUST-8
    #[test]
    fn a29_prop_choix(ops in prop::collection::vec((any::<bool>(), any::<u16>()), 1..12)) {
        let mut a = ArbreDonnees::nouveau(ctx());
        let e = p_iface("a");
        let vlan = fille(&e, "vlan");
        for (cas_acces, v) in &ops {
            if *cas_acces {
                texte(&mut a, &vlan, &v.to_string());
            } else {
                cree(&mut a, &entree(&e, "vlans", Predicat::Valeur(v.to_string())));
            }
        }
        let (dernier_acces, dernier) = ops[ops.len() - 1];
        let entree_a = a.obtenir(&e);
        prop_assert!(entree_a.is_some());
        let presentes: Vec<Valeur> = entree_a
            .map(|v| {
                v.enfants()
                    .iter()
                    .filter(|x| x.nom() == "vlans")
                    .filter_map(|x| x.valeur().cloned())
                    .collect()
            })
            .unwrap_or_default();
        if dernier_acces {
            prop_assert_eq!(
                a.obtenir(&vlan).and_then(|v| v.valeur().cloned()),
                Some(Valeur::Uint16(dernier))
            );
            prop_assert!(presentes.is_empty());
        } else {
            prop_assert!(a.obtenir(&vlan).is_none());
            let depuis_dernier_acces = ops
                .iter()
                .rev()
                .take_while(|(acces, _)| !*acces)
                .map(|(_, v)| *v)
                .collect::<BTreeSet<u16>>();
            let attendu: Vec<Valeur> = depuis_dernier_acces
                .into_iter()
                .map(Valeur::Uint16)
                .collect();
            prop_assert_eq!(presentes, attendu);
        }
    }
}
