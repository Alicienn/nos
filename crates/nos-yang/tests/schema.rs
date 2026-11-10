//! Tests d'acceptation verrouillés (WP110T) : interrogation du schéma et des types.
//!
//! Contexte commun : `ex-reseau`, `ex-augment` et `ex-option` (avec `chiffrement`), compilés
//! depuis les modules inventés de `tests/fixtures/contexte/`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use nos_yang::contexte::{ConstructeurContexte, ContexteYang, Identite};
use nos_yang::erreurs::ErreurYang;
use nos_yang::schema::{Borne, GenreNoeud, GenreType, Motif, NoeudSchema, Plage, ValeurCanonique};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contexte")
}

fn construire() -> ContexteYang {
    let r = ConstructeurContexte::nouveau()
        .chemin_recherche(&fixtures())
        .charger_module("ex-reseau", None)
        .and_then(|c| c.charger_module("ex-augment", None))
        .and_then(|c| c.charger_module("ex-option", None))
        .map(|c| c.activer_fonctionnalites("ex-option", &["chiffrement"]))
        .and_then(|c| c.compiler());
    match r {
        Ok(c) => c,
        Err(e) => panic!("compilation du contexte commun impossible : {e}"),
    }
}

fn ctx() -> &'static ContexteYang {
    static CTX: OnceLock<ContexteYang> = OnceLock::new();
    CTX.get_or_init(construire)
}

fn n(chemin: &str) -> NoeudSchema<'static> {
    match ctx().noeud(chemin) {
        Ok(x) => x,
        Err(e) => panic!("nœud {chemin} introuvable : {e}"),
    }
}

fn iface(nom: &str) -> NoeudSchema<'static> {
    n(&format!("/ex-reseau:reseau/interface/{nom}"))
}

fn res(nom: &str) -> NoeudSchema<'static> {
    n(&format!("/ex-reseau:reseau/{nom}"))
}

fn enfant_nomme<'c>(parent: NoeudSchema<'c>, nom: &str) -> NoeudSchema<'c> {
    match parent.enfants().into_iter().find(|e| e.nom() == nom) {
        Some(e) => e,
        None => panic!("enfant {nom} absent de {}", parent.nom()),
    }
}

fn noms(v: &[NoeudSchema<'_>]) -> Vec<String> {
    v.iter().map(|x| x.nom().to_owned()).collect()
}

fn type_de(x: NoeudSchema<'static>) -> nos_yang::schema::TypeFeuille<'static> {
    match x.type_feuille() {
        Some(t) => t,
        None => panic!("{} n'a pas de type", x.nom()),
    }
}

fn canon(x: NoeudSchema<'static>, texte: &str) -> ValeurCanonique {
    match x.canoniser(texte) {
        Ok(v) => v,
        Err(e) => panic!("« {texte} » refusé pour {} : {e}", x.nom()),
    }
}

fn accepte(x: NoeudSchema<'static>, texte: &str, attendu: &str) {
    assert_eq!(
        canon(x, texte).texte,
        attendu,
        "valeur {texte:?} pour {}",
        x.nom()
    );
}

fn refuse(x: NoeudSchema<'static>, texte: &str) {
    match x.canoniser(texte) {
        Err(ErreurYang::ValeurInvalide {
            chemin,
            valeur,
            raison,
        }) => {
            assert_eq!(chemin, x.chemin_schema());
            assert_eq!(valeur, texte);
            assert!(!raison.is_empty());
        }
        autre => panic!(
            "ValeurInvalide attendue pour {texte:?} sur {}, reçu {autre:?}",
            x.nom()
        ),
    }
}

fn parcourir(x: NoeudSchema<'static>, v: &mut Vec<NoeudSchema<'static>>) {
    v.push(x);
    for e in x.enfants() {
        parcourir(e, v);
    }
}

fn tous() -> Vec<NoeudSchema<'static>> {
    let mut v = Vec::new();
    for r in ctx().racines() {
        parcourir(r, &mut v);
    }
    parcourir(n("/ex-reseau:redemarrer"), &mut v);
    parcourir(n("/ex-reseau:alerte"), &mut v);
    v
}

// exigence: BRIEF-TEST-3
#[test]
fn s01_noeud_par_chemin() {
    let mtu = n("/ex-reseau:reseau/interface/mtu");
    assert_eq!(mtu.nom(), "mtu");
    assert_eq!(mtu.module(), "ex-reseau");
    assert_eq!(mtu.espace_de_noms(), "urn:exemple:reseau");
    assert_eq!(mtu.genre(), GenreNoeud::Feuille);
    assert!(mtu.est_config());
    assert_eq!(mtu.chemin_schema(), "/ex-reseau:reseau/interface/mtu");
    assert_eq!(mtu.parent(), Some(n("/ex-reseau:reseau/interface")));
    assert_eq!(n("/ex-reseau:reseau").parent(), None);
    // Un préfixe redondant est toléré en entrée.
    assert_eq!(
        n("/ex-reseau:reseau/ex-reseau:interface/ex-reseau:mtu"),
        mtu
    );
    assert_eq!(n("/ex-reseau:reseau/interface/mtu"), mtu);
}

// exigence: BRIEF-TEST-3
#[test]
fn s02_chemin_invalide() {
    for mauvais in [
        "reseau/interface",
        "/reseau",
        "",
        "/",
        "//",
        "/ex-reseau:reseau/",
        "/ex-reseau:reseau//interface",
        "/ex-reseau:reseau/interface[nom='a']",
        "/ex-reseau:reseau/*",
        "/ex-reseau:reseau/..",
        "/ex-reseau:reseau/.",
        "/ex-reseau:reseau/ interface",
        "/ex-reseau:1reseau",
    ] {
        match ctx().noeud(mauvais) {
            Err(ErreurYang::CheminSchemaInvalide { chemin, raison }) => {
                assert_eq!(chemin, mauvais);
                assert!(!raison.is_empty());
            }
            autre => panic!("CheminSchemaInvalide attendue pour {mauvais:?}, reçu {autre:?}"),
        }
    }
    for absent in [
        "/ex-reseau:reseau/absent",
        "/inconnu:reseau",
        "/ex-reseau:absent",
        "/ex-reseau:reseau/interface/mode/vlan",
        "/ex-reseau:reseau/interface/acces",
    ] {
        assert_eq!(
            ctx().noeud(absent).unwrap_err(),
            ErreurYang::NoeudIntrouvable {
                chemin: absent.to_owned()
            }
        );
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn s03_prefixe_requis_apres_changement_de_module() {
    let sans = "/ex-reseau:reseau/interface/cout";
    assert_eq!(
        ctx().noeud(sans).unwrap_err(),
        ErreurYang::NoeudIntrouvable {
            chemin: sans.to_owned()
        }
    );
    let cout = n("/ex-reseau:reseau/interface/ex-augment:cout");
    assert_eq!(cout.module(), "ex-augment");
    assert_eq!(
        cout.chemin_schema(),
        "/ex-reseau:reseau/interface/ex-augment:cout"
    );
    let interface = n("/ex-reseau:reseau/interface");
    assert_eq!(interface.enfant(Some("ex-augment"), "cout"), Some(cout));
    assert_eq!(interface.enfant(None, "cout"), None);
    assert_eq!(interface.enfant(None, "mtu"), Some(iface("mtu")));
    assert_eq!(
        interface.enfant(Some("ex-reseau"), "mtu"),
        Some(iface("mtu"))
    );
    assert_eq!(interface.enfant(Some("ex-augment"), "mtu"), None);
    assert_eq!(interface.enfant(None, "absent"), None);
    // Les choix ne sont jamais rendus, leurs enfants de données oui.
    assert_eq!(interface.enfant(None, "mode"), None);
    assert_eq!(interface.enfant(None, "vlan"), Some(iface("vlan")));
}

// exigence: BRIEF-TEST-3
#[test]
fn s04_genres() {
    use GenreNoeud::*;
    assert_eq!(
        n("/ex-reseau:reseau").genre(),
        Conteneur { presence: false }
    );
    assert_eq!(res("surveillance").genre(), Conteneur { presence: true });
    assert_eq!(res("interface").genre(), Liste);
    assert_eq!(res("groupes").genre(), ListeFeuilles);
    let mode = enfant_nomme(res("interface"), "mode");
    assert_eq!(mode.genre(), Choix);
    assert_eq!(enfant_nomme(mode, "acces").genre(), Cas);
    assert_eq!(enfant_nomme(mode, "tronc").genre(), Cas);
    assert_eq!(n("/ex-reseau:redemarrer").genre(), Rpc);
    assert_eq!(n("/ex-reseau:redemarrer/input").genre(), Entree);
    assert_eq!(n("/ex-reseau:redemarrer/output").genre(), Sortie);
    assert_eq!(n("/ex-reseau:redemarrer/input").nom(), "input");
    assert_eq!(n("/ex-reseau:alerte").genre(), Notification);
    assert_eq!(iface("reinitialiser").genre(), Action);
    assert_eq!(res("extra").genre(), Anydata);
    let media = enfant_nomme(n("/ex-reseau:reseau"), "media");
    assert_eq!(media.parent(), Some(n("/ex-reseau:reseau")));
    assert_eq!(iface("nom").genre(), Feuille);
    assert_eq!(iface("vlans").genre(), ListeFeuilles);
    assert_eq!(
        n("/ex-reseau:journal").genre(),
        Conteneur { presence: false }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn s05_config_heritee() {
    assert!(!res("etat").est_config());
    assert!(!n("/ex-reseau:reseau/etat/compteur").est_config());
    assert!(n("/ex-reseau:reseau").est_config());
    assert!(res("interface").est_config());
    assert!(iface("nom").est_config());
    let mode = enfant_nomme(res("interface"), "mode");
    assert!(mode.est_config());
    assert!(enfant_nomme(mode, "acces").est_config());
    for rpc in [
        "/ex-reseau:redemarrer",
        "/ex-reseau:redemarrer/input",
        "/ex-reseau:redemarrer/output",
        "/ex-reseau:alerte",
    ] {
        assert!(!n(rpc).est_config(), "{rpc}");
    }
    assert!(!iface("reinitialiser").est_config());
}

// exigence: RFC7950-7.8.2-MUST-1, RFC7950-7.8.2-MUST-3
#[test]
fn s06_cles_dans_l_ordre_de_key() {
    let voisin = res("voisin");
    assert_eq!(noms(&voisin.cles()), ["adresse", "vrf"]);
    // Les feuilles sont définies dans l'ordre inverse.
    let enfants = noms(&voisin.enfants());
    assert_eq!(enfants, ["vrf", "adresse"]);
    assert_eq!(noms(&res("interface").cles()), ["nom"]);
    assert_eq!(noms(&res("regle").cles()), ["seq"]);
    assert!(n("/ex-reseau:reseau/voisin/adresse").est_cle());
    assert!(n("/ex-reseau:reseau/voisin/vrf").est_cle());
    assert!(iface("nom").est_cle());
    assert!(!iface("mtu").est_cle());
    assert!(!res("voisin").est_cle());
    assert!(iface("mtu").cles().is_empty());
    assert!(n("/ex-reseau:reseau").cles().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn s07_ordre_utilisateur() {
    assert!(res("regle").ordonne_par_utilisateur());
    assert!(res("groupes").ordonne_par_utilisateur());
    assert!(res("serveurs").ordonne_par_utilisateur());
    assert!(!res("interface").ordonne_par_utilisateur());
    assert!(!iface("vlans").ordonne_par_utilisateur());
    assert!(!res("voisin").ordonne_par_utilisateur());
    assert!(!iface("mtu").ordonne_par_utilisateur());
    assert!(!n("/ex-reseau:reseau").ordonne_par_utilisateur());
}

// exigence: BRIEF-TEST-3
#[test]
fn s08_enfants_ordre_du_schema() {
    let interface = n("/ex-reseau:reseau/interface");
    let donnees = interface.enfants_donnees();
    let du_fichier: Vec<String> = donnees
        .iter()
        .filter(|e| e.module() == "ex-reseau")
        .map(|e| e.nom().to_owned())
        .collect();
    // Les actions viennent après les nœuds de données du même groupe.
    assert_eq!(
        du_fichier,
        [
            "nom",
            "description",
            "etat",
            "mtu",
            "genre",
            "vitesse",
            "drapeaux",
            "boucle-locale",
            "poids",
            "principale",
            "id-local",
            "cle-publique",
            "role",
            "vlan",
            "vlans",
            "reinitialiser",
        ]
    );
    // L'enfant ajouté par un autre module vient après ceux du module du parent.
    let tous_noms = noms(&donnees);
    assert_eq!(tous_noms.last().map(String::as_str), Some("cout"));
    assert_eq!(tous_noms.len(), du_fichier.len() + 1);
    // Enfants de reseau, dans l'ordre du fichier.
    assert_eq!(
        noms(&n("/ex-reseau:reseau").enfants_donnees()),
        [
            "interface",
            "groupes",
            "serveurs",
            "surveillance",
            "paires",
            "longueur-onde",
            "regle",
            "voisin",
            "options",
            "repere",
            "actif",
            "decalage",
            "etat",
            "extra",
            "trace",
        ]
    );
    // `trace` vient d'un augment du sous-module (même module) : après les nœuds du texte principal.
    assert_eq!(n("/ex-reseau:reseau/trace").module(), "ex-reseau");
    // Une feuille n'a pas d'enfants ; rpc : input puis output.
    assert!(iface("mtu").enfants().is_empty());
    assert_eq!(
        noms(&n("/ex-reseau:redemarrer").enfants()),
        ["input", "output"]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn s09_choix_transparents() {
    let interface = n("/ex-reseau:reseau/interface");
    let donnees = noms(&interface.enfants_donnees());
    assert!(donnees.contains(&"vlan".to_owned()));
    assert!(donnees.contains(&"vlans".to_owned()));
    for cache in ["mode", "acces", "tronc"] {
        assert!(!donnees.contains(&cache.to_owned()), "{cache} visible");
    }
    let enfants = noms(&interface.enfants());
    assert!(enfants.contains(&"mode".to_owned()));
    assert!(!enfants.contains(&"vlan".to_owned()));
    let mode = enfant_nomme(interface, "mode");
    let acces = enfant_nomme(mode, "acces");
    assert_eq!(noms(&mode.enfants()), ["acces", "tronc"]);
    let vlan = iface("vlan");
    assert_eq!(vlan.choix_parent(), Some((mode, acces)));
    assert_eq!(acces.choix_parent(), Some((mode, acces)));
    assert_eq!(iface("mtu").choix_parent(), None);
    assert_eq!(vlan.parent(), Some(acces));
    assert_eq!(vlan.parent_donnees(), Some(interface));
    assert_eq!(acces.parent(), Some(mode));
    assert_eq!(acces.parent_donnees(), Some(interface));
    assert_eq!(mode.parent(), Some(interface));
    assert_eq!(mode.chemin_schema(), "/ex-reseau:reseau/interface");
    assert_eq!(acces.chemin_schema(), "/ex-reseau:reseau/interface");
    let tronc = enfant_nomme(mode, "tronc");
    assert_eq!(iface("vlans").choix_parent(), Some((mode, tronc)));
}

// exigence: BRIEF-TEST-3
#[test]
fn s10_aller_retour_chemins() {
    let tous = tous();
    assert_eq!(tous.len(), 59, "nombre de nœuds du parcours complet");
    let chemins: BTreeSet<String> = tous.iter().map(|x| x.chemin_schema()).collect();
    for attendu in [
        "/ex-reseau:reseau/interface/mtu",
        "/ex-reseau:reseau/interface/ex-augment:cout",
        "/ex-reseau:journal/niveau",
        "/ex-option:securite/cle",
        "/ex-reseau:redemarrer/output/statut",
        "/ex-reseau:alerte/message",
        "/ex-reseau:reseau/etat/compteur",
    ] {
        assert!(chemins.contains(attendu), "{attendu} non atteint");
    }
    // Le rang suit le parcours en profondeur, préfixe, des modules implémentés (modules triés,
    // données puis rpc puis notifications) : il vaut l'indice dans ce parcours.
    for (i, x) in tous.iter().enumerate() {
        assert_eq!(x.id().rang() as usize, i, "{}", x.chemin_schema());
    }
    let mut vus = BTreeSet::new();
    for x in &tous {
        if matches!(x.genre(), GenreNoeud::Choix | GenreNoeud::Cas) {
            continue;
        }
        let relu = ctx().noeud(&x.chemin_schema());
        assert_eq!(relu.map(|r| r.id()), Ok(x.id()), "{}", x.chemin_schema());
        assert!(
            vus.insert(x.id()),
            "identifiant en double pour {}",
            x.chemin_schema()
        );
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn s11_identifiants() {
    for x in tous() {
        assert_eq!(ctx().noeud_par_id(x.id()), Some(x), "{}", x.chemin_schema());
    }
    // Même jeu de modules (même empreinte) compilé à part : un identifiant y désigne le même nœud.
    let autre = construire();
    assert_eq!(autre.empreinte(), ctx().empreinte());
    for x in tous() {
        let relu = autre.noeud_par_id(x.id());
        assert_eq!(
            relu.map(|r| r.chemin_schema()),
            Some(x.chemin_schema()),
            "{}",
            x.chemin_schema()
        );
    }
    // Contexte d'une autre empreinte, plus petit : les identifiants hors de son étendue sont refusés.
    let petit = ConstructeurContexte::nouveau()
        .ajouter_fichier(&fixtures().join("ex-yin@2024-03-01.yang"))
        .and_then(|c| c.compiler());
    let petit = match petit {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    assert_ne!(petit.empreinte(), ctx().empreinte());
    let acceptes = tous()
        .iter()
        .filter(|x| petit.noeud_par_id(x.id()).is_some())
        .count();
    assert!(acceptes <= 3, "{acceptes} identifiants étrangers acceptés");
    assert!(acceptes < tous().len());
}

// exigence: RFC7950-9.2.4-MUST-1, RFC7950-9.2.4-MUST-2
#[test]
fn s12_entiers() {
    let mtu = type_de(iface("mtu"));
    assert_eq!(mtu.genre(), GenreType::Uint16);
    assert_eq!(mtu.plages(), [Plage::entiers(68, 9216)]);
    assert_eq!(mtu.nom_typedef(), None);
    let compteur = type_de(n("/ex-reseau:reseau/etat/compteur"));
    assert_eq!(compteur.genre(), GenreType::Uint64);
    assert!(compteur.plages().is_empty());
    assert_eq!(type_de(res("decalage")).genre(), GenreType::Int8);
    assert!(type_de(res("decalage")).plages().is_empty());
    assert_eq!(type_de(res("actif")).genre(), GenreType::Booleen);
    assert_eq!(type_de(iface("vlan")).genre(), GenreType::Uint16);
    assert!(res("interface").type_feuille().is_none());
}

// exigence: RFC7950-9.3.4-MUST-1
#[test]
fn s13_decimal64() {
    let poids = type_de(iface("poids"));
    assert_eq!(poids.genre(), GenreType::Decimal64 { chiffres: 2 });
    assert_eq!(
        poids.plages(),
        [Plage {
            min: Borne::Decimal {
                mantisse: 0,
                chiffres: 2
            },
            max: Borne::Decimal {
                mantisse: 1_000_000,
                chiffres: 2
            },
        }]
    );
    assert_eq!(poids.nom_typedef().as_deref(), Some("ex-types:debit"));
}

// exigence: RFC7950-9.4.4-MUST-2, RFC7950-9.4.4-MUST-3
#[test]
fn s14_chaine() {
    let nom = type_de(iface("nom"));
    assert_eq!(nom.genre(), GenreType::Chaine);
    assert_eq!(nom.longueurs(), [Plage::entiers(1, 64)]);
    assert_eq!(
        nom.motifs(),
        [Motif {
            expression: "[a-zA-Z][a-zA-Z0-9_-]*".to_owned(),
            inverse: false
        }]
    );
    assert_eq!(nom.nom_typedef().as_deref(), Some("ex-types:nom-court"));
    let description = type_de(iface("description"));
    assert_eq!(description.longueurs(), [Plage::entiers(0, 80)]);
    assert!(description.motifs().is_empty());
    assert_eq!(description.nom_typedef(), None);
    assert!(type_de(iface("mtu")).longueurs().is_empty());
}

// exigence: RFC7950-9.6.4.2-MUST-1, RFC7950-9.6.4.2-MUST-2
#[test]
fn s15_enumeration() {
    let etat = type_de(iface("etat"));
    assert_eq!(etat.genre(), GenreType::Enumeration);
    assert_eq!(
        etat.enumerations(),
        [("active".to_owned(), 1), ("inactive".to_owned(), 2)]
    );
    assert_eq!(etat.nom_typedef().as_deref(), Some("ex-types:etat-admin"));
    let action = type_de(n("/ex-reseau:reseau/regle/action"));
    assert_eq!(
        action.enumerations(),
        [
            ("permettre".to_owned(), 0),
            ("refuser".to_owned(), 1),
            ("journaliser".to_owned(), 2)
        ]
    );
    assert!(type_de(iface("mtu")).enumerations().is_empty());
}

// exigence: RFC7950-9.7.4.2-MUST-1, RFC7950-9.7.4.2-MUST-2
#[test]
fn s16_bits() {
    let drapeaux = type_de(iface("drapeaux"));
    assert_eq!(drapeaux.genre(), GenreType::Bits);
    assert_eq!(
        drapeaux.bits(),
        [
            ("a".to_owned(), 0),
            ("b".to_owned(), 1),
            ("c".to_owned(), 5)
        ]
    );
    // Bits déclarés dans un autre ordre que leurs positions : triés par position.
    assert_eq!(
        type_de(res("options")).bits(),
        [
            ("zeta".to_owned(), 0),
            ("mu".to_owned(), 2),
            ("alpha".to_owned(), 3)
        ]
    );
}

// exigence: RFC7950-9.12-MUST-1
#[test]
fn s17_union() {
    let vitesse = type_de(iface("vitesse"));
    assert_eq!(vitesse.genre(), GenreType::Union);
    let genres: Vec<GenreType> = vitesse.membres_union().iter().map(|m| m.genre()).collect();
    assert_eq!(genres, [GenreType::Uint32, GenreType::Enumeration]);
    assert_eq!(
        vitesse.membres_union()[1].enumerations(),
        [("auto".to_owned(), 0)]
    );
    let repere = type_de(res("repere")).membres_union();
    assert_eq!(repere.len(), 2);
    assert_eq!(repere[0].genre(), GenreType::Uint8);
    assert_eq!(repere[0].plages(), [Plage::entiers(0, 9)]);
    assert_eq!(repere[1].genre(), GenreType::Chaine);
    assert!(type_de(iface("mtu")).membres_union().is_empty());
}

// exigence: RFC7950-9.9.2-MUST-1, RFC7950-9.9.2-MUST-2
#[test]
fn s18_leafref() {
    let principale = type_de(iface("principale"));
    assert_eq!(principale.genre(), GenreType::Leafref);
    assert_eq!(
        principale.chemin_leafref().as_deref(),
        Some("../../interface/nom")
    );
    let cible = principale.cible_leafref().expect("cible");
    assert_eq!(cible, iface("nom"));
    assert_eq!(cible.chemin_schema(), "/ex-reseau:reseau/interface/nom");
    assert!(principale.exige_instance());
    let mtu = type_de(iface("mtu"));
    assert_eq!(mtu.chemin_leafref(), None);
    assert_eq!(mtu.cible_leafref(), None);
    assert!(!mtu.exige_instance());
}

// exigence: RFC7950-7.18.2-MUST-1, RFC7950-9.10.2-MUST-1, RFC7950-9.10.2-MUST-2
#[test]
fn s19_identityref() {
    let genre = type_de(iface("genre"));
    assert_eq!(genre.genre(), GenreType::Identityref);
    let base = Identite::nouvelle("ex-types", "type-interface");
    assert_eq!(genre.bases_identityref(), std::slice::from_ref(&base));
    assert_eq!(
        ctx().identites_derivees(&base),
        [
            Identite::nouvelle("ex-types", "boucle"),
            Identite::nouvelle("ex-types", "ethernet"),
            Identite::nouvelle("ex-types", "ethernet-rapide"),
        ]
    );
    assert_eq!(
        ctx().identites_derivees(&Identite::nouvelle("ex-types", "ethernet")),
        [Identite::nouvelle("ex-types", "ethernet-rapide")]
    );
    assert!(
        ctx()
            .identites_derivees(&Identite::nouvelle("ex-types", "ethernet-rapide"))
            .is_empty()
    );
    assert!(
        ctx()
            .identites_derivees(&Identite::nouvelle("ex-types", "inconnue"))
            .is_empty()
    );
    assert_eq!(
        ctx().identite("ex-types", "ethernet"),
        Some(Identite::nouvelle("ex-types", "ethernet"))
    );
    assert_eq!(ctx().identite("ex-types", "absente"), None);
    assert_eq!(ctx().identite("absent", "ethernet"), None);
    assert_eq!(base.to_string(), "ex-types:type-interface");
    assert!(type_de(iface("mtu")).bases_identityref().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn s20_vide_binaire_instance() {
    assert_eq!(type_de(iface("boucle-locale")).genre(), GenreType::Vide);
    assert_eq!(type_de(iface("cle-publique")).genre(), GenreType::Binaire);
    assert_eq!(
        type_de(iface("id-local")).genre(),
        GenreType::InstanceIdentifier
    );
    assert!(type_de(iface("id-local")).exige_instance());
}

// exigence: RFC7950-7.3.4-MUST-1, RFC7950-7.6.1-MUST-3, RFC7950-7.7.2-MUST-3
#[test]
fn s21_defauts_effectifs() {
    assert_eq!(iface("mtu").defauts(), ["1500"]);
    // Défaut seulement dans le typedef.
    assert_eq!(iface("etat").defauts(), ["active"]);
    // Feuille obligatoire : le défaut du typedef n'est pas donné.
    assert!(n("/ex-reseau:reseau/surveillance/etat-requis").obligatoire());
    assert_eq!(
        n("/ex-reseau:reseau/surveillance/etat-requis").defauts(),
        Vec::<String>::new()
    );
    assert_eq!(
        n("/ex-reseau:reseau/regle/action").defauts(),
        Vec::<String>::new()
    );
    // Plusieurs défauts : ordre des énoncés (pas l'ordre alphabétique).
    assert_eq!(res("serveurs").defauts(), ["198.51.100.9", "198.51.100.1"]);
    assert_eq!(iface("description").defauts(), Vec::<String>::new());
    assert_eq!(iface("vlan").defauts(), ["1"]);
    assert_eq!(iface("vlans").defauts(), Vec::<String>::new());
    assert_eq!(iface("poids").defauts(), Vec::<String>::new());
    assert_eq!(res("interface").defauts(), Vec::<String>::new());
    assert_eq!(
        enfant_nomme(res("interface"), "mode").defauts(),
        Vec::<String>::new()
    );
}

// exigence: RFC7950-7.9.3-MUST-1, RFC7950-7.9.3-MUST-2, RFC7950-7.9.4-MUST-1
#[test]
fn s22_choix() {
    let mode = enfant_nomme(res("interface"), "mode");
    let acces = enfant_nomme(mode, "acces");
    assert_eq!(mode.cas_par_defaut(), Some(acces));
    assert_eq!(mode.cas_par_defaut().map(|c| c.nom()), Some("acces"));
    let media = enfant_nomme(n("/ex-reseau:reseau"), "media");
    assert_eq!(media.genre(), GenreNoeud::Choix);
    assert!(media.obligatoire());
    assert_eq!(media.cas_par_defaut(), None);
    assert!(!mode.obligatoire());
    assert_eq!(noms(&media.enfants()), ["cuivre", "fibre"]);
    assert_eq!(iface("mtu").cas_par_defaut(), None);
}

// exigence: RFC7950-7.6.5-MUST-3, RFC7950-7.7.5-MUST-1, BRIEF-TEST-3
#[test]
fn s23_obligatoire_min_max() {
    assert!(n("/ex-reseau:reseau/regle/action").obligatoire());
    assert!(n("/ex-reseau:reseau/surveillance/seuil").obligatoire());
    assert!(!iface("mtu").obligatoire());
    assert!(!res("surveillance").obligatoire());
    assert_eq!(res("groupes").max_elements(), Some(8));
    assert_eq!(res("groupes").min_elements(), 0);
    assert_eq!(iface("vlans").max_elements(), None);
    assert_eq!(iface("vlans").min_elements(), 0);
    assert_eq!(res("voisin").min_elements(), 1);
    assert_eq!(res("voisin").max_elements(), None);
    assert_eq!(iface("mtu").min_elements(), 0);
    assert_eq!(iface("mtu").max_elements(), None);
}

// exigence: RFC7950-9.1-MUST-2, RFC7950-9.3.2-MUST-1
#[test]
fn s24_canoniser_entiers_decimaux_booleens() {
    let mtu = iface("mtu");
    let v = canon(mtu, "+1500");
    assert_eq!(
        v,
        ValeurCanonique {
            texte: "1500".to_owned(),
            genre: GenreType::Uint16,
            membre_union: None
        }
    );
    accepte(mtu, "0068", "68");
    accepte(mtu, "9216", "9216");
    accepte(mtu, "68", "68");
    for mauvais in [
        "9217", "67", "0x10", "", "-1", " 1500", "1500 ", "1_5", "1.5", "abc", "70000",
    ] {
        refuse(mtu, mauvais);
    }
    let poids = iface("poids");
    let v = canon(poids, "1.50");
    assert_eq!(v.texte, "1.5");
    assert_eq!(v.genre, GenreType::Decimal64 { chiffres: 2 });
    accepte(poids, "7", "7.0");
    accepte(poids, "0", "0.0");
    accepte(poids, "-0.0", "0.0");
    accepte(poids, "+7.25", "7.25");
    accepte(poids, "10000", "10000.0");
    accepte(poids, "007.100", "7.1");
    accepte(poids, "007.50", "7.5");
    accepte(poids, "1.500", "1.5");
    accepte(poids, "1.20", "1.2");
    accepte(poids, "12.340", "12.34");
    accepte(poids, "-0", "0.0");
    accepte(poids, "+1.5", "1.5");
    accepte(poids, "00.5", "0.5");
    for mauvais in [
        "1.234", "10000.01", "-1", ".5", "5.", "1,5", "", "abc", "1e3", "NaN", " 1.5", "1.2345",
    ] {
        refuse(poids, mauvais);
    }
    let decalage = res("decalage");
    accepte(decalage, "-128", "-128");
    accepte(decalage, "127", "127");
    accepte(decalage, "-0", "0");
    accepte(decalage, "+5", "5");
    refuse(decalage, "128");
    refuse(decalage, "-129");
    let compteur = n("/ex-reseau:reseau/etat/compteur");
    accepte(compteur, "18446744073709551615", "18446744073709551615");
    refuse(compteur, "18446744073709551616");
    refuse(compteur, "-1");
    let actif = res("actif");
    accepte(actif, "true", "true");
    accepte(actif, "false", "false");
    assert_eq!(canon(actif, "true").genre, GenreType::Booleen);
    for mauvais in ["True", "1", "0", "", "oui", " true"] {
        refuse(actif, mauvais);
    }
    // Un nœud qui n'est pas une feuille refuse toute valeur.
    refuse(res("interface"), "x");
}

// exigence: RFC7950-9.4.4-MUST-1
#[test]
fn s25_canoniser_chaines_enum_bits() {
    let description = iface("description");
    let quatre_vingts = "é".repeat(80);
    assert_eq!(quatre_vingts.len(), 160);
    accepte(description, &quatre_vingts, &quatre_vingts);
    refuse(description, &"é".repeat(81));
    accepte(description, "", "");
    refuse(description, "a\0b");
    accepte(description, "  espaces  ", "  espaces  ");
    let nom = iface("nom");
    accepte(nom, "eth_0-a", "eth_0-a");
    accepte(nom, &"a".repeat(64), &"a".repeat(64));
    refuse(nom, &"a".repeat(65));
    refuse(nom, "");
    refuse(nom, "0eth");
    refuse(nom, "eth 0");

    let etat = iface("etat");
    accepte(etat, "active", "active");
    accepte(etat, "inactive", "inactive");
    assert_eq!(canon(etat, "active").genre, GenreType::Enumeration);
    refuse(etat, "Active");
    refuse(etat, "1");
    refuse(etat, "");

    let drapeaux = iface("drapeaux");
    accepte(drapeaux, "c a", "a c");
    accepte(drapeaux, "c b a", "a b c");
    accepte(drapeaux, "a", "a");
    accepte(drapeaux, "", "");
    refuse(drapeaux, "d");
    refuse(drapeaux, "a a");
    refuse(drapeaux, "a d");
    assert_eq!(canon(drapeaux, "b").genre, GenreType::Bits);
    // Tri par position, pas par nom ni dans l'ordre de la valeur.
    accepte(res("options"), "alpha zeta mu", "zeta mu alpha");
    accepte(res("options"), "mu alpha", "mu alpha");
}

// exigence: RFC7950-9.10.3-MUST-1, RFC7950-9.12-MUST-1
#[test]
fn s26_canoniser_union_identityref() {
    let vitesse = iface("vitesse");
    let v = canon(vitesse, "100");
    assert_eq!(v.texte, "100");
    assert_eq!(v.genre, GenreType::Uint32);
    assert_eq!(v.membre_union, Some(0));
    let v = canon(vitesse, "auto");
    assert_eq!(v.texte, "auto");
    assert_eq!(v.genre, GenreType::Enumeration);
    assert_eq!(v.membre_union, Some(1));
    for mauvais in ["-1", "4294967296", "Auto", "", "autre"] {
        refuse(vitesse, mauvais);
    }
    // Union à membres qui se recouvrent : le premier qui accepte gagne.
    let repere = res("repere");
    let v = canon(repere, "007");
    assert_eq!(v.texte, "7");
    assert_eq!(v.genre, GenreType::Uint8);
    assert_eq!(v.membre_union, Some(0));
    let v = canon(repere, "70");
    assert_eq!(v.texte, "70");
    assert_eq!(v.genre, GenreType::Chaine);
    assert_eq!(v.membre_union, Some(1));
    refuse(repere, "");
    refuse(repere, "abcdef");
    assert_eq!(canon(iface("mtu"), "1500").membre_union, None);

    let genre = iface("genre");
    let v = canon(genre, "ex-types:ethernet-rapide");
    assert_eq!(v.texte, "ex-types:ethernet-rapide");
    assert_eq!(v.genre, GenreType::Identityref);
    accepte(genre, "ex-types:ethernet", "ex-types:ethernet");
    accepte(genre, "ex-types:boucle", "ex-types:boucle");
    refuse(genre, "ex-types:type-interface");
    refuse(genre, "ex-inconnu:x");
    refuse(genre, "ex-types:inconnue");
    refuse(genre, "ethernet");
    refuse(genre, "");
}

// exigence: BRIEF-TEST-3
#[test]
fn s27_canoniser_leafref_vide_binaire() {
    let principale = iface("principale");
    let v = canon(principale, "eth0");
    assert_eq!(v.texte, "eth0");
    assert_eq!(v.genre, GenreType::Chaine);
    assert_eq!(v.membre_union, None);
    refuse(principale, "0eth");
    refuse(principale, "");
    refuse(principale, &"a".repeat(65));

    let boucle = iface("boucle-locale");
    let v = canon(boucle, "");
    assert_eq!(v.texte, "");
    assert_eq!(v.genre, GenreType::Vide);
    refuse(boucle, "x");

    let cle = iface("cle-publique");
    let v = canon(cle, "AAEC");
    assert_eq!(v.texte, "AAEC");
    assert_eq!(v.genre, GenreType::Binaire);
    accepte(cle, "AA EC", "AAEC");
    accepte(cle, "AAE=", "AAE=");
    accepte(cle, "", "");
    refuse(cle, "***");
    refuse(cle, "AAE");

    let id_local = iface("id-local");
    let valide = "/ex-reseau:reseau/interface[nom='eth0']/mtu";
    let v = canon(id_local, valide);
    assert_eq!(v.texte, valide);
    assert_eq!(v.genre, GenreType::InstanceIdentifier);
    refuse(id_local, "/ex-reseau:absent");
    refuse(id_local, "pas un chemin");
}

// exigence: BRIEF-TEST-3
#[test]
fn s28_when_et_racines() {
    assert!(iface("role").a_condition_when());
    assert!(!iface("mtu").a_condition_when());
    assert!(!iface("etat").a_condition_when());
    let racines = ctx().racines();
    let chemins: BTreeSet<String> = racines.iter().map(|r| r.chemin_schema()).collect();
    assert_eq!(
        chemins,
        BTreeSet::from([
            "/ex-option:securite".to_owned(),
            "/ex-reseau:journal".to_owned(),
            "/ex-reseau:reseau".to_owned(),
        ])
    );
    assert_eq!(racines.len(), 3);
    // Tri par nom de module.
    assert_eq!(racines[0].module(), "ex-option");
    for r in &racines {
        assert!(r.genre().est_noeud_de_donnees());
        assert!(r.module() != "ex-types");
        assert_eq!(r.parent(), None);
    }
}
