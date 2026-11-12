//! Tests d'acceptation verrouillés (WP310T) : extensions YANG (`ncs:servicepoint` et autres).
//!
//! Les modules de test sont inventés ; ils vivent dans `tests/fixtures/extensions/`. Le seul module
//! appelé `tailf-ncs` est un module minimal écrit pour ces tests (il ne déclare que `servicepoint`).
//! Les règles testées sont celles de la proposition de contrat WP301, section 2.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use nos_yang::erreurs::{ErreurYang, RaisonExtension};
use nos_yang::extensions::{
    DefinitionExtension, EXTENSION_SERVICEPOINT, MODULE_TAILF_NCS, UsageExtension,
};
use nos_yang::schema::{GenreNoeud, NoeudSchema};

/// Espace de noms du module de test `ex-ext-def`.
const NS_DEF: &str = "urn:nos-test:ext-def";
/// Espace de noms du module minimal `tailf-ncs` de test.
const NS_NCS: &str = "urn:nos-test:tailf-ncs-minimal";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/extensions")
}

fn lire(nom: &str) -> String {
    match std::fs::read_to_string(fixtures().join(nom)) {
        Ok(t) => t,
        Err(e) => panic!("fixture illisible {nom} : {e}"),
    }
}

/// Modules de test qui déclarent ou importent `tailf-ncs`. Leur contenu est inventé pour ces tests :
/// seuls le nom de module `tailf-ncs` et le mot-clé `servicepoint` sont repris, pour
/// l'interopérabilité. Ils ne sont jamais
/// versionnés comme fichiers `.yang` : chaque test les écrit dans un dossier temporaire nettoyé.
const MODULES_GENERES: [(&str, &str); 4] = [
    (
        "tailf-ncs",
        r#"module tailf-ncs {
  yang-version 1.1;
  namespace "urn:nos-test:tailf-ncs-minimal";
  prefix ncs;

  description
    "Module minimal de test, écrit pour ces tests : il ne déclare que
     l'extension servicepoint. Contenu inventé.";

  extension servicepoint {
    argument name;
    description "Désigne un point de service (forme imitée, texte inventé).";
  }
}
"#,
    ),
    (
        "ex-ext-service",
        r#"module ex-ext-service {
  yang-version 1.1;
  namespace "urn:nos-test:ext-service";
  prefix svc;

  import tailf-ncs {
    prefix ncs;
  }
  import ex-ext-def {
    prefix def;
  }

  description "Trois listes de service et deux conteneurs ordinaires (inventé).";

  container zone-a {
    def:marque "autre-extension";
    leaf x {
      type string;
    }
  }

  list vpn {
    key "nom";
    ncs:servicepoint "mon-vpn";
    leaf nom {
      type string;
    }
  }

  container zone-b {
    leaf y {
      type string;
    }
  }

  list acces {
    key "id";
    ncs:servicepoint "mon-acces";
    leaf id {
      type string;
    }
  }

  list reseau {
    key "id";
    ncs:servicepoint "mon-reseau";
    leaf id {
      type string;
    }
  }
}
"#,
    ),
    (
        "ex-ext-doublon",
        r#"module ex-ext-doublon {
  yang-version 1.1;
  namespace "urn:nos-test:ext-doublon";
  prefix dbl;

  import tailf-ncs {
    prefix ncs;
  }

  description "Même point sur deux listes, deux points sur une liste (inventé).";

  list p1 {
    key "id";
    ncs:servicepoint "commun";
    leaf id {
      type string;
    }
  }

  list p2 {
    key "id";
    ncs:servicepoint "commun";
    leaf id {
      type string;
    }
  }

  list double {
    key "id";
    ncs:servicepoint "premier";
    ncs:servicepoint "second";
    leaf id {
      type string;
    }
  }
}
"#,
    ),
    (
        "ex-ext-genres",
        r#"module ex-ext-genres {
  yang-version 1.1;
  namespace "urn:nos-test:ext-genres";
  prefix gen;

  import tailf-ncs {
    prefix ncs;
  }

  description "servicepoint posé sur plusieurs genres de nœuds (inventé).";

  container conteneur {
    ncs:servicepoint "c-point";
    leaf a {
      type string;
    }
  }

  leaf feuille {
    type string;
    ncs:servicepoint "f-point";
  }

  leaf-list liste-feuilles {
    type string;
    ncs:servicepoint "lf-point";
  }

  container groupe {
    choice choix {
      ncs:servicepoint "ch-point";
      leaf cx {
        type string;
      }
    }
  }

  list simple {
    key "id";
    leaf id {
      type string;
    }
  }
}
"#,
    ),
];

static COMPTEUR: AtomicUsize = AtomicUsize::new(0);

/// Dossier temporaire unique, supprimé à la fin du test.
struct Temporaire {
    chemin: PathBuf,
}

impl Temporaire {
    /// Crée le dossier et y écrit les modules générés.
    fn nouveau() -> Temporaire {
        let n = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let chemin =
            std::env::temp_dir().join(format!("nos-yang-wp310t-{}-{n}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&chemin) {
            panic!("création de {} impossible : {e}", chemin.display());
        }
        for (nom, texte) in MODULES_GENERES {
            if let Err(e) = std::fs::write(chemin.join(format!("{nom}.yang")), texte) {
                panic!("écriture de {nom} impossible : {e}");
            }
        }
        Temporaire { chemin }
    }
}

impl Drop for Temporaire {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.chemin);
    }
}

/// Appelle `f` avec un constructeur dont les chemins de recherche sont les fixtures et les modules
/// générés ; `f` doit compiler avant de rendre la main (le dossier temporaire est ensuite effacé).
fn avec_base<T>(f: impl FnOnce(ConstructeurContexte) -> T) -> T {
    let temp = Temporaire::nouveau();
    f(ConstructeurContexte::nouveau()
        .chemin_recherche(&fixtures())
        .chemin_recherche(&temp.chemin))
}

/// Charge les modules dans cet ordre depuis le chemin de recherche des fixtures.
fn charger(modules: &[&str]) -> Result<ContexteYang, ErreurYang> {
    avec_base(|mut c| {
        for m in modules {
            c = c.charger_module(m, None)?;
        }
        c.compiler()
    })
}

/// Ajoute des textes de module dans cet ordre (les `import` viennent des fixtures).
fn compiler_textes(textes: &[String]) -> Result<ContexteYang, ErreurYang> {
    avec_base(|mut c| {
        for t in textes {
            c = c.ajouter_module_texte(t, FormatSource::Yang)?;
        }
        c.compiler()
    })
}

fn contexte(r: Result<ContexteYang, ErreurYang>) -> ContexteYang {
    match r {
        Ok(c) => c,
        Err(e) => panic!("compilation inattendue en erreur : {e}"),
    }
}

fn erreur(r: Result<ContexteYang, ErreurYang>) -> ErreurYang {
    match r {
        Ok(_) => panic!("une erreur était attendue"),
        Err(e) => e,
    }
}

fn ctx(modules: &[&str]) -> ContexteYang {
    contexte(charger(modules))
}

fn ctx_textes(textes: &[String]) -> ContexteYang {
    contexte(compiler_textes(textes))
}

fn erreur_texte(texte: &str) -> ErreurYang {
    erreur(compiler_textes(&[texte.to_owned()]))
}

/// Texte d'un module : 6 lignes d'en-tête (le corps commence à la ligne 7), préfixe propre `own`,
/// imports de `ex-ext-def` (préfixe `def`) et de `tailf-ncs` (préfixe `ncs`).
fn inline(nom: &str, corps: &str) -> String {
    format!(
        "module {nom} {{\n  yang-version 1.1;\n  namespace \"urn:nos-test:{nom}\";\n  prefix own;\n  \
         import ex-ext-def {{ prefix def; }}\n  import tailf-ncs {{ prefix ncs; }}\n{corps}\n}}\n"
    )
}

fn noeud<'c>(ctx: &'c ContexteYang, chemin: &str) -> NoeudSchema<'c> {
    match ctx.noeud(chemin) {
        Ok(n) => n,
        Err(e) => panic!("nœud {chemin} introuvable : {e}"),
    }
}

fn chemins(noeuds: &[NoeudSchema<'_>]) -> Vec<String> {
    noeuds.iter().map(NoeudSchema::chemin_schema).collect()
}

/// `nom` ou `nom=argument`, dans l'ordre de la liste.
fn liste(usages: &[UsageExtension]) -> Vec<String> {
    usages
        .iter()
        .map(|u| match u.argument() {
            Some(a) => format!("{}={a}", u.nom()),
            None => u.nom().to_owned(),
        })
        .collect()
}

/// `module:nom` ou `module:nom=argument`, dans l'ordre de la liste.
fn liste_m(usages: &[UsageExtension]) -> Vec<String> {
    usages
        .iter()
        .map(|u| match u.argument() {
            Some(a) => format!("{}:{}={a}", u.module(), u.nom()),
            None => format!("{}:{}", u.module(), u.nom()),
        })
        .collect()
}

fn usage_def(nom: &str, argument: Option<&str>) -> UsageExtension {
    UsageExtension::nouvelle("ex-ext-def", nom, NS_DEF, argument, Vec::new(), Vec::new())
}

/// Les champs de `ExtensionInvalide`, `None` pour toute autre erreur.
fn forme(e: &ErreurYang) -> Option<(String, String, RaisonExtension, Option<u32>)> {
    match e {
        ErreurYang::ExtensionInvalide {
            module,
            extension,
            raison,
            ligne,
        } => Some((module.clone(), extension.clone(), *raison, *ligne)),
        _ => None,
    }
}

/// Description de tous les nœuds du schéma (genre, chemin, nom), pour comparer deux schémas.
fn tous_les_noeuds(ctx: &ContexteYang) -> Vec<String> {
    fn parcourir(n: NoeudSchema<'_>, sortie: &mut Vec<String>) {
        sortie.push(format!("{} {:?} {}", n.chemin_schema(), n.genre(), n.nom()));
        for e in n.enfants() {
            parcourir(e, sortie);
        }
    }
    let mut v = Vec::new();
    for r in ctx.racines() {
        parcourir(r, &mut v);
    }
    v
}

// exigence: RFC7950-6.3.1-MUST-1, RFC7950-6.3.1-MUST-3, NSO-SERVICE-MODELE-03
#[test]
fn extension_servicepoint_sur_liste() {
    let c = ctx(&["ex-ext-service"]);
    let vpn = noeud(&c, "/ex-ext-service:vpn");
    let sp = vpn
        .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
        .expect("servicepoint lue sur la liste");
    assert_eq!(sp.module(), "tailf-ncs");
    assert_eq!(sp.nom(), "servicepoint");
    assert_eq!(sp.argument(), Some("mon-vpn"));
    assert_eq!(sp.espace_de_noms(), NS_NCS);
    assert!(sp.sous_instructions().is_empty());
    assert!(sp.instructions_yang().is_empty());
    assert_eq!(vpn.point_de_service(), Some("mon-vpn".to_owned()));
    assert_eq!(vpn.extensions(), vec![sp]);
    // Le préfixe d'import (`ncs`) ne désigne jamais l'extension : seul le module qui la définit compte.
    assert!(vpn.extension("ncs", "servicepoint").is_none());
    assert!(vpn.extension("ex-ext-def", "marque").is_none());
    assert!(vpn.extension("tailf-ncs", "autre").is_none());
}

// exigence: RFC7950-6.3.1-MUST-2
#[test]
fn extension_locale_prefixee() {
    let c = ctx(&["ex-ext-local"]);
    let zone = noeud(&c, "/ex-ext-local:zone");
    let e = zone
        .extension("ex-ext-local", "marque-locale")
        .expect("extension locale lue");
    assert_eq!(e.module(), "ex-ext-local");
    assert_eq!(e.nom(), "marque-locale");
    assert_eq!(e.argument(), Some("valeur-locale"));
    assert_eq!(e.espace_de_noms(), "urn:nos-test:ext-local");
    let f = noeud(&c, "/ex-ext-local:zone/f");
    assert_eq!(
        liste_m(&f.extensions()),
        ["ex-ext-local:marque-locale=feuille"]
    );
    assert_eq!(
        chemins(&c.noeuds_avec_extension("ex-ext-local", "marque-locale")),
        ["/ex-ext-local:zone", "/ex-ext-local:zone/f"]
    );
    assert_eq!(
        c.definitions_extensions("ex-ext-local"),
        [DefinitionExtension::nouvelle(
            "ex-ext-local",
            "marque-locale",
            Some("texte")
        )]
    );
}

// exigence-na: RFC7950-6.3.1-MUST-3 la RFC n'impose rien pour une extension non prise en charge (décision du contrat WP301)
// exigence: BRIEF-TEST-1
#[test]
fn extension_tierce_non_interpretee_toleree() {
    let c = ctx(&["ex-ext-usage-tiers"]);
    let zone = noeud(&c, "/ex-ext-usage-tiers:zone");
    let ext = zone.extensions();
    assert_eq!(
        liste_m(&ext),
        ["ex-ext-tiers:audit=eleve", "ex-ext-tiers:sans-effet"]
    );
    assert_eq!(ext[0].espace_de_noms(), "urn:nos-test:ext-tiers");
    assert_eq!(zone.point_de_service(), None);
    assert!(c.points_de_service().is_empty());
    assert!(
        c.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .is_empty()
    );
    // Aucun effet de bord : le même module sans les extensions donne le même schéma.
    let nu: String = lire("ex-ext-usage-tiers.yang")
        .lines()
        .filter(|l| !l.contains("t:audit") && !l.contains("t:sans-effet"))
        .map(|l| format!("{l}\n"))
        .collect();
    let c_nu = ctx_textes(&[nu]);
    assert_eq!(tous_les_noeuds(&c), tous_les_noeuds(&c_nu));
    assert!(
        noeud(&c_nu, "/ex-ext-usage-tiers:zone")
            .extensions()
            .is_empty()
    );
}

// exigence: RFC7950-6.3.1-MUST-1, BRIEF-TEST-1
#[test]
fn noeuds_avec_extension_recherche() {
    let c = ctx(&["ex-ext-service"]);
    let r = c.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT);
    assert_eq!(
        chemins(&r),
        [
            "/ex-ext-service:vpn",
            "/ex-ext-service:acces",
            "/ex-ext-service:reseau"
        ]
    );
    assert!(r.iter().all(|n| n.genre() == GenreNoeud::Liste));
    // Une autre extension ne se mélange pas à servicepoint.
    assert_eq!(
        chemins(&c.noeuds_avec_extension("ex-ext-def", "marque")),
        ["/ex-ext-service:zone-a"]
    );
    // Le préfixe ne sert jamais de clé de recherche.
    assert!(c.noeuds_avec_extension("ncs", "servicepoint").is_empty());
    assert!(c.noeuds_avec_extension("def", "marque").is_empty());
    // Le module qui utilise l'extension n'est pas celui qui la définit.
    assert!(
        c.noeuds_avec_extension("ex-ext-service", "servicepoint")
            .is_empty()
    );
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_dans_grouping_et_uses() {
    let c = ctx(&["ex-ext-groupe"]);
    let a = noeud(&c, "/ex-ext-groupe:a/c");
    let b = noeud(&c, "/ex-ext-groupe:b/c");
    assert_eq!(liste_m(&a.extensions()), ["ex-ext-def:marque=dans-groupe"]);
    assert_eq!(liste_m(&b.extensions()), ["ex-ext-def:marque=dans-groupe"]);
    assert_eq!(a.extensions(), b.extensions());
    assert_eq!(
        chemins(&c.noeuds_avec_extension("ex-ext-def", "marque")),
        ["/ex-ext-groupe:a/c", "/ex-ext-groupe:b/c"]
    );
}

// exigence: RFC7950-7.19-MUST-1, BRIEF-TEST-1
#[test]
fn extension_sous_uses_refine_et_imbriques() {
    let c = ctx(&["ex-ext-uses"]);
    let ext = |chemin: &str| liste(&noeud(&c, chemin).extensions());
    // Sous `uses` : chaque nœud de premier niveau ajouté la porte, après les siennes.
    assert_eq!(
        ext("/ex-ext-uses:r1/c"),
        ["detail=propre", "marque=du-uses"]
    );
    assert_eq!(ext("/ex-ext-uses:r1/l"), ["marque=du-uses"]);
    // Sous `refine` : le nœud raffiné seulement.
    assert_eq!(ext("/ex-ext-uses:r2/l"), ["etiquette"]);
    assert_eq!(ext("/ex-ext-uses:r2/c"), ["detail=propre"]);
    // `uses` imbriqués : du plus proche du nœud au plus éloigné.
    assert_eq!(
        ext("/ex-ext-uses:r3/c"),
        ["detail=propre", "detail=interne", "marque=externe"]
    );
    assert_eq!(
        ext("/ex-ext-uses:r3/l"),
        ["detail=interne", "marque=externe"]
    );
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_augment_dans_uses_classe_augment() {
    let c = ctx(&["ex-ext-uses"]);
    // `augment` écrit dans un `uses` : classe « augment », rangée après celle du `uses`.
    assert_eq!(
        liste(&noeud(&c, "/ex-ext-uses:r4/c").extensions()),
        ["detail=propre", "marque=du-uses", "etiquette"]
    );
    assert_eq!(
        liste(&noeud(&c, "/ex-ext-uses:r4/l").extensions()),
        ["marque=du-uses"]
    );
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_dans_augment() {
    for ordre in [
        ["ex-ext-cible", "ex-ext-augment-a", "ex-ext-augment-b"],
        ["ex-ext-cible", "ex-ext-augment-b", "ex-ext-augment-a"],
    ] {
        let c = ctx(&ordre);
        let cible = noeud(&c, "/ex-ext-cible:cible");
        // D'abord celle du nœud, puis celles des `augment` dans l'ordre des modules (nom), quel que
        // soit l'ordre de chargement.
        assert_eq!(
            liste_m(&cible.extensions()),
            [
                "ex-ext-def:marque=propre",
                "ex-ext-def:etiquette",
                "ex-ext-def:detail=a",
                "ex-ext-def:marque=b"
            ]
        );
        assert_eq!(
            chemins(&c.noeuds_avec_extension("ex-ext-def", "detail")),
            ["/ex-ext-cible:cible"]
        );
    }
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_avec_sous_instructions() {
    let c = ctx(&["ex-ext-sous"]);
    let zone = noeud(&c, "/ex-ext-sous:zone");
    let bloc = zone
        .extension("ex-ext-def", "bloc")
        .expect("extension bloc lue");
    assert_eq!(bloc.argument(), Some("externe"));
    assert_eq!(
        bloc.sous_instructions(),
        [
            usage_def("etiquette", None),
            usage_def("detail", Some("imbriquee"))
        ]
    );
    // Premier niveau seulement : `error-message`, enfant de `must`, n'y est pas.
    assert_eq!(
        bloc.instructions_yang(),
        [
            (
                "description".to_owned(),
                Some("texte de la description".to_owned())
            ),
            ("must".to_owned(), Some("../x".to_owned())),
            ("reference".to_owned(), Some("ref-1".to_owned())),
        ]
    );
    let attendu = UsageExtension::nouvelle(
        "ex-ext-def",
        "bloc",
        NS_DEF,
        Some("externe"),
        vec![
            usage_def("etiquette", None),
            usage_def("detail", Some("imbriquee")),
        ],
        vec![
            (
                "description".to_owned(),
                Some("texte de la description".to_owned()),
            ),
            ("must".to_owned(), Some("../x".to_owned())),
            ("reference".to_owned(), Some("ref-1".to_owned())),
        ],
    );
    assert_eq!(zone.extensions(), vec![attendu]);
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn extension_argument_manquant() {
    // Ligne 7 : le corps commence après les 6 lignes d'en-tête de `inline`.
    let texte = inline(
        "ex-ext-manque",
        "  container zone {\n    def:marque;\n    leaf f { type string; }\n  }",
    );
    // Aucune méthode `ajouter_*` ne rend cette erreur : seul `compiler()` la rend.
    assert!(avec_base(|c| c.ajouter_module_texte(&texte, FormatSource::Yang)).is_ok());
    let e = erreur_texte(&texte);
    let (module, extension, raison, ligne) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-manque");
    assert_eq!(extension, "def:marque");
    assert_eq!(raison, RaisonExtension::ArgumentManquant);
    assert!(matches!(ligne, None | Some(8)), "ligne : {ligne:?}");
    let message = e.to_string();
    assert!(message.contains("ex-ext-manque"), "{message}");
    assert!(message.contains("def:marque"), "{message}");
    assert!(message.contains("argument manquant"), "{message}");
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn extension_argument_inattendu() {
    let texte = inline(
        "ex-ext-inattendu",
        "  container zone {\n    def:etiquette \"x\";\n    leaf f { type string; }\n  }",
    );
    let e = erreur_texte(&texte);
    let (module, extension, raison, ligne) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-inattendu");
    assert_eq!(extension, "def:etiquette");
    assert_eq!(raison, RaisonExtension::ArgumentInattendu);
    assert!(matches!(ligne, None | Some(8)), "ligne : {ligne:?}");
    // Même règle pour une extension définie et utilisée dans le même module.
    let local = "module ex-ext-inattendu-l {\n  yang-version 1.1;\n  namespace \"urn:nos-test:ex-ext-inattendu-l\";\n  prefix own;\n  \
                 extension sans-arg;\n  container zone {\n    own:sans-arg \"x\";\n    leaf f { type string; }\n  }\n}\n";
    let e = erreur_texte(local);
    let (module, extension, raison, _) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-inattendu-l");
    assert_eq!(extension, "own:sans-arg");
    assert_eq!(raison, RaisonExtension::ArgumentInattendu);
}

// exigence: RFC7950-6.3.1-MUST-1, RFC7950-6.3.1-MUST-2
#[test]
fn extension_non_definie_refusee() {
    // (corps du module, extension telle qu'écrite)
    let cas = [
        // Module importé qui ne déclare pas cette extension.
        (
            "  container zone {\n    def:inexistante \"x\";\n    leaf f { type string; }\n  }",
            "def:inexistante",
        ),
        // Préfixe qui ne mène à aucun import.
        (
            "  container zone {\n    inconnu:truc;\n    leaf f { type string; }\n  }",
            "inconnu:truc",
        ),
        // Préfixe du module lui-même, extension non déclarée.
        (
            "  container zone {\n    own:truc;\n    leaf f { type string; }\n  }",
            "own:truc",
        ),
        // Extension d'un module importé écrite avec un autre préfixe que celui de l'import.
        (
            "  container zone {\n    ex-ext-def:marque \"x\";\n    leaf f { type string; }\n  }",
            "ex-ext-def:marque",
        ),
        // « À n'importe quelle place du texte » : dans un `grouping`.
        (
            "  grouping g {\n    def:inexistante \"x\";\n    leaf a { type string; }\n  }",
            "def:inexistante",
        ),
        // Dans un `typedef`.
        (
            "  typedef t {\n    type string;\n    inconnu:truc;\n  }",
            "inconnu:truc",
        ),
    ];
    for (corps, ecrite) in cas {
        let e = erreur_texte(&inline("ex-ext-nd", corps));
        let (module, extension, raison, _) = forme(&e)
            .unwrap_or_else(|| panic!("ExtensionInvalide attendue pour {ecrite}, reçu {e:?}"));
        assert_eq!(module, "ex-ext-nd", "{ecrite}");
        assert_eq!(extension, ecrite);
        assert_eq!(raison, RaisonExtension::NonDefinie, "{ecrite}");
    }
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_non_definie_module_seulement_importe() {
    // Le module fautif n'est qu'importé (E9) : son erreur sort quand même de `compiler()`.
    let e = erreur(charger(&["ex-ext-importeur"]));
    let (module, extension, raison, _) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-importe-ko");
    assert_eq!(extension, "iko:inconnue");
    assert_eq!(raison, RaisonExtension::NonDefinie);
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_sous_module_import_du_parent_invisible() {
    let e = erreur(charger(&["ex-ext-parent-ko"]));
    let (module, extension, raison, _) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-sub-ko");
    assert_eq!(extension, "def:marque");
    assert_eq!(raison, RaisonExtension::NonDefinie);
}

// exigence: RFC7950-6.3.1-MUST-2, RFC7950-6.3.1-MUST-1
#[test]
fn extension_sous_module_definitions_et_usages() {
    let c = ctx(&["ex-ext-parent-ok"]);
    // Les extensions du sous-module sont rendues au module auquel il appartient, après les siennes.
    assert_eq!(
        c.definitions_extensions("ex-ext-parent-ok"),
        [
            DefinitionExtension::nouvelle("ex-ext-parent-ok", "ext-p", Some("v")),
            DefinitionExtension::nouvelle("ex-ext-parent-ok", "ext-s", Some("v")),
        ]
    );
    let sub = noeud(&c, "/ex-ext-parent-ok:zone-sub");
    assert_eq!(
        liste_m(&sub.extensions()),
        [
            "ex-ext-parent-ok:ext-s=dans-sous-module",
            "ex-ext-def:marque=importee-par-le-sous-module"
        ]
    );
    assert_eq!(
        liste_m(&noeud(&c, "/ex-ext-parent-ok:zone").extensions()),
        ["ex-ext-parent-ok:ext-p=dans-parent"]
    );
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn conflit_homonyme_modules() {
    let c = ctx(&["ex-ext-hom-usage"]);
    let deux = noeud(&c, "/ex-ext-hom-usage:deux");
    let a = deux
        .extension("ex-ext-hom-a", "marque")
        .expect("marque du module A");
    let b = deux
        .extension("ex-ext-hom-b", "marque")
        .expect("marque du module B");
    assert_eq!(a.argument(), Some("valeur-a"));
    assert_eq!(a.module(), "ex-ext-hom-a");
    assert_eq!(a.espace_de_noms(), "urn:nos-test:ext-hom-a");
    assert_eq!(b.argument(), Some("valeur-b"));
    assert_eq!(b.module(), "ex-ext-hom-b");
    assert_eq!(b.espace_de_noms(), "urn:nos-test:ext-hom-b");
    // Les préfixes d'import sont croisés (`b:` est le module A) : le préfixe ne décide de rien.
    assert_eq!(
        liste_m(&deux.extensions()),
        [
            "ex-ext-hom-a:marque=valeur-a",
            "ex-ext-hom-b:marque=valeur-b"
        ]
    );
    assert_eq!(
        chemins(&c.noeuds_avec_extension("ex-ext-hom-a", "marque")),
        ["/ex-ext-hom-usage:deux"]
    );
    assert_eq!(
        chemins(&c.noeuds_avec_extension("ex-ext-hom-b", "marque")),
        ["/ex-ext-hom-usage:deux", "/ex-ext-hom-usage:un-seul"]
    );
    assert!(c.noeuds_avec_extension("a", "marque").is_empty());
    assert!(c.noeuds_avec_extension("b", "marque").is_empty());
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_deux_prefixes_memes_instances() {
    let t1 = "module ex-ext-p1 {\n  yang-version 1.1;\n  namespace \"urn:nos-test:ex-ext-p1\";\n  prefix p1;\n  \
              import ex-ext-def { prefix d1; }\n  container n {\n    d1:marque \"v\";\n    leaf f { type string; }\n  }\n}\n";
    let t2 = "module ex-ext-p2 {\n  yang-version 1.1;\n  namespace \"urn:nos-test:ex-ext-p2\";\n  prefix p2;\n  \
              import ex-ext-def { prefix d2; }\n  container n {\n    d2:marque \"v\";\n    leaf f { type string; }\n  }\n}\n";
    let c = ctx_textes(&[t1.to_owned(), t2.to_owned()]);
    let e1 = noeud(&c, "/ex-ext-p1:n").extensions();
    let e2 = noeud(&c, "/ex-ext-p2:n").extensions();
    assert_eq!(liste_m(&e1), ["ex-ext-def:marque=v"]);
    assert_eq!(e1, e2);
    assert_eq!(
        chemins(&c.noeuds_avec_extension("ex-ext-def", "marque")),
        ["/ex-ext-p1:n", "/ex-ext-p2:n"]
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn parcours_ordre_du_document() {
    let attendu = [
        "/ex-ext-ordre:zeta",
        "/ex-ext-ordre:zeta/z1",
        "/ex-ext-ordre:alpha/mu",
        "/ex-ext-ordre:alpha/mu/beta",
        "/ex-ext-ordre:alpha/aa",
        "/ex-ext-ordre-a:premier",
    ];
    // Deux ordres de chargement : le résultat est celui du document (modules par nom).
    for ordre in [
        ["ex-ext-ordre-a", "ex-ext-ordre"],
        ["ex-ext-ordre", "ex-ext-ordre-a"],
    ] {
        let c = ctx(&ordre);
        let r = c.noeuds_avec_extension("ex-ext-def", "etiquette");
        assert_eq!(chemins(&r), attendu);
        assert!(r.windows(2).all(|p| p[0].id().rang() < p[1].id().rang()));
        let encore = c.noeuds_avec_extension("ex-ext-def", "etiquette");
        assert_eq!(chemins(&encore), chemins(&r));
        assert_eq!(
            encore.iter().map(|n| n.id()).collect::<Vec<_>>(),
            r.iter().map(|n| n.id()).collect::<Vec<_>>()
        );
    }
}

// exigence: NSO-SERVICE-MODELE-03
#[test]
fn points_de_service_liste() {
    let c = ctx(&["ex-ext-service"]);
    let points: Vec<(String, String)> = c
        .points_de_service()
        .into_iter()
        .map(|(p, n)| (p, n.chemin_schema()))
        .collect();
    assert_eq!(
        points,
        [
            ("mon-vpn".to_owned(), "/ex-ext-service:vpn".to_owned()),
            ("mon-acces".to_owned(), "/ex-ext-service:acces".to_owned()),
            ("mon-reseau".to_owned(), "/ex-ext-service:reseau".to_owned()),
        ]
    );
}

// exigence: NSO-SERVICE-MODELE-03, BRIEF-TEST-1
#[test]
fn point_de_service_doublon_et_deux_instances() {
    let c = ctx(&["ex-ext-doublon"]);
    // Deux nœuds avec le même point : deux couples (ce n'est pas une erreur de M1).
    let points: Vec<(String, String)> = c
        .points_de_service()
        .into_iter()
        .map(|(p, n)| (p, n.chemin_schema()))
        .collect();
    assert_eq!(
        points,
        [
            ("commun".to_owned(), "/ex-ext-doublon:p1".to_owned()),
            ("commun".to_owned(), "/ex-ext-doublon:p2".to_owned()),
            ("premier".to_owned(), "/ex-ext-doublon:double".to_owned()),
        ]
    );
    // Un nœud n'apparaît qu'une fois même avec deux instances ; la première fait foi.
    let double = noeud(&c, "/ex-ext-doublon:double");
    assert_eq!(
        liste(&double.extensions()),
        ["servicepoint=premier", "servicepoint=second"]
    );
    assert_eq!(double.point_de_service(), Some("premier".to_owned()));
    assert_eq!(
        double
            .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .and_then(|u| u.argument().map(str::to_owned)),
        Some("premier".to_owned())
    );
    assert_eq!(
        chemins(&c.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)),
        [
            "/ex-ext-doublon:p1",
            "/ex-ext-doublon:p2",
            "/ex-ext-doublon:double"
        ]
    );
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn definitions_extensions_du_module() {
    let c = ctx(&["ex-ext-deux", "ex-ext-service"]);
    assert_eq!(
        c.definitions_extensions("ex-ext-deux"),
        [
            DefinitionExtension::nouvelle("ex-ext-deux", "zebre", Some("nom")),
            DefinitionExtension::nouvelle("ex-ext-deux", "abeille", None),
        ]
    );
    let d = c.definitions_extensions("ex-ext-deux");
    assert_eq!(d[0].argument(), Some("nom"));
    assert_eq!(d[1].argument(), None);
    // Modules seulement importés, dans l'ordre du texte.
    assert_eq!(
        c.definitions_extensions("ex-ext-def"),
        [
            DefinitionExtension::nouvelle("ex-ext-def", "marque", Some("texte")),
            DefinitionExtension::nouvelle("ex-ext-def", "etiquette", None),
            DefinitionExtension::nouvelle("ex-ext-def", "detail", Some("valeur")),
            DefinitionExtension::nouvelle("ex-ext-def", "bloc", Some("nom")),
        ]
    );
    assert_eq!(
        c.definitions_extensions(MODULE_TAILF_NCS),
        [DefinitionExtension::nouvelle(
            "tailf-ncs",
            "servicepoint",
            Some("name")
        )]
    );
    // Un module qui utilise des extensions sans en déclarer n'en rend aucune.
    assert!(c.definitions_extensions("ex-ext-service").is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn module_inconnu_resultat_vide() {
    let c = ctx(&["ex-ext-service"]);
    assert!(c.noeuds_avec_extension("absent", "x").is_empty());
    assert!(c.definitions_extensions("absent").is_empty());
    // Module connu, extension inconnue : vide aussi.
    assert!(c.noeuds_avec_extension("tailf-ncs", "inconnue").is_empty());
    // Un schéma sans aucune extension ne produit ni erreur ni panique.
    let nu = ctx(&["ex-ext-deux"]);
    assert!(nu.points_de_service().is_empty());
    assert!(
        nu.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .is_empty()
    );
    assert!(contexte_vide().definitions_extensions("absent").is_empty());
}

/// Contexte sans aucun module.
fn contexte_vide() -> ContexteYang {
    contexte(ConstructeurContexte::nouveau().compiler())
}

// exigence: BRIEF-TEST-1
#[test]
fn argument_vide_et_utf8() {
    let texte = inline(
        "ex-ext-arg",
        "  leaf vide { type string; def:marque \"\"; }\n  \
         leaf accents { type string; def:marque \"Réseau privé virtuel — été ß\"; }\n  \
         leaf espaces { type string; def:marque \"  garde  deux  espaces  \"; }\n  \
         leaf morceaux { type string; def:marque \"ab\" + \"cd\"; }\n  \
         list point-vide { key id; ncs:servicepoint \"\"; leaf id { type string; } }",
    );
    let c = ctx_textes(&[texte]);
    let arg = |chemin: &str| {
        noeud(&c, chemin)
            .extension("ex-ext-def", "marque")
            .and_then(|u| u.argument().map(str::to_owned))
    };
    assert_eq!(arg("/ex-ext-arg:vide"), Some(String::new()));
    assert_eq!(
        arg("/ex-ext-arg:accents"),
        Some("Réseau privé virtuel — été ß".to_owned())
    );
    assert_eq!(
        arg("/ex-ext-arg:espaces"),
        Some("  garde  deux  espaces  ".to_owned())
    );
    assert_eq!(arg("/ex-ext-arg:morceaux"), Some("abcd".to_owned()));
    // Argument vide d'un point de service : `Some("")`, pas `None`.
    let p = noeud(&c, "/ex-ext-arg:point-vide");
    assert_eq!(p.point_de_service(), Some(String::new()));
}

// exigence: NSO-SERVICE-MODELE-03
#[test]
fn point_de_service_absent_hors_liste_ou_conteneur() {
    let c = ctx(&["ex-ext-genres"]);
    // Un `choice` de premier niveau est traversé par `racines()` (contrat de J1) : le choix est
    // donc cherché sous son conteneur `groupe`, là où il est exposé.
    let mut disponibles = c.racines();
    if let Some(groupe) = disponibles.iter().find(|n| n.nom() == "groupe").copied() {
        disponibles.extend(groupe.enfants());
    }
    let par_nom = |nom: &str| -> NoeudSchema<'_> {
        match disponibles.iter().find(|n| n.nom() == nom) {
            Some(n) => *n,
            None => panic!("nœud {nom} absent"),
        }
    };
    let conteneur = par_nom("conteneur");
    assert_eq!(conteneur.point_de_service(), Some("c-point".to_owned()));
    for (nom, genre, argument) in [
        ("feuille", GenreNoeud::Feuille, "f-point"),
        ("liste-feuilles", GenreNoeud::ListeFeuilles, "lf-point"),
        ("choix", GenreNoeud::Choix, "ch-point"),
    ] {
        let n = par_nom(nom);
        assert_eq!(n.genre(), genre, "{nom}");
        assert_eq!(n.point_de_service(), None, "{nom}");
        // L'extension reste visible sans erreur.
        let sp = n
            .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .unwrap_or_else(|| panic!("{nom} devrait garder son extension"));
        assert_eq!(sp.argument(), Some(argument), "{nom}");
    }
    assert_eq!(par_nom("simple").point_de_service(), None);
    // La recherche par extension les rend tous, quel que soit le genre (E8).
    let noms: Vec<&str> = c
        .noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
        .iter()
        .map(NoeudSchema::nom)
        .collect();
    assert_eq!(noms, ["conteneur", "feuille", "liste-feuilles", "choix"]);
    // Les points de service ne gardent que la liste et le conteneur.
    let points: Vec<(String, String)> = c
        .points_de_service()
        .into_iter()
        .map(|(p, n)| (p, n.chemin_schema()))
        .collect();
    assert_eq!(
        points,
        [("c-point".to_owned(), "/ex-ext-genres:conteneur".to_owned())]
    );
}

// exigence: RFC7950-7.19-MUST-1, RFC7950-7.19-MUST-2
#[test]
fn instruction_non_prefixee_sous_extension_refusee() {
    // Mot-clé non préfixé qui n'est pas une instruction YANG, sous une instance d'extension.
    let sous_instance = inline(
        "ex-ext-syn",
        "  container zone {\n    def:marque \"x\" {\n      foo \"y\";\n    }\n    leaf f { type string; }\n  }",
    );
    let e = erreur_texte(&sous_instance);
    assert!(
        matches!(&e, ErreurYang::Syntaxe { module, .. } if module == "ex-ext-syn"),
        "{e:?}"
    );
    // Même règle dans la définition d'une extension.
    let dans_definition = inline("ex-ext-syn-d", "  extension e {\n    foo \"x\";\n  }");
    let e = erreur_texte(&dans_definition);
    assert!(
        matches!(&e, ErreurYang::Syntaxe { module, .. } if module == "ex-ext-syn-d"),
        "{e:?}"
    );
    // À l'inverse, des sous-instructions conformes à la section 14 sont acceptées et lues.
    let conforme = inline(
        "ex-ext-syn-ok",
        "  container zone {
    def:marque \"x\" {
      description \"d\";
      def:etiquette;
    }
    leaf f { type string; }
  }",
    );
    let c = ctx_textes(&[conforme]);
    let m = noeud(&c, "/ex-ext-syn-ok:zone")
        .extension("ex-ext-def", "marque")
        .expect("extension conforme lue");
    assert_eq!(
        m.instructions_yang(),
        [("description".to_owned(), Some("d".to_owned()))]
    );
    assert_eq!(m.sous_instructions(), [usage_def("etiquette", None)]);
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn plusieurs_erreurs_ordre_fixe() {
    // Dans un module : la première instance fautive dans l'ordre du texte.
    let un_module = inline(
        "ex-ext-faute",
        "  container c1 {\n    def:etiquette \"x\";\n    leaf f { type string; }\n  }\n  \
         container c2 {\n    def:marque;\n    leaf g { type string; }\n  }",
    );
    let e = erreur_texte(&un_module);
    let (module, extension, raison, _) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-faute");
    assert_eq!(extension, "def:etiquette");
    assert_eq!(raison, RaisonExtension::ArgumentInattendu);
    // Entre modules : le premier dans l'ordre des modules (nom), pas dans l'ordre d'ajout.
    let b = inline(
        "ex-ext-faute-b",
        "  container c {\n    def:etiquette \"x\";\n    leaf f { type string; }\n  }",
    );
    let a = inline(
        "ex-ext-faute-a",
        "  container c {\n    def:marque;\n    leaf f { type string; }\n  }",
    );
    let e = erreur(compiler_textes(&[b, a]));
    let (module, extension, raison, _) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-faute-a");
    assert_eq!(extension, "def:marque");
    assert_eq!(raison, RaisonExtension::ArgumentManquant);
}

// exigence: BRIEF-TEST-1
#[test]
fn extension_noeud_desactive_par_if_feature() {
    // Fonctionnalité inactive : le nœud n'existe pas, donc la recherche ne le rend pas.
    let sans = ctx(&["ex-ext-feature"]);
    assert_eq!(
        chemins(&sans.noeuds_avec_extension("ex-ext-def", "etiquette")),
        ["/ex-ext-feature:actif"]
    );
    // Fonctionnalité active : les deux, dans l'ordre du document.
    let avec = contexte(avec_base(|c| {
        c.charger_module("ex-ext-feature", None)
            .map(|c| c.toutes_fonctionnalites("ex-ext-feature"))
            .and_then(ConstructeurContexte::compiler)
    }));
    assert_eq!(
        chemins(&avec.noeuds_avec_extension("ex-ext-def", "etiquette")),
        ["/ex-ext-feature:actif", "/ex-ext-feature:option"]
    );
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_non_definie_sur_noeud_desactive() {
    // Le contrôle de forme porte sur le texte : un nœud désactivé n'y échappe pas.
    let e = erreur(charger(&["ex-ext-feature-ko"]));
    let (module, extension, raison, _) =
        forme(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-feature-ko");
    assert_eq!(extension, "fko:inconnue");
    assert_eq!(raison, RaisonExtension::NonDefinie);
}
