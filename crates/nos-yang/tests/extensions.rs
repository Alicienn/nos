//! Tests d'acceptation verrouillés (WP310T) : extensions YANG (`ncs:servicepoint` et autres).
//!
//! Les modules de test sont inventés ; ils vivent dans `tests/fixtures/extensions/`. Le seul module
//! appelé `tailf-ncs` est un module minimal écrit pour ces tests (il ne déclare que `servicepoint`).
//! Les règles testées sont celles de la proposition de contrat WP301, section 2.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use nos_yang::errors::{YangError, ExtensionReason};
use nos_yang::extensions::{
    DefinitionExtension, EXTENSION_SERVICEPOINT, MODULE_TAILF_NCS, UsageExtension,
};
use nos_yang::schema::{NodeKind, NodeSchema};

/// Espace de noms du module de test `example-ext-def`.
const NS_DEF: &str = "urn:nos-test:ext-def";
/// Espace de noms du module minimal `tailf-ncs` de test.
const NS_NCS: &str = "urn:nos-test:tailf-ncs-minimal";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/extensions")
}

fn read(name: &str) -> String {
    match std::fs::read_to_string(fixtures().join(name)) {
        Ok(t) => t,
        Err(e) => panic!("fixture illisible {name} : {e}"),
    }
}

/// Modules de test qui déclarent ou importent `tailf-ncs`. Leur contenu est inventé pour ces tests :
/// seuls le nom de module `tailf-ncs` et le mot-clé `servicepoint` sont repris, pour
/// l'interopérabilité. Ils ne sont jamais
/// versionnés comme fichiers `.yang` : chaque test les écrit dans un dossier temporaire nettoyé.
const GENERATED_MODULES: [(&str, &str); 4] = [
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

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Dossier temporaire unique, supprimé à la fin du test.
struct Temporary {
    path: PathBuf,
}

impl Temporary {
    /// Crée le dossier et y écrit les modules générés.
    fn new() -> Temporary {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("nos-yang-wp310t-{}-{n}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&path) {
            panic!("création de {} impossible : {e}", path.display());
        }
        for (name, text) in GENERATED_MODULES {
            if let Err(e) = std::fs::write(path.join(format!("{name}.yang")), text) {
                panic!("écriture de {name} impossible : {e}");
            }
        }
        Temporary { path }
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Appelle `f` avec un constructeur dont les chemins de recherche sont les fixtures et les modules
/// générés ; `f` doit compiler avant de rendre la main (le dossier temporaire est ensuite effacé).
fn with_base<T>(f: impl FnOnce(ContextBuilder) -> T) -> T {
    let temp = Temporary::new();
    f(ContextBuilder::new()
        .search_path(&fixtures())
        .search_path(&temp.path))
}

/// Charge les modules dans cet ordre depuis le chemin de recherche des fixtures.
fn do_load(modules: &[&str]) -> Result<YangContext, YangError> {
    with_base(|mut c| {
        for m in modules {
            c = c.load_module(m, None)?;
        }
        c.compile()
    })
}

/// Ajoute des textes de module dans cet ordre (les `import` viennent des fixtures).
fn compile_texts(texts: &[String]) -> Result<YangContext, YangError> {
    with_base(|mut c| {
        for t in texts {
            c = c.add_module_text(t, FormatSource::Yang)?;
        }
        c.compile()
    })
}

fn context(r: Result<YangContext, YangError>) -> YangContext {
    match r {
        Ok(c) => c,
        Err(e) => panic!("compilation inattendue en erreur : {e}"),
    }
}

fn error(r: Result<YangContext, YangError>) -> YangError {
    match r {
        Ok(_) => panic!("une erreur était attendue"),
        Err(e) => e,
    }
}

fn ctx(modules: &[&str]) -> YangContext {
    context(do_load(modules))
}

fn ctx_texts(texts: &[String]) -> YangContext {
    context(compile_texts(texts))
}

fn text_error(text: &str) -> YangError {
    error(compile_texts(&[text.to_owned()]))
}

/// Texte d'un module : 6 lignes d'en-tête (le corps commence à la ligne 7), préfixe propre `own`,
/// imports de `example-ext-def` (préfixe `def`) et de `tailf-ncs` (préfixe `ncs`).
fn inline(name: &str, body: &str) -> String {
    format!(
        "module {name} {{\n  yang-version 1.1;\n  namespace \"urn:nos-test:{name}\";\n  prefix own;\n  \
         import ex-ext-def {{ prefix def; }}\n  import tailf-ncs {{ prefix ncs; }}\n{body}\n}}\n"
    )
}

fn node<'c>(ctx: &'c YangContext, path: &str) -> NodeSchema<'c> {
    match ctx.node(path) {
        Ok(n) => n,
        Err(e) => panic!("nœud {path} introuvable : {e}"),
    }
}

fn paths(nodes: &[NodeSchema<'_>]) -> Vec<String> {
    nodes.iter().map(NodeSchema::schema_path).collect()
}

/// `name` ou `name=argument`, dans l'ordre de la liste.
fn list(usages: &[UsageExtension]) -> Vec<String> {
    usages
        .iter()
        .map(|u| match u.argument() {
            Some(a) => format!("{}={a}", u.name()),
            None => u.name().to_owned(),
        })
        .collect()
}

/// `module:name` ou `module:name=argument`, dans l'ordre de la liste.
fn list_m(usages: &[UsageExtension]) -> Vec<String> {
    usages
        .iter()
        .map(|u| match u.argument() {
            Some(a) => format!("{}:{}={a}", u.module(), u.name()),
            None => format!("{}:{}", u.module(), u.name()),
        })
        .collect()
}

fn usage_def(name: &str, argument: Option<&str>) -> UsageExtension {
    UsageExtension::new_value("ex-ext-def", name, NS_DEF, argument, Vec::new(), Vec::new())
}

/// Les champs de `InvalidExtension`, `None` pour toute autre erreur.
fn form(e: &YangError) -> Option<(String, String, ExtensionReason, Option<u32>)> {
    match e {
        YangError::InvalidExtension {
            module,
            extension,
            reason,
            line,
        } => Some((module.clone(), extension.clone(), *reason, *line)),
        _ => None,
    }
}

/// Description de tous les nœuds du schéma (genre, chemin, nom), pour comparer deux schémas.
fn all_nodes(ctx: &YangContext) -> Vec<String> {
    fn browse(n: NodeSchema<'_>, output: &mut Vec<String>) {
        output.push(format!("{} {:?} {}", n.schema_path(), n.kind(), n.name()));
        for e in n.children() {
            browse(e, output);
        }
    }
    let mut v = Vec::new();
    for r in ctx.roots() {
        browse(r, &mut v);
    }
    v
}

// exigence: RFC7950-6.3.1-MUST-1, RFC7950-6.3.1-MUST-3, NSO-SERVICE-MODELE-03
#[test]
fn extension_servicepoint_on_list() {
    let c = ctx(&["ex-ext-service"]);
    let vpn = node(&c, "/ex-ext-service:vpn");
    let sp = vpn
        .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
        .expect("servicepoint lue sur la liste");
    assert_eq!(sp.module(), "tailf-ncs");
    assert_eq!(sp.name(), "servicepoint");
    assert_eq!(sp.argument(), Some("mon-vpn"));
    assert_eq!(sp.namespace(), NS_NCS);
    assert!(sp.sub_instructions().is_empty());
    assert!(sp.instructions_yang().is_empty());
    assert_eq!(vpn.service_point(), Some("mon-vpn".to_owned()));
    assert_eq!(vpn.extensions(), vec![sp]);
    // Le préfixe d'import (`ncs`) ne désigne jamais l'extension : seul le module qui la définit compte.
    assert!(vpn.extension("ncs", "servicepoint").is_none());
    assert!(vpn.extension("ex-ext-def", "marque").is_none());
    assert!(vpn.extension("tailf-ncs", "autre").is_none());
}

// exigence: RFC7950-6.3.1-MUST-2
#[test]
fn extension_local_prefixed() {
    let c = ctx(&["ex-ext-local"]);
    let zone = node(&c, "/ex-ext-local:zone");
    let e = zone
        .extension("ex-ext-local", "marque-locale")
        .expect("extension locale lue");
    assert_eq!(e.module(), "ex-ext-local");
    assert_eq!(e.name(), "marque-locale");
    assert_eq!(e.argument(), Some("valeur-locale"));
    assert_eq!(e.namespace(), "urn:nos-test:ext-local");
    let f = node(&c, "/ex-ext-local:zone/f");
    assert_eq!(
        list_m(&f.extensions()),
        ["ex-ext-local:marque-locale=feuille"]
    );
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-local", "marque-locale")),
        ["/ex-ext-local:zone", "/ex-ext-local:zone/f"]
    );
    assert_eq!(
        c.definitions_extensions("ex-ext-local"),
        [DefinitionExtension::new_value(
            "ex-ext-local",
            "marque-locale",
            Some("texte")
        )]
    );
}

// exigence-na: RFC7950-6.3.1-MUST-3 la RFC n'impose rien pour une extension non prise en charge (décision du contrat WP301)
// exigence: BRIEF-TEST-1
#[test]
fn extension_third_not_interpreted_tolerated() {
    let c = ctx(&["ex-ext-usage-tiers"]);
    let zone = node(&c, "/ex-ext-usage-tiers:zone");
    let ext = zone.extensions();
    assert_eq!(
        list_m(&ext),
        ["ex-ext-tiers:audit=eleve", "ex-ext-tiers:sans-effet"]
    );
    assert_eq!(ext[0].namespace(), "urn:nos-test:ext-tiers");
    assert_eq!(zone.service_point(), None);
    assert!(c.service_points().is_empty());
    assert!(
        c.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .is_empty()
    );
    // Aucun effet de bord : le même module sans les extensions donne le même schéma.
    let bare: String = read("ex-ext-usage-tiers.yang")
        .lines()
        .filter(|l| !l.contains("t:audit") && !l.contains("t:sans-effet"))
        .map(|l| format!("{l}\n"))
        .collect();
    let c_bare = ctx_texts(&[bare]);
    assert_eq!(all_nodes(&c), all_nodes(&c_bare));
    assert!(
        node(&c_bare, "/ex-ext-usage-tiers:zone")
            .extensions()
            .is_empty()
    );
}

// exigence: RFC7950-6.3.1-MUST-1, BRIEF-TEST-1
#[test]
fn nodes_with_extension_lookup() {
    let c = ctx(&["ex-ext-service"]);
    let r = c.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT);
    assert_eq!(
        paths(&r),
        [
            "/ex-ext-service:vpn",
            "/ex-ext-service:acces",
            "/ex-ext-service:reseau"
        ]
    );
    assert!(r.iter().all(|n| n.kind() == NodeKind::List));
    // Une autre extension ne se mélange pas à servicepoint.
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-def", "marque")),
        ["/ex-ext-service:zone-a"]
    );
    // Le préfixe ne sert jamais de clé de recherche.
    assert!(c.nodes_with_extension("ncs", "servicepoint").is_empty());
    assert!(c.nodes_with_extension("def", "marque").is_empty());
    // Le module qui utilise l'extension n'est pas celui qui la définit.
    assert!(
        c.nodes_with_extension("ex-ext-service", "servicepoint")
            .is_empty()
    );
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_in_grouping_and_uses() {
    let c = ctx(&["ex-ext-groupe"]);
    let a = node(&c, "/ex-ext-groupe:a/c");
    let b = node(&c, "/ex-ext-groupe:b/c");
    assert_eq!(list_m(&a.extensions()), ["ex-ext-def:marque=dans-groupe"]);
    assert_eq!(list_m(&b.extensions()), ["ex-ext-def:marque=dans-groupe"]);
    assert_eq!(a.extensions(), b.extensions());
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-def", "marque")),
        ["/ex-ext-groupe:a/c", "/ex-ext-groupe:b/c"]
    );
}

// exigence: RFC7950-7.19-MUST-1, BRIEF-TEST-1
#[test]
fn extension_sub_uses_refine_and_nested() {
    let c = ctx(&["ex-ext-uses"]);
    let ext = |path: &str| list(&node(&c, path).extensions());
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
fn extension_augment_in_uses_class_augment() {
    let c = ctx(&["ex-ext-uses"]);
    // `augment` écrit dans un `uses` : classe « augment », rangée après celle du `uses`.
    assert_eq!(
        list(&node(&c, "/ex-ext-uses:r4/c").extensions()),
        ["detail=propre", "marque=du-uses", "etiquette"]
    );
    assert_eq!(
        list(&node(&c, "/ex-ext-uses:r4/l").extensions()),
        ["marque=du-uses"]
    );
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_in_augment() {
    for order in [
        ["ex-ext-cible", "ex-ext-augment-a", "ex-ext-augment-b"],
        ["ex-ext-cible", "ex-ext-augment-b", "ex-ext-augment-a"],
    ] {
        let c = ctx(&order);
        let target = node(&c, "/ex-ext-cible:cible");
        // D'abord celle du nœud, puis celles des `augment` dans l'ordre des modules (nom), quel que
        // soit l'ordre de chargement.
        assert_eq!(
            list_m(&target.extensions()),
            [
                "ex-ext-def:marque=propre",
                "ex-ext-def:etiquette",
                "ex-ext-def:detail=a",
                "ex-ext-def:marque=b"
            ]
        );
        assert_eq!(
            paths(&c.nodes_with_extension("ex-ext-def", "detail")),
            ["/ex-ext-cible:cible"]
        );
    }
}

// exigence: RFC7950-7.19-MUST-1
#[test]
fn extension_with_sub_statements() {
    let c = ctx(&["ex-ext-sous"]);
    let zone = node(&c, "/ex-ext-sous:zone");
    let block = zone
        .extension("ex-ext-def", "bloc")
        .expect("extension bloc lue");
    assert_eq!(block.argument(), Some("externe"));
    assert_eq!(
        block.sub_instructions(),
        [
            usage_def("etiquette", None),
            usage_def("detail", Some("imbriquee"))
        ]
    );
    // Premier niveau seulement : `error-message`, enfant de `must`, n'y est pas.
    assert_eq!(
        block.instructions_yang(),
        [
            (
                "description".to_owned(),
                Some("texte de la description".to_owned())
            ),
            ("must".to_owned(), Some("../x".to_owned())),
            ("reference".to_owned(), Some("ref-1".to_owned())),
        ]
    );
    let expected = UsageExtension::new_value(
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
    assert_eq!(zone.extensions(), vec![expected]);
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn extension_argument_missing() {
    // Ligne 7 : le corps commence après les 6 lignes d'en-tête de `inline`.
    let text = inline(
        "ex-ext-manque",
        "  container zone {\n    def:marque;\n    leaf f { type string; }\n  }",
    );
    // Aucune méthode `ajouter_*` ne rend cette erreur : seul `compile()` la rend.
    assert!(with_base(|c| c.add_module_text(&text, FormatSource::Yang)).is_ok());
    let e = text_error(&text);
    let (module, extension, reason, line) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-manque");
    assert_eq!(extension, "def:marque");
    assert_eq!(reason, ExtensionReason::MissingArgument);
    assert!(matches!(line, None | Some(8)), "ligne : {line:?}");
    let message = e.to_string();
    assert!(message.contains("ex-ext-manque"), "{message}");
    assert!(message.contains("def:marque"), "{message}");
    assert!(message.contains("argument manquant"), "{message}");
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn extension_argument_unexpected() {
    let text = inline(
        "ex-ext-inattendu",
        "  container zone {\n    def:etiquette \"x\";\n    leaf f { type string; }\n  }",
    );
    let e = text_error(&text);
    let (module, extension, reason, line) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-inattendu");
    assert_eq!(extension, "def:etiquette");
    assert_eq!(reason, ExtensionReason::UnexpectedArgument);
    assert!(matches!(line, None | Some(8)), "ligne : {line:?}");
    // Même règle pour une extension définie et utilisée dans le même module.
    let local = "module ex-ext-inattendu-l {\n  yang-version 1.1;\n  namespace \"urn:nos-test:ex-ext-inattendu-l\";\n  prefix own;\n  \
                 extension sans-arg;\n  container zone {\n    own:sans-arg \"x\";\n    leaf f { type string; }\n  }\n}\n";
    let e = text_error(local);
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-inattendu-l");
    assert_eq!(extension, "own:sans-arg");
    assert_eq!(reason, ExtensionReason::UnexpectedArgument);
}

// exigence: RFC7950-6.3.1-MUST-1, RFC7950-6.3.1-MUST-2
#[test]
fn extension_undefined_refused() {
    // (corps du module, extension telle qu'écrite)
    let case = [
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
    for (body, ecrite) in case {
        let e = text_error(&inline("ex-ext-nd", body));
        let (module, extension, reason, _) = form(&e)
            .unwrap_or_else(|| panic!("ExtensionInvalide attendue pour {ecrite}, reçu {e:?}"));
        assert_eq!(module, "ex-ext-nd", "{ecrite}");
        assert_eq!(extension, ecrite);
        assert_eq!(reason, ExtensionReason::NotDefined, "{ecrite}");
    }
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_undefined_module_only_imported() {
    // Le module fautif n'est qu'importé (E9) : son erreur sort quand même de `compile()`.
    let e = error(do_load(&["ex-ext-importeur"]));
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-importe-ko");
    assert_eq!(extension, "iko:inconnue");
    assert_eq!(reason, ExtensionReason::NotDefined);
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_sub_module_import_of_parent_hidden() {
    let e = error(do_load(&["ex-ext-parent-ko"]));
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-sub-ko");
    assert_eq!(extension, "def:marque");
    assert_eq!(reason, ExtensionReason::NotDefined);
}

// exigence: RFC7950-6.3.1-MUST-2, RFC7950-6.3.1-MUST-1
#[test]
fn extension_sub_module_definitions_and_uses() {
    let c = ctx(&["ex-ext-parent-ok"]);
    // Les extensions du sous-module sont rendues au module auquel il appartient, après les siennes.
    assert_eq!(
        c.definitions_extensions("ex-ext-parent-ok"),
        [
            DefinitionExtension::new_value("ex-ext-parent-ok", "ext-p", Some("v")),
            DefinitionExtension::new_value("ex-ext-parent-ok", "ext-s", Some("v")),
        ]
    );
    let sub = node(&c, "/ex-ext-parent-ok:zone-sub");
    assert_eq!(
        list_m(&sub.extensions()),
        [
            "ex-ext-parent-ok:ext-s=dans-sous-module",
            "ex-ext-def:marque=importee-par-le-sous-module"
        ]
    );
    assert_eq!(
        list_m(&node(&c, "/ex-ext-parent-ok:zone").extensions()),
        ["ex-ext-parent-ok:ext-p=dans-parent"]
    );
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn conflict_homonym_modules() {
    let c = ctx(&["ex-ext-hom-usage"]);
    let two = node(&c, "/ex-ext-hom-usage:deux");
    let a = two
        .extension("ex-ext-hom-a", "marque")
        .expect("marque du module A");
    let b = two
        .extension("ex-ext-hom-b", "marque")
        .expect("marque du module B");
    assert_eq!(a.argument(), Some("valeur-a"));
    assert_eq!(a.module(), "ex-ext-hom-a");
    assert_eq!(a.namespace(), "urn:nos-test:ext-hom-a");
    assert_eq!(b.argument(), Some("valeur-b"));
    assert_eq!(b.module(), "ex-ext-hom-b");
    assert_eq!(b.namespace(), "urn:nos-test:ext-hom-b");
    // Les préfixes d'import sont croisés (`b:` est le module A) : le préfixe ne décide de rien.
    assert_eq!(
        list_m(&two.extensions()),
        [
            "ex-ext-hom-a:marque=valeur-a",
            "ex-ext-hom-b:marque=valeur-b"
        ]
    );
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-hom-a", "marque")),
        ["/ex-ext-hom-usage:deux"]
    );
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-hom-b", "marque")),
        ["/ex-ext-hom-usage:deux", "/ex-ext-hom-usage:un-seul"]
    );
    assert!(c.nodes_with_extension("a", "marque").is_empty());
    assert!(c.nodes_with_extension("b", "marque").is_empty());
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_two_prefixes_same_instances() {
    let t1 = "module ex-ext-p1 {\n  yang-version 1.1;\n  namespace \"urn:nos-test:ex-ext-p1\";\n  prefix p1;\n  \
              import ex-ext-def { prefix d1; }\n  container n {\n    d1:marque \"v\";\n    leaf f { type string; }\n  }\n}\n";
    let t2 = "module ex-ext-p2 {\n  yang-version 1.1;\n  namespace \"urn:nos-test:ex-ext-p2\";\n  prefix p2;\n  \
              import ex-ext-def { prefix d2; }\n  container n {\n    d2:marque \"v\";\n    leaf f { type string; }\n  }\n}\n";
    let c = ctx_texts(&[t1.to_owned(), t2.to_owned()]);
    let e1 = node(&c, "/ex-ext-p1:n").extensions();
    let e2 = node(&c, "/ex-ext-p2:n").extensions();
    assert_eq!(list_m(&e1), ["ex-ext-def:marque=v"]);
    assert_eq!(e1, e2);
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-def", "marque")),
        ["/ex-ext-p1:n", "/ex-ext-p2:n"]
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn traversal_order_document() {
    let expected = [
        "/ex-ext-ordre:zeta",
        "/ex-ext-ordre:zeta/z1",
        "/ex-ext-ordre:alpha/mu",
        "/ex-ext-ordre:alpha/mu/beta",
        "/ex-ext-ordre:alpha/aa",
        "/ex-ext-ordre-a:premier",
    ];
    // Deux ordres de chargement : le résultat est celui du document (modules par nom).
    for order in [
        ["ex-ext-ordre-a", "ex-ext-ordre"],
        ["ex-ext-ordre", "ex-ext-ordre-a"],
    ] {
        let c = ctx(&order);
        let r = c.nodes_with_extension("ex-ext-def", "etiquette");
        assert_eq!(paths(&r), expected);
        assert!(r.windows(2).all(|p| p[0].id().rank() < p[1].id().rank()));
        let still = c.nodes_with_extension("ex-ext-def", "etiquette");
        assert_eq!(paths(&still), paths(&r));
        assert_eq!(
            still.iter().map(|n| n.id()).collect::<Vec<_>>(),
            r.iter().map(|n| n.id()).collect::<Vec<_>>()
        );
    }
}

// exigence: NSO-SERVICE-MODELE-03
#[test]
fn service_points_list() {
    let c = ctx(&["ex-ext-service"]);
    let points: Vec<(String, String)> = c
        .service_points()
        .into_iter()
        .map(|(p, n)| (p, n.schema_path()))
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
fn service_point_duplicate_and_two_instances() {
    let c = ctx(&["ex-ext-doublon"]);
    // Deux nœuds avec le même point : deux couples (ce n'est pas une erreur de M1).
    let points: Vec<(String, String)> = c
        .service_points()
        .into_iter()
        .map(|(p, n)| (p, n.schema_path()))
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
    let double = node(&c, "/ex-ext-doublon:double");
    assert_eq!(
        list(&double.extensions()),
        ["servicepoint=premier", "servicepoint=second"]
    );
    assert_eq!(double.service_point(), Some("premier".to_owned()));
    assert_eq!(
        double
            .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .and_then(|u| u.argument().map(str::to_owned)),
        Some("premier".to_owned())
    );
    assert_eq!(
        paths(&c.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)),
        [
            "/ex-ext-doublon:p1",
            "/ex-ext-doublon:p2",
            "/ex-ext-doublon:double"
        ]
    );
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn definitions_extensions_module() {
    let c = ctx(&["ex-ext-deux", "ex-ext-service"]);
    assert_eq!(
        c.definitions_extensions("ex-ext-deux"),
        [
            DefinitionExtension::new_value("ex-ext-deux", "zebre", Some("nom")),
            DefinitionExtension::new_value("ex-ext-deux", "abeille", None),
        ]
    );
    let d = c.definitions_extensions("ex-ext-deux");
    assert_eq!(d[0].argument(), Some("nom"));
    assert_eq!(d[1].argument(), None);
    // Modules seulement importés, dans l'ordre du texte.
    assert_eq!(
        c.definitions_extensions("ex-ext-def"),
        [
            DefinitionExtension::new_value("ex-ext-def", "marque", Some("texte")),
            DefinitionExtension::new_value("ex-ext-def", "etiquette", None),
            DefinitionExtension::new_value("ex-ext-def", "detail", Some("valeur")),
            DefinitionExtension::new_value("ex-ext-def", "bloc", Some("nom")),
        ]
    );
    assert_eq!(
        c.definitions_extensions(MODULE_TAILF_NCS),
        [DefinitionExtension::new_value(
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
fn unknown_module_empty_result() {
    let c = ctx(&["ex-ext-service"]);
    assert!(c.nodes_with_extension("absent", "x").is_empty());
    assert!(c.definitions_extensions("absent").is_empty());
    // Module connu, extension inconnue : vide aussi.
    assert!(c.nodes_with_extension("tailf-ncs", "inconnue").is_empty());
    // Un schéma sans aucune extension ne produit ni erreur ni panique.
    let bare = ctx(&["ex-ext-deux"]);
    assert!(bare.service_points().is_empty());
    assert!(
        bare.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .is_empty()
    );
    assert!(empty_context().definitions_extensions("absent").is_empty());
}

/// Contexte sans aucun module.
fn empty_context() -> YangContext {
    context(ContextBuilder::new().compile())
}

// exigence: BRIEF-TEST-1
#[test]
fn argument_empty_and_utf8() {
    let text = inline(
        "ex-ext-arg",
        "  leaf vide { type string; def:marque \"\"; }\n  \
         leaf accents { type string; def:marque \"Réseau privé virtuel — été ß\"; }\n  \
         leaf espaces { type string; def:marque \"  garde  deux  espaces  \"; }\n  \
         leaf morceaux { type string; def:marque \"ab\" + \"cd\"; }\n  \
         list point-vide { key id; ncs:servicepoint \"\"; leaf id { type string; } }",
    );
    let c = ctx_texts(&[text]);
    let arg = |path: &str| {
        node(&c, path)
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
    let p = node(&c, "/ex-ext-arg:point-vide");
    assert_eq!(p.service_point(), Some(String::new()));
}

// exigence: NSO-SERVICE-MODELE-03
#[test]
fn service_point_absent_outside_list_or_container() {
    let c = ctx(&["ex-ext-genres"]);
    // Un `choice` de premier niveau est traversé par `roots()` (contrat de J1) : le choix est
    // donc cherché sous son conteneur `group`, là où il est exposé.
    let mut available_items = c.roots();
    if let Some(group) = available_items.iter().find(|n| n.name() == "groupe").copied() {
        available_items.extend(group.children());
    }
    let by_name = |name: &str| -> NodeSchema<'_> {
        match available_items.iter().find(|n| n.name() == name) {
            Some(n) => *n,
            None => panic!("nœud {name} absent"),
        }
    };
    let container = by_name("conteneur");
    assert_eq!(container.service_point(), Some("c-point".to_owned()));
    for (name, kind, argument) in [
        ("feuille", NodeKind::Leaf, "f-point"),
        ("liste-feuilles", NodeKind::LeavesList, "lf-point"),
        ("choix", NodeKind::Choice, "ch-point"),
    ] {
        let n = by_name(name);
        assert_eq!(n.kind(), kind, "{name}");
        assert_eq!(n.service_point(), None, "{name}");
        // L'extension reste visible sans erreur.
        let sp = n
            .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .unwrap_or_else(|| panic!("{name} devrait garder son extension"));
        assert_eq!(sp.argument(), Some(argument), "{name}");
    }
    assert_eq!(by_name("simple").service_point(), None);
    // La recherche par extension les rend tous, quel que soit le genre (E8).
    let names: Vec<&str> = c
        .nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
        .iter()
        .map(NodeSchema::name)
        .collect();
    assert_eq!(names, ["conteneur", "feuille", "liste-feuilles", "choix"]);
    // Les points de service ne gardent que la liste et le conteneur.
    let points: Vec<(String, String)> = c
        .service_points()
        .into_iter()
        .map(|(p, n)| (p, n.schema_path()))
        .collect();
    assert_eq!(
        points,
        [("c-point".to_owned(), "/ex-ext-genres:conteneur".to_owned())]
    );
}

// exigence: RFC7950-7.19-MUST-1, RFC7950-7.19-MUST-2
#[test]
fn instruction_unprefixed_under_extension_refused() {
    // Mot-clé non préfixé qui n'est pas une instruction YANG, sous une instance d'extension.
    let sub_instance = inline(
        "ex-ext-syn",
        "  container zone {\n    def:marque \"x\" {\n      foo \"y\";\n    }\n    leaf f { type string; }\n  }",
    );
    let e = text_error(&sub_instance);
    assert!(
        matches!(&e, YangError::Syntax { module, .. } if module == "ex-ext-syn"),
        "{e:?}"
    );
    // Même règle dans la définition d'une extension.
    let in_definition = inline("ex-ext-syn-d", "  extension e {\n    foo \"x\";\n  }");
    let e = text_error(&in_definition);
    assert!(
        matches!(&e, YangError::Syntax { module, .. } if module == "ex-ext-syn-d"),
        "{e:?}"
    );
    // À l'inverse, des sous-instructions conformes à la section 14 sont acceptées et lues.
    let conformant = inline(
        "ex-ext-syn-ok",
        "  container zone {
    def:marque \"x\" {
      description \"d\";
      def:etiquette;
    }
    leaf f { type string; }
  }",
    );
    let c = ctx_texts(&[conformant]);
    let m = node(&c, "/ex-ext-syn-ok:zone")
        .extension("ex-ext-def", "marque")
        .expect("extension conforme lue");
    assert_eq!(
        m.instructions_yang(),
        [("description".to_owned(), Some("d".to_owned()))]
    );
    assert_eq!(m.sub_instructions(), [usage_def("etiquette", None)]);
}

// exigence: RFC7950-7.19-MUST-2
#[test]
fn several_errors_fixed_order() {
    // Dans un module : la première instance fautive dans l'ordre du texte.
    let module = inline(
        "ex-ext-faute",
        "  container c1 {\n    def:etiquette \"x\";\n    leaf f { type string; }\n  }\n  \
         container c2 {\n    def:marque;\n    leaf g { type string; }\n  }",
    );
    let e = text_error(&module);
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-faute");
    assert_eq!(extension, "def:etiquette");
    assert_eq!(reason, ExtensionReason::UnexpectedArgument);
    // Entre modules : le premier dans l'ordre des modules (nom), pas dans l'ordre d'ajout.
    let b = inline(
        "ex-ext-faute-b",
        "  container c {\n    def:etiquette \"x\";\n    leaf f { type string; }\n  }",
    );
    let a = inline(
        "ex-ext-faute-a",
        "  container c {\n    def:marque;\n    leaf f { type string; }\n  }",
    );
    let e = error(compile_texts(&[b, a]));
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-faute-a");
    assert_eq!(extension, "def:marque");
    assert_eq!(reason, ExtensionReason::MissingArgument);
}

// exigence: BRIEF-TEST-1
#[test]
fn extension_node_deactivated_by_if_feature() {
    // Fonctionnalité inactive : le nœud n'existe pas, donc la recherche ne le rend pas.
    let without = ctx(&["ex-ext-feature"]);
    assert_eq!(
        paths(&without.nodes_with_extension("ex-ext-def", "etiquette")),
        ["/ex-ext-feature:actif"]
    );
    // Fonctionnalité active : les deux, dans l'ordre du document.
    let with = context(with_base(|c| {
        c.load_module("ex-ext-feature", None)
            .map(|c| c.all_features("ex-ext-feature"))
            .and_then(ContextBuilder::compile)
    }));
    assert_eq!(
        paths(&with.nodes_with_extension("ex-ext-def", "etiquette")),
        ["/ex-ext-feature:actif", "/ex-ext-feature:option"]
    );
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_undefined_on_deactivated_node() {
    // Le contrôle de forme porte sur le texte : un nœud désactivé n'y échappe pas.
    let e = error(do_load(&["ex-ext-feature-ko"]));
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-feature-ko");
    assert_eq!(extension, "fko:inconnue");
    assert_eq!(reason, ExtensionReason::NotDefined);
}
