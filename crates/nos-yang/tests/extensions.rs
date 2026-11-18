//! Locked acceptance tests (WP310T): YANG extensions (`ncs:servicepoint` and others).
//!
//! The test modules are invented; they live in `tests/fixtures/extensions/`. The only module
//! called `tailf-ncs` is a minimal module written for these tests (it declares only `servicepoint`).
//! The rules tested are those of the contract proposal WP301, section 2.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::errors::{ExtensionReason, YangError};
use nos_yang::extensions::{
    DefinitionExtension, EXTENSION_SERVICEPOINT, MODULE_TAILF_NCS, UsageExtension,
};
use nos_yang::schema::{NodeKind, NodeSchema};

/// Namespace of the test module `example-ext-def`.
const NS_DEF: &str = "urn:nos-test:ext-def";
/// Namespace of the minimal test module `tailf-ncs`.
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

/// Test modules that declare or import `tailf-ncs`. Their content is invented for these tests:
/// only the module name `tailf-ncs` and the keyword `servicepoint` are reused, for
/// interoperability. They are never
/// versioned as `.yang` files: each test writes them into a temporary directory that is cleaned up.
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

/// Unique temporary directory, deleted at the end of the test.
struct Temporary {
    path: PathBuf,
}

impl Temporary {
    /// Creates the directory and writes the generated modules into it.
    fn new() -> Temporary {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("nos-yang-wp310t-{}-{n}", std::process::id()));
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

/// Calls `f` with a constructor whose search paths are the fixtures and the
/// generated modules; `f` must compile before returning control (the temporary directory is then erased).
fn with_base<T>(f: impl FnOnce(ContextBuilder) -> T) -> T {
    let temp = Temporary::new();
    f(ContextBuilder::new()
        .search_path(&fixtures())
        .search_path(&temp.path))
}

/// Loads the modules in this order from the fixtures' search path.
fn do_load(modules: &[&str]) -> Result<YangContext, YangError> {
    with_base(|mut c| {
        for m in modules {
            c = c.load_module(m, None)?;
        }
        c.compile()
    })
}

/// Adds module texts in this order (the `import` come from the fixtures).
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

/// Text of a module: 6 header lines (the body starts at line 7), own prefix `own`,
/// imports of `example-ext-def` (prefix `def`) and of `tailf-ncs` (prefix `ncs`).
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

/// `name` or `name=argument`, in list order.
fn list(usages: &[UsageExtension]) -> Vec<String> {
    usages
        .iter()
        .map(|u| match u.argument() {
            Some(a) => format!("{}={a}", u.name()),
            None => u.name().to_owned(),
        })
        .collect()
}

/// `module:name` or `module:name=argument`, in list order.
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

/// The fields of `InvalidExtension`, `None` for any other error.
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

/// Description of all schema nodes (kind, path, name), to compare two schemas.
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
    // The import prefix (`ncs`) never designates the extension: only the module that defines it counts.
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

// exigence-na: RFC7950-6.3.1-MUST-3 the RFC requires nothing for an unsupported extension (decision of contract WP301)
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
    // No side effects: the same module without the extensions gives the same schema.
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
    // Another extension does not mix with servicepoint.
    assert_eq!(
        paths(&c.nodes_with_extension("ex-ext-def", "marque")),
        ["/ex-ext-service:zone-a"]
    );
    // The prefix is never used as a lookup key.
    assert!(c.nodes_with_extension("ncs", "servicepoint").is_empty());
    assert!(c.nodes_with_extension("def", "marque").is_empty());
    // The module that uses the extension is not the one that defines it.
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
    // Under `uses`: each top-level node added carries it, after its own.
    assert_eq!(
        ext("/ex-ext-uses:r1/c"),
        ["detail=propre", "marque=du-uses"]
    );
    assert_eq!(ext("/ex-ext-uses:r1/l"), ["marque=du-uses"]);
    // Under `refine`: the refined node only.
    assert_eq!(ext("/ex-ext-uses:r2/l"), ["etiquette"]);
    assert_eq!(ext("/ex-ext-uses:r2/c"), ["detail=propre"]);
    // Nested `uses`: from the node nearest to the farthest.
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
    // `augment` written in a `uses`: class "augment", ranked after that of the `uses`.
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
        // First the node's own, then those of the `augment` in module order (name), whatever
        // the loading order.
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
    // Top level only: `error-message`, a child of `must`, is not there.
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
    // Line 7: the body starts after the 6 header lines of `inline`.
    let text = inline(
        "ex-ext-manque",
        "  container zone {\n    def:marque;\n    leaf f { type string; }\n  }",
    );
    // No `ajouter_*` method returns this error: only `compile()` returns it.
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
    // Same rule for an extension defined and used in the same module.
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
    // (module body, extension as written)
    let case = [
        // Imported module that does not declare this extension.
        (
            "  container zone {\n    def:inexistante \"x\";\n    leaf f { type string; }\n  }",
            "def:inexistante",
        ),
        // Prefix that leads to no import.
        (
            "  container zone {\n    inconnu:truc;\n    leaf f { type string; }\n  }",
            "inconnu:truc",
        ),
        // Prefix of the module itself, undeclared extension.
        (
            "  container zone {\n    own:truc;\n    leaf f { type string; }\n  }",
            "own:truc",
        ),
        // Extension of an imported module written with a prefix other than the import's.
        (
            "  container zone {\n    ex-ext-def:marque \"x\";\n    leaf f { type string; }\n  }",
            "ex-ext-def:marque",
        ),
        // "Anywhere in the text": in a `grouping`.
        (
            "  grouping g {\n    def:inexistante \"x\";\n    leaf a { type string; }\n  }",
            "def:inexistante",
        ),
        // In a `typedef`.
        (
            "  typedef t {\n    type string;\n    inconnu:truc;\n  }",
            "inconnu:truc",
        ),
    ];
    for (body, written) in case {
        let e = text_error(&inline("ex-ext-nd", body));
        let (module, extension, reason, _) = form(&e)
            .unwrap_or_else(|| panic!("ExtensionInvalide attendue pour {written}, reçu {e:?}"));
        assert_eq!(module, "ex-ext-nd", "{written}");
        assert_eq!(extension, written);
        assert_eq!(reason, ExtensionReason::NotDefined, "{written}");
    }
}

// exigence: RFC7950-6.3.1-MUST-1
#[test]
fn extension_undefined_module_only_imported() {
    // The faulty module is only imported (E9): its error still comes out of `compile()`.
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
    // The extensions of the submodule are returned to the module it belongs to, after its own.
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
    // The import prefixes are crossed (`b:` is module A): the prefix decides nothing.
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
    // Two loading orders: the result is that of the document (modules by name).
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
    // Two nodes with the same point: two pairs (this is not an error of M1).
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
    // A node appears only once even with two instances; the first one counts.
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
    // Modules only imported, in text order.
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
    // A module that uses extensions without declaring any returns none.
    assert!(c.definitions_extensions("ex-ext-service").is_empty());
}

// exigence: BRIEF-TEST-1
#[test]
fn unknown_module_empty_result() {
    let c = ctx(&["ex-ext-service"]);
    assert!(c.nodes_with_extension("absent", "x").is_empty());
    assert!(c.definitions_extensions("absent").is_empty());
    // Known module, unknown extension: empty too.
    assert!(c.nodes_with_extension("tailf-ncs", "inconnue").is_empty());
    // A schema without any extension produces neither an error nor a panic.
    let bare = ctx(&["ex-ext-deux"]);
    assert!(bare.service_points().is_empty());
    assert!(
        bare.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .is_empty()
    );
    assert!(empty_context().definitions_extensions("absent").is_empty());
}

/// Context without any module.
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
    // Empty argument of a service point: `Some("")`, not `None`.
    let p = node(&c, "/ex-ext-arg:point-vide");
    assert_eq!(p.service_point(), Some(String::new()));
}

// exigence: NSO-SERVICE-MODELE-03
#[test]
fn service_point_absent_outside_list_or_container() {
    let c = ctx(&["ex-ext-genres"]);
    // A top-level `choice` is traversed by `roots()` (contract of J1): the choice is
    // therefore searched under its `group` container, where it is exposed.
    let mut available_items = c.roots();
    if let Some(group) = available_items
        .iter()
        .find(|n| n.name() == "groupe")
        .copied()
    {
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
        // The extension remains visible without error.
        let sp = n
            .extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .unwrap_or_else(|| panic!("{name} devrait garder son extension"));
        assert_eq!(sp.argument(), Some(argument), "{name}");
    }
    assert_eq!(by_name("simple").service_point(), None);
    // The search by extension returns them all, whatever the kind (E8).
    let names: Vec<&str> = c
        .nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
        .iter()
        .map(NodeSchema::name)
        .collect();
    assert_eq!(names, ["conteneur", "feuille", "liste-feuilles", "choix"]);
    // Service points keep only the list and the container.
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
    // Unprefixed keyword that is not a YANG statement, under an extension instance.
    let sub_instance = inline(
        "ex-ext-syn",
        "  container zone {\n    def:marque \"x\" {\n      foo \"y\";\n    }\n    leaf f { type string; }\n  }",
    );
    let e = text_error(&sub_instance);
    assert!(
        matches!(&e, YangError::Syntax { module, .. } if module == "ex-ext-syn"),
        "{e:?}"
    );
    // Same rule in the definition of an extension.
    let in_definition = inline("ex-ext-syn-d", "  extension e {\n    foo \"x\";\n  }");
    let e = text_error(&in_definition);
    assert!(
        matches!(&e, YangError::Syntax { module, .. } if module == "ex-ext-syn-d"),
        "{e:?}"
    );
    // Conversely, sub-statements conforming to section 14 are accepted and read.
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
    // In a module: the first faulty instance in text order.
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
    // Between modules: the first in module order (name), not in order of addition.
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
    // Inactive feature: the node does not exist, so the search does not return it.
    let without = ctx(&["ex-ext-feature"]);
    assert_eq!(
        paths(&without.nodes_with_extension("ex-ext-def", "etiquette")),
        ["/ex-ext-feature:actif"]
    );
    // Active feature: both, in document order.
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
    // The form check applies to the text: a disabled node does not escape it.
    let e = error(do_load(&["ex-ext-feature-ko"]));
    let (module, extension, reason, _) =
        form(&e).unwrap_or_else(|| panic!("ExtensionInvalide attendue, reçu {e:?}"));
    assert_eq!(module, "ex-ext-feature-ko");
    assert_eq!(extension, "fko:inconnue");
    assert_eq!(reason, ExtensionReason::NotDefined);
}
