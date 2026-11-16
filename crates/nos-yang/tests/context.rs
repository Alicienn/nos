//! Tests d'acceptation verrouillés (WP110T) : construction et compilation du contexte YANG.
//!
//! Les modules de test sont inventés ; ils vivent dans `tests/fixtures/context/`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_yang::context::{
    ContextBuilder, YangContext, FormatSource, Identity, InfoModule, VersionYang,
};
use nos_yang::errors::YangError;
use nos_yang::schema::NodeSchema;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contexte")
}

fn read(name: &str) -> String {
    match std::fs::read_to_string(fixtures().join(name)) {
        Ok(t) => t,
        Err(e) => panic!("fixture illisible {name} : {e}"),
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Répertoire temporaire unique, supprimé à la fin du test.
struct Temporary {
    path: PathBuf,
}

impl Temporary {
    fn new() -> Temporary {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("nos-yang-wp110t-{}-{n}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&path) {
            panic!("création de {} impossible : {e}", path.display());
        }
        Temporary { path }
    }

    fn do_copy(&self, name: &str) {
        if let Err(e) = std::fs::copy(fixtures().join(name), self.path.join(name)) {
            panic!("copie de {name} impossible : {e}");
        }
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn base() -> ContextBuilder {
    ContextBuilder::new().search_path(&fixtures())
}

fn compile(c: Result<ContextBuilder, YangError>) -> Result<YangContext, YangError> {
    c.and_then(|c| c.compile())
}

fn error(r: Result<YangContext, YangError>) -> YangError {
    match r {
        Ok(_) => panic!("une erreur était attendue"),
        Err(e) => e,
    }
}

fn context(r: Result<YangContext, YangError>) -> YangContext {
    match r {
        Ok(c) => c,
        Err(e) => panic!("compilation inattendue en erreur : {e}"),
    }
}

fn browse<'c>(n: NodeSchema<'c>, output: &mut Vec<String>) {
    output.push(format!("{} {:?} {}", n.schema_path(), n.kind(), n.name()));
    for e in n.children() {
        browse(e, output);
    }
}

/// Description textuelle de tous les nœuds (racines, rpc et notifications compris quand
/// ils sont atteints par chemin).
fn all_nodes(ctx: &YangContext) -> Vec<String> {
    let mut v = Vec::new();
    for r in ctx.roots() {
        browse(r, &mut v);
    }
    v
}

fn names(modules: &[InfoModule]) -> Vec<String> {
    modules.iter().map(|m| m.name.clone()).collect()
}

// exigence: BRIEF-TEST-3
#[test]
fn c01_compile_unique_module_from_text() {
    let text = read("ex-types@2024-01-10.yang");
    let ctx = context(compile(
        ContextBuilder::new().add_module_text(&text, FormatSource::Yang),
    ));
    let m = ctx.module("ex-types").expect("module présent");
    assert_eq!(m.name, "ex-types");
    assert_eq!(m.revision.as_deref(), Some("2024-01-10"));
    assert_eq!(m.namespace, "urn:exemple:types");
    assert_eq!(m.path_prefix, "et");
    assert_eq!(m.version, VersionYang::V1_0);
    assert!(m.implemented);
    assert!(m.active_features.is_empty());
    assert!(m.deviations.is_empty());
    assert!(m.sub_modules.is_empty());
    assert_eq!(ctx.module_by_namespace("urn:exemple:types"), Some(m));
    assert_eq!(names(&ctx.modules()), ["ex-types"]);
    assert_eq!(ctx.module("absent"), None);
}

// exigence: RFC7950-5.1-MUST-5, RFC7950-5.6.5-MUST-3, RFC7950-5.6.5-MUST-4, RFC7950-5.2-SHOULD-1
#[test]
fn c02_compile_from_search_path() {
    let ctx = context(compile(base().load_module("ex-reseau", None)));
    let modules = ctx.modules();
    assert_eq!(names(&modules), ["ex-reseau", "ex-types"]);
    assert!(modules[0].implemented);
    assert_eq!(modules[0].version, VersionYang::V1_1);
    assert_eq!(modules[0].revision.as_deref(), Some("2024-02-01"));
    assert!(!modules[1].implemented);
    assert_eq!(modules[1].revision.as_deref(), Some("2024-01-10"));
    assert_eq!(modules[1].version, VersionYang::V1_0);
    assert!(modules[1].active_features.is_empty());
    assert!(modules[1].deviations.is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn c03_import_exact_revision() {
    let tmp = Temporary::new();
    tmp.do_copy("ex-types@2023-06-01.yang");
    tmp.do_copy("ex-reseau@2024-02-01.yang");
    tmp.do_copy("ex-reseau-sous@2024-02-01.yang");
    let r = compile(
        ContextBuilder::new()
            .search_path(&tmp.path)
            .load_module("ex-reseau", None),
    );
    assert_eq!(
        error(r),
        YangError::ModuleMissing {
            name: "ex-types".to_owned(),
            revision: Some("2024-01-10".to_owned()),
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c04_without_revision_most_recent() {
    let ctx = context(compile(base().load_module("ex-types", None)));
    let m = ctx.module("ex-types").expect("module présent");
    assert_eq!(m.revision.as_deref(), Some("2024-01-10"));
    assert!(m.implemented);
    // La révision récente porte l'identité ethernet-rapide, l'ancienne non.
    assert_eq!(
        ctx.identity("ex-types", "ethernet-rapide"),
        Some(Identity::new_value("ex-types", "ethernet-rapide"))
    );
    // Avec une révision demandée, c'est exactement celle-là.
    let old = context(compile(
        base().load_module("ex-types", Some("2023-06-01")),
    ));
    assert_eq!(
        old.module("ex-types").and_then(|m| m.revision),
        Some("2023-06-01".to_owned())
    );
    assert_eq!(old.identity("ex-types", "ethernet-rapide"), None);
}

// exigence: RFC7950-5.1-MUST-6, RFC7950-7.2.2-MUST-1
#[test]
fn c05_submodule_included() {
    let ctx = context(compile(base().load_module("ex-reseau", None)));
    let n = ctx
        .node("/ex-reseau:journal")
        .expect("nœud du sous-module");
    assert_eq!(n.name(), "journal");
    assert_eq!(n.module(), "ex-reseau");
    let m = ctx.module("ex-reseau").expect("module présent");
    assert_eq!(
        m.sub_modules,
        [("ex-reseau-sous".to_owned(), Some("2024-02-01".to_owned()))]
    );
    // Le sous-module n'est pas un module de plus.
    assert_eq!(names(&ctx.modules()), ["ex-reseau", "ex-types"]);
}

// exigence: BRIEF-TEST-3
#[test]
fn c06_feature_absent_by_default() {
    let ctx = context(compile(base().load_module("ex-option", None)));
    let path = "/ex-option:securite/cle";
    assert_eq!(
        ctx.node(path).unwrap_err(),
        YangError::NodeMissing {
            path: path.to_owned()
        }
    );
    assert!(ctx.node("/ex-option:securite").is_ok());
    let m = ctx.module("ex-option").expect("module présent");
    assert!(m.active_features.is_empty());
}

// exigence: RFC7950-7.20.2-MUST-1
#[test]
fn c07_feature_activated() {
    let ctx =
        context(compile(base().load_module("ex-option", None).map(|c| {
            c.activate_features("ex-option", &["chiffrement"])
        })));
    let n = ctx.node("/ex-option:securite/cle").expect("nœud présent");
    assert_eq!(n.name(), "cle");
    let m = ctx.module("ex-option").expect("module présent");
    assert_eq!(m.active_features, ["chiffrement"]);

    // `all_features` active la même.
    let ctx = context(compile(
        base()
            .load_module("ex-option", None)
            .map(|c| c.all_features("ex-option")),
    ));
    assert!(ctx.node("/ex-option:securite/cle").is_ok());
    assert_eq!(
        ctx.module("ex-option").map(|m| m.active_features),
        Some(vec!["chiffrement".to_owned()])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c08_feature_unknown() {
    let r = compile(
        base()
            .load_module("ex-option", None)
            .map(|c| c.activate_features("ex-option", &["inexistante"])),
    );
    assert_eq!(
        error(r),
        YangError::UnknownFeature {
            module: "ex-option".to_owned(),
            name: "inexistante".to_owned(),
        }
    );
}

// exigence: RFC7950-7.20.3-MUST-3, RFC7950-7.20.3.2-MUST-2
#[test]
fn c09_deviation_applied() {
    let ctx = context(compile(
        base()
            .load_module("ex-reseau", None)
            .and_then(|c| c.load_module("ex-deviation", None)),
    ));
    let weight = "/ex-reseau:reseau/interface/poids";
    assert_eq!(
        ctx.node(weight).unwrap_err(),
        YangError::NodeMissing {
            path: weight.to_owned()
        }
    );
    let mtu = ctx.node("/ex-reseau:reseau/interface/mtu").expect("mtu");
    let ranges = mtu.leaf_type().expect("type").ranges();
    assert_eq!(ranges, [nos_yang::schema::Range::integers(68, 1500)]);
    assert_eq!(mtu.defaults(), ["1400"]);
    let m = ctx.module("ex-reseau").expect("module présent");
    assert_eq!(m.deviations, ["ex-deviation"]);
    // Sans le module de déviation, rien ne change.
    let without = context(compile(base().load_module("ex-reseau", None)));
    assert!(without.node(weight).is_ok());
    assert_eq!(
        without.module("ex-reseau").map(|m| m.deviations),
        Some(Vec::<String>::new())
    );
}

// exigence: RFC7950-7.17-MUST-1, RFC7950-7.17-MUST-2
#[test]
fn c10_augment_other_module() {
    let ctx = context(compile(base().load_module("ex-augment", None)));
    let n = ctx
        .node("/ex-reseau:reseau/interface/ex-augment:cout")
        .expect("nœud augmenté");
    assert_eq!(n.name(), "cout");
    assert_eq!(n.module(), "ex-augment");
    assert_eq!(n.namespace(), "urn:exemple:augment");
    assert_eq!(
        n.parent_data().map(|p| p.schema_path()),
        Some("/ex-reseau:reseau/interface".to_owned())
    );
    // Le module cible est devenu implémenté par l'augment.
    assert_eq!(ctx.module("ex-reseau").map(|m| m.implemented), Some(true));
}

// exigence: RFC7950-7.19-MUST-1, RFC7950-7.19-MUST-2
#[test]
fn c11_extension_without_effect() {
    use nos_yang::schema::{NodeKind, TypeKind};
    let ctx = context(compile(base().load_module("ex-extension", None)));
    let n = ctx.node("/ex-extension:zone/marque").expect("feuille");
    assert_eq!(n.kind(), NodeKind::Leaf);
    assert!(n.is_config());
    assert_eq!(n.leaf_type().map(|t| t.kind()), Some(TypeKind::Chain));
    assert_eq!(n.defaults(), Vec::<String>::new());
}

// exigence: BRIEF-TEST-3
#[test]
fn c12_yin_and_yang_equivalent() {
    let yin = context(compile(
        ContextBuilder::new()
            .add_module_text(&read("ex-yin@2024-03-01.yin"), FormatSource::Yin),
    ));
    let yang = context(compile(
        ContextBuilder::new()
            .add_module_text(&read("ex-yin@2024-03-01.yang"), FormatSource::Yang),
    ));
    assert_eq!(yin.modules(), yang.modules());
    assert_eq!(yin.modules().len(), 1);
    assert_eq!(yin.modules()[0].revision.as_deref(), Some("2024-03-01"));
    assert_eq!(yin.modules()[0].namespace, "urn:exemple:yin");
    let a = all_nodes(&yin);
    let b = all_nodes(&yang);
    assert_eq!(a, b);
    assert_eq!(
        a,
        [
            "/ex-yin:boite Conteneur { presence: false } boite",
            "/ex-yin:boite/compte Feuille compte",
            "/ex-yin:boite/etiquettes ListeFeuilles etiquettes",
        ]
    );
    assert_eq!(yin.fingerprint(), yang.fingerprint());
    // Fichier `.yin` : le format vient de l'extension.
    let file = context(compile(
        ContextBuilder::new().add_file(&fixtures().join("ex-yin@2024-03-01.yin")),
    ));
    assert_eq!(file.fingerprint(), yang.fingerprint());
}

// exigence: BRIEF-TEST-3
#[test]
fn c13_error_syntax_localized() {
    let text = read("ex-cassee@2024-01-01.yang");
    let line = text
        .lines()
        .position(|l| l.trim_start().starts_with("enonce-inconnu"))
        .map(|i| i as u32 + 1)
        .expect("ligne fautive repérée");
    let r = compile(
        ContextBuilder::new()
            .add_file(&fixtures().join("ex-cassee@2024-01-01.yang")),
    );
    match error(r) {
        YangError::Syntax {
            module,
            line: l,
            message,
        } => {
            assert_eq!(module, "ex-cassee");
            assert_eq!(l, Some(line));
            assert!(!message.is_empty());
        }
        other => panic!("Syntaxe attendue, reçu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn c14_error_import_absent() {
    let r = compile(base().load_module("ex-import-absent", None));
    assert_eq!(
        error(r),
        YangError::ModuleMissing {
            name: "ex-inexistant".to_owned(),
            revision: None,
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c15_error_target_augment() {
    let r = compile(
        ContextBuilder::new()
            .add_file(&fixtures().join("ex-chemin-invalide@2024-01-01.yang")),
    );
    match error(r) {
        YangError::Compilation {
            module, message, ..
        } => {
            assert_eq!(module, "ex-chemin-invalide");
            assert!(!message.is_empty());
        }
        other => panic!("Compilation attendue, reçu {other:?}"),
    }
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn c16_two_revisions_implemented() {
    let r = compile(
        base()
            .add_file(&fixtures().join("ex-reseau@2023-01-01.yang"))
            .and_then(|c| c.add_file(&fixtures().join("ex-reseau@2024-02-01.yang"))),
    );
    assert_eq!(
        error(r),
        YangError::RevisionConflict {
            name: "ex-reseau".to_owned(),
            revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
        }
    );
    // Même résultat dans l'autre ordre : les révisions sont triées.
    let r = compile(
        base()
            .add_file(&fixtures().join("ex-reseau@2024-02-01.yang"))
            .and_then(|c| c.add_file(&fixtures().join("ex-reseau@2023-01-01.yang"))),
    );
    assert_eq!(
        error(r),
        YangError::RevisionConflict {
            name: "ex-reseau".to_owned(),
            revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c17_module_absent_and_text_empty() {
    let r = compile(base().load_module("absent", None));
    assert_eq!(
        error(r),
        YangError::ModuleMissing {
            name: "absent".to_owned(),
            revision: None,
        }
    );
    let r = compile(base().load_module("ex-types", Some("1999-01-01")));
    assert_eq!(
        error(r),
        YangError::ModuleMissing {
            name: "ex-types".to_owned(),
            revision: Some("1999-01-01".to_owned()),
        }
    );
    let r = compile(ContextBuilder::new().add_module_text("", FormatSource::Yang));
    assert!(matches!(error(r), YangError::Syntax { .. }));
    let r = compile(ContextBuilder::new().add_module_text("", FormatSource::Yin));
    assert!(matches!(error(r), YangError::Syntax { .. }));
    let r = compile(
        ContextBuilder::new().add_module_text("module a\0b { }", FormatSource::Yang),
    );
    assert!(matches!(error(r), YangError::Syntax { .. }));
}

// exigence: BRIEF-TEST-3
#[test]
fn c18_search_path_nonexistent() {
    let tmp = Temporary::new();
    let absent = tmp.path.join("inexistant");
    let r = ContextBuilder::new()
        .search_path(&absent)
        .compile();
    match error(r) {
        YangError::Io { path, message } => {
            assert_eq!(path, absent);
            assert!(!message.is_empty());
        }
        other => panic!("Io attendue, reçu {other:?}"),
    }
    let r = ContextBuilder::new().add_file(&absent.join("x.yang"));
    match r {
        Err(YangError::Io { path, .. }) => assert_eq!(path, absent.join("x.yang")),
        other => panic!("Io attendue, reçu {other:?}"),
    }
}

fn requires<T: Send + Sync>() {}

// exigence: BRIEF-TEST-3
#[test]
fn c19_context_shared_between_threads() {
    requires::<YangContext>();
    let ctx = Arc::new(context(compile(
        base()
            .load_module("ex-reseau", None)
            .and_then(|c| c.load_module("ex-augment", None)),
    )));
    let expected = all_nodes(&ctx);
    assert!(expected.len() > 20);
    let fingerprint = ctx.fingerprint();
    std::thread::scope(|s| {
        let mut son = Vec::new();
        for _ in 0..8 {
            let ctx = Arc::clone(&ctx);
            son.push(s.spawn(move || (all_nodes(&ctx), ctx.fingerprint())));
        }
        for f in son {
            let (paths, e) = f.join().expect("fil terminé sans panique");
            assert_eq!(paths, expected);
            assert_eq!(e, fingerprint);
        }
    });
}

// exigence: BRIEF-TEST-3
#[test]
fn c20_fingerprint_stable_and_sensitive() {
    let a = context(compile(
        base()
            .load_module("ex-reseau", None)
            .and_then(|c| c.load_module("ex-option", None)),
    ));
    let b = context(compile(
        base()
            .load_module("ex-option", None)
            .and_then(|c| c.load_module("ex-reseau", None)),
    ));
    assert_eq!(a.fingerprint(), b.fingerprint());
    assert_eq!(all_nodes(&a), all_nodes(&b));

    let with_function = context(compile(
        base()
            .load_module("ex-reseau", None)
            .and_then(|c| c.load_module("ex-option", None))
            .map(|c| c.activate_features("ex-option", &["chiffrement"])),
    ));
    assert_ne!(a.fingerprint(), with_function.fingerprint());

    let with_deviation = context(compile(
        base()
            .load_module("ex-reseau", None)
            .and_then(|c| c.load_module("ex-option", None))
            .and_then(|c| c.load_module("ex-deviation", None)),
    ));
    assert_ne!(a.fingerprint(), with_deviation.fingerprint());
    assert_ne!(with_function.fingerprint(), with_deviation.fingerprint());

    let text = format!("{}", a.fingerprint());
    assert_eq!(text.len(), 64);
    assert!(
        text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    assert_eq!(a.fingerprint().bytes().len(), 32);
}

// exigence: RFC7950-7.2.2-MUST-1
#[test]
fn c21_duplicates_at_build() {
    let text = read("ex-types@2024-01-10.yang");
    // Même texte deux fois : un seul module.
    let ctx = context(compile(
        ContextBuilder::new()
            .add_module_text(&text, FormatSource::Yang)
            .and_then(|c| c.add_module_text(&text, FormatSource::Yang)),
    ));
    assert_eq!(names(&ctx.modules()), ["ex-types"]);
    // Textes différents pour le même nom@révision : erreur de compilation qui cite nom@révision.
    let variant = format!("{text}\n// variante\n");
    let r = compile(
        ContextBuilder::new()
            .add_module_text(&text, FormatSource::Yang)
            .and_then(|c| c.add_module_text(&variant, FormatSource::Yang)),
    );
    match error(r) {
        YangError::Compilation {
            module,
            path,
            message,
        } => {
            assert_eq!(module, "ex-types");
            assert_eq!(path, None);
            assert!(message.contains("ex-types@2024-01-10"), "{message}");
        }
        other => panic!("Compilation attendue, reçu {other:?}"),
    }
    // Un module ajouté explicitement et aussi importé est implémenté.
    let ctx =
        context(compile(base().load_module("ex-reseau", None).and_then(
            |c| c.add_module_text(&text, FormatSource::Yang),
        )));
    assert_eq!(ctx.module("ex-types").map(|m| m.implemented), Some(true));
}

// exigence: RFC7950-7.2.2-MUST-1
#[test]
fn c22_submodule_alone_or_inclusion_wrong() {
    let r = compile(
        ContextBuilder::new()
            .add_module_text(&read("ex-reseau-sous@2024-02-01.yang"), FormatSource::Yang),
    );
    assert!(matches!(error(r), YangError::Compilation { .. }));
    let r = compile(base().load_module("ex-reseau-sous", None));
    assert!(matches!(error(r), YangError::Compilation { .. }));
    // Un module qui inclut un sous-module d'un autre module.
    let r = compile(base().load_module("ex-inclusion-fausse", None));
    match error(r) {
        YangError::Compilation { message, .. } => assert!(!message.is_empty()),
        other => panic!("Compilation attendue, reçu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn c23_yin_doctype_and_syntax_localized() {
    let doctype = concat!(
        "<?xml version=\"1.0\"?>\n",
        "<!DOCTYPE module [<!ENTITY x \"y\">]>\n",
        "<module name=\"ex-doc\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n",
        "  <namespace uri=\"urn:exemple:doc\"/>\n",
        "  <prefix value=\"d\"/>\n",
        "</module>\n"
    );
    let r =
        compile(ContextBuilder::new().add_module_text(doctype, FormatSource::Yin));
    assert!(matches!(error(r), YangError::Syntax { .. }));
    let r = compile(
        ContextBuilder::new()
            .add_module_text("<module name=\"x\"", FormatSource::Yin),
    );
    match error(r) {
        YangError::Syntax { message, .. } => assert!(!message.is_empty()),
        other => panic!("Syntaxe attendue, reçu {other:?}"),
    }
    // Un `}` en trop est localisé (ici à la dernière ligne, la 5).
    let too_many = "module m {\n  namespace \"urn:m\";\n  prefix m;\n}\n}\n";
    let r =
        compile(ContextBuilder::new().add_module_text(too_many, FormatSource::Yang));
    match error(r) {
        YangError::Syntax { line, .. } => assert_eq!(line, Some(5)),
        other => panic!("Syntaxe attendue, reçu {other:?}"),
    }
    // Texte vide : pas de ligne.
    let r = compile(ContextBuilder::new().add_module_text("", FormatSource::Yang));
    match error(r) {
        YangError::Syntax { line, .. } => assert_eq!(line, None),
        other => panic!("Syntaxe attendue, reçu {other:?}"),
    }
    // Texte trop grand (plus de 16 Mio).
    let huge = " ".repeat(16 * 1024 * 1024 + 1);
    let r =
        compile(ContextBuilder::new().add_module_text(&huge, FormatSource::Yang));
    assert!(matches!(error(r), YangError::Syntax { .. }));
}

// exigence: BRIEF-TEST-3
#[test]
fn c24_module_of_node_derived_from_grouping() {
    let ctx = context(compile(base().load_module("ex-usage", None)));
    let n = ctx
        .node("/ex-usage:usage/debit")
        .expect("nœud du grouping");
    // Le module d'un nœud venu d'un grouping est celui qui fait le `uses`.
    assert_eq!(n.module(), "ex-usage");
    assert_eq!(n.namespace(), "urn:exemple:usage");
    assert_eq!(ctx.module("ex-groupe").map(|m| m.implemented), Some(false));
}

// exigence: BRIEF-TEST-3
#[test]
fn c25_children_order_independent_of_loading() {
    let a = context(compile(
        base()
            .load_module("ex-reseau", None)
            .and_then(|c| c.load_module("ex-augment", None)),
    ));
    let b = context(compile(
        base()
            .load_module("ex-augment", None)
            .and_then(|c| c.load_module("ex-reseau", None)),
    ));
    assert_eq!(all_nodes(&a), all_nodes(&b));
    let children = |ctx: &YangContext| -> Vec<String> {
        match ctx.node("/ex-reseau:reseau") {
            Ok(r) => r.children().iter().map(|e| e.name().to_owned()).collect(),
            Err(e) => panic!("{e}"),
        }
    };
    let list = children(&a);
    assert_eq!(list, children(&b));
    // Texte principal d'abord, puis l'augment du sous-module (même module).
    assert_eq!(list.last().map(String::as_str), Some("trace"));
    assert_eq!(list.first().map(String::as_str), Some("interface"));
}
