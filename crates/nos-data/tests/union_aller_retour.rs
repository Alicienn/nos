//! Requirements: RFC7951-6.10-MUST-1 and RFC7950-9.12-MUST-1.

use std::fmt::Write as FmtWrite;
use std::sync::Arc;
use std::time::Instant;

use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encoder_json,
};
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::diff::{ChangeKind, diff};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const YANG: &str = r#"
module t-union {
  yang-version 1.1;
  namespace "urn:nos:test:union";
  prefix tu;
  identity support;
  identity fibre { base support; }
  container racine {
    leaf base { type string; }
    leaf nombre { type union { type uint8; type string; } }
    list entree {
      key cle;
      leaf cle { type union { type uint8; type string; } }
      leaf texte { type string; }
    }
    list entree-utilisateur {
      key cle;
      ordered-by user;
      leaf cle { type union { type uint8; type string; } }
      leaf texte { type string; }
    }
    leaf enumeration { type union { type enumeration { enum rouge; } type string; } }
    leaf identite { type union { type identityref { base support; } type string; } }
    leaf reference { type union { type leafref { path "../base"; } type string; } }
    leaf imbrique { type union {
      type union { type uint8; type enumeration { enum rouge; } }
      type string;
    } }
    leaf imbrique-nombre { type union {
      type union { type uint8; type string; }
      type string;
    } }
  }
}
"#;

fn context() -> Arc<YangContext> {
    let builder = match ContextBuilder::new().add_module_text(YANG, FormatSource::Yang) {
        Ok(builder) => builder,
        Err(error) => panic!("module YANG de test invalide : {error}"),
    };
    match builder.compile() {
        Ok(context) => Arc::new(context),
        Err(error) => panic!("schéma YANG de test invalide : {error}"),
    }
}

fn read_json(ctx: &Arc<YangContext>, json: &str) -> DataTree {
    match decoder_json(
        ctx,
        json.as_bytes(),
        &JsonDecodingContext::Data,
        &JsonDecodingOptions::default(),
    ) {
        Ok(tree) => tree,
        Err(error) => panic!("JSON de test invalide : {error}"),
    }
}

fn read_xml(ctx: &Arc<YangContext>, xml: &str) -> DataTree {
    match decoder_xml(ctx, xml.as_bytes(), &DecodingOptions::default()) {
        Ok(tree) => tree,
        Err(error) => panic!("XML de test invalide : {error}"),
    }
}

fn path(text: &str) -> DataPath {
    match DataPath::parse(text) {
        Ok(path) => path,
        Err(error) => panic!("chemin de test invalide : {error}"),
    }
}

fn entry_count(tree: &DataTree, parent_path: &str, list_name: &str) -> Option<usize> {
    Some(
        tree.obtain(&path(parent_path))?
            .children()
            .into_iter()
            .filter(|child| child.name() == list_name)
            .count(),
    )
}

#[test]
fn json_string_and_xml_numeric_same_value() {
    let ctx = context();
    let json = read_json(&ctx, r#"{"t-union:racine":{"nombre":"42"}}"#);
    let xml = encoder_xml(&json, &EncodingOptions::default());
    let reread = read_xml(&ctx, &xml);
    assert!(diff(&json, &reread).expect("diff valide").is_empty());
    assert_eq!(
        json.obtain(&path("/t-union:racine/nombre"))
            .and_then(|view| view.value().cloned()),
        Some(DataValue::Chain("42".to_owned()))
    );
}

#[test]
fn equality_general_value_preserves_variants_and_numeric_order() {
    let chain = DataValue::Chain("42".to_owned());
    let count = DataValue::Uint8(42);

    assert_ne!(chain, count);
    assert!(DataValue::Uint8(9) < DataValue::Uint8(10));
}

#[test]
fn key_union_recognizes_same_entry_after_reread_xml() {
    let ctx = context();
    let json = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"42","texte":"valeur"}]}}"#,
    );
    let xml = encoder_xml(&json, &EncodingOptions::default());
    let reread = read_xml(&ctx, &xml);

    assert!(diff(&json, &reread).expect("diff valide").is_empty());
    assert!(
        reread
            .obtain(&path("/t-union:racine/entree[cle='42']"))
            .is_some()
    );
}

#[test]
fn branches_enum_identity_leafref_and_nested_union_make_a_round_trip() {
    let ctx = context();
    let tree = read_json(
        &ctx,
        r#"{"t-union:racine":{"base":"fibre","enumeration":"rouge","identite":"t-union:fibre","reference":"fibre","imbrique":"rouge"}}"#,
    );
    let xml = encoder_xml(&tree, &EncodingOptions::default());
    let reread = read_xml(&ctx, &xml);
    let json = encoder_json(&reread, &JsonEncodingOptions::default());
    let reread_json = read_json(&ctx, &json);

    assert!(diff(&tree, &reread).expect("diff valide").is_empty());
    assert!(diff(&reread, &reread_json).expect("diff valide").is_empty());
}

#[test]
fn value_matching_no_branch_is_refused() {
    let ctx = context();
    let outcome = decoder_json(
        &ctx,
        br#"{"t-union:racine":{"nombre":256}}"#,
        &JsonDecodingContext::Data,
        &JsonDecodingOptions::default(),
    );

    assert!(outcome.is_err());
}

#[test]
fn diff_union_is_asymmetric_per_target_representation() {
    let ctx = context();
    let json = read_json(&ctx, r#"{"t-union:racine":{"nombre":"42"}}"#);
    let xml = encoder_xml(&json, &EncodingOptions::default());
    let reread = read_xml(&ctx, &xml);

    assert!(diff(&json, &reread).expect("diff valide").is_empty());
    let change = diff(&reread, &json).expect("diff vers la chaîne valide");
    assert_eq!(change.changes().len(), 1);
    assert!(matches!(
        &change.changes()[0].kind,
        ChangeKind::ModifiedValue {
            prior: DataValue::Uint8(42),
            after: DataValue::Chain(text),
        } if text == "42"
    ));
}

#[test]
fn join_system_union_normalizes_keys_and_detects_creation() {
    let ctx = context();
    let json = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"2","texte":"a"},{"cle":"11","texte":"b"},{"cle":"7","texte":"c"}]}}"#,
    );
    let xml = encoder_xml(&json, &EncodingOptions::default());
    let reread = read_xml(&ctx, &xml);

    assert!(diff(&json, &reread).expect("diff valide").is_empty());
    assert!(
        diff(&reread, &json)
            .expect("diff inverse valide")
            .is_empty()
    );

    let with_creation = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"2","texte":"a"},{"cle":"11","texte":"b"},{"cle":"7","texte":"c"},{"cle":"3","texte":"d"}]}}"#,
    );
    assert_eq!(
        diff(&json, &with_creation)
            .expect("diff de création")
            .changes()
            .len(),
        1
    );
}

#[test]
fn deletion_and_replacement_by_alias_remove_stored_key() {
    let ctx = context();
    let json = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"42","texte":"ancien"}]}}"#,
    );
    let mut tree = json;
    let entry = path("/t-union:racine/entree[cle='42']");

    assert!(tree.delete(&entry).expect("suppression par alias"));
    assert!(tree.obtain(&entry).is_none());
    assert!(tree.create(&entry).expect("réinsertion par alias"));
    assert_eq!(entry_count(&tree, "/t-union:racine", "entree"), Some(1));

    let mut replacement = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"42","texte":"ancien"}]}}"#,
    );
    let source = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":42,"texte":"remplacé"}]}}"#,
    );
    let sub_tree = source.sub_tree(&entry).expect("sous-arbre source");
    replacement
        .graft(&entry, sub_tree)
        .expect("remplacement par alias");
    assert_eq!(
        entry_count(&replacement, "/t-union:racine", "entree"),
        Some(1)
    );
    assert_eq!(replacement.obtain(&entry).unwrap().children().len(), 2);
}

#[test]
fn relocation_user_by_alias_keeps_one_id_and_allows_reinsertion() {
    let ctx = context();
    let json = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree-utilisateur":[{"cle":"7","texte":"b"},{"cle":"42","texte":"a"}]}}"#,
    );
    let mut tree = json;
    let container = path("/t-union:racine");
    let entry = path("/t-union:racine/entree-utilisateur[cle='42']");

    tree.place(&entry, nos_data::tree::Position::First)
        .expect("déplacement par alias");
    assert_eq!(
        entry_count(&tree, "/t-union:racine", "entree-utilisateur"),
        Some(2)
    );
    assert_eq!(
        tree.obtain(&container)
            .map(|view| view.children().first().map(|child| child.path())),
        Some(Some(entry.clone()))
    );

    assert!(tree.delete(&entry).expect("suppression par alias"));
    assert_eq!(
        entry_count(&tree, "/t-union:racine", "entree-utilisateur"),
        Some(1)
    );
    assert!(tree.create(&entry).expect("réinsertion par alias"));
    assert_eq!(
        entry_count(&tree, "/t-union:racine", "entree-utilisateur"),
        Some(2)
    );
}

#[test]
fn union_nested_uint8_against_string_and_import_by_alias() {
    let ctx = context();
    let json = read_json(
        &ctx,
        r#"{"t-union:racine":{"imbrique-nombre":"42","entree":[{"cle":"42","texte":"json"}]}}"#,
    );
    let xml = encoder_xml(&json, &EncodingOptions::default());
    let reread = read_xml(&ctx, &xml);
    assert!(
        diff(&json, &reread)
            .expect("diff union imbriquée")
            .is_empty()
    );

    let mut merge = read_json(
        &ctx,
        r#"{"t-union:racine":{"imbrique-nombre":"42","entree":[{"cle":"42","texte":"json"}]}}"#,
    );
    let source = read_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":42,"texte":"importé"}]}}"#,
    );
    let source_entry = source
        .sub_tree(&path("/t-union:racine/entree[cle='42']"))
        .expect("sous-arbre à importer");
    merge
        .graft(&path("/t-union:racine/entree[cle='42']"), source_entry)
        .expect("import par alias");
    assert_eq!(entry_count(&merge, "/t-union:racine", "entree"), Some(1));
}

#[test]
fn decode_list_union_fifty_thousand_entries_guards_all_keys() {
    let ctx = context();
    let count = 50_000;
    let generation_start = Instant::now();
    let mut json = String::with_capacity(2_000_000);
    json.push_str(r#"{"t-union:racine":{"entree-utilisateur":["#);
    for index in 0..count {
        if index > 0 {
            json.push(',');
        }
        write!(json, r#"{{"cle":"client-{index:05}"}}"#).expect("écriture dans String");
    }
    json.push_str("]}}");
    let generation_duration = generation_start.elapsed();
    eprintln!("JSON construit: {generation_duration:?}");

    let decoding_start = Instant::now();
    let tree = read_json(&ctx, &json);
    let decoding_duration = decoding_start.elapsed();
    eprintln!(
        "JSON {count} clés: génération {generation_duration:?}, décodage {decoding_duration:?}"
    );
    assert_eq!(
        entry_count(&tree, "/t-union:racine", "entree-utilisateur"),
        Some(count)
    );
}
