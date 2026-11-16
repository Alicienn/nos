//! Acceptance tests of the JSON codec of `nos-data` (WP410T), written from the contract proposal of
//! WP401 (`agentwork/proposals/contrats/WP401-contrat-j4-json.md`) and RFC 7951.
//! The properties are in `tests/prop_codec_json.rs`.
//!
//! The example YANG modules (`example-network`, `example-extra`) are written by the project, in this file.
//!
//! Reading choices of the contract by these tests:
//! - `UnknownPath` for an unknown member carries the path up to and including the unknown step (as
//!   the XML codec);
//! - in `Resource` and `Child`, a member that is not the expected one gives `UnknownPath`
//!   (`unknown-element`), as fixed by the contract table (the WP410T specification spoke of
//!   `invalid-value` for `Resource`: the contract, the more recent one, prevails);
//! - for `OperationTree`, only the forms fixed by the contract are compared; the presence of the
//!   key leaves in `children` of an `NodeOperation::List` is not required;
//! - an `union` whose `string` member precedes or follows a numeric member is tested on
//!   forms that `DataTree` can represent: `DataTree` refuses `Chain("42")` for a
//!   union `int32 | string` (the canonical form is `Int32(42)`), so the case "the string `"42"`
//!   becomes a string" is tested with a union `string{pattern} | uint8`.

#[cfg(test)]
mod tests {
    use std::sync::{Arc, OnceLock};

    use nos_data::tree::DataTree;
    use nos_data::path::{DataPath, Step, Predicate};
    use nos_data::codec_json::{
        OperationTree, JsonDecodingContext, EnvelopeJson, NodeOperation, JsonDecodingOptions,
        JsonEncodingOptions, OperationDirection, decoder_json, decode_json_detailed,
        decoder_operation_json, encoder_json, encode_json_target, encode_json_to,
        encoder_operation_json,
    };
    use nos_data::codec_xml::{ElementIgnore, Unknowns};
    use nos_data::defaults::DefaultMode;
    use nos_data::errors::DataError;
    use nos_data::value::DataValue;
    use nos_data::validation::Scope;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource, Identity};

    const R: &str = "ex-reseau";
    const X: &str = "ex-extra";
    const DEFAULT: &str = r#"{"ietf-netconf-with-defaults:default":true}"#;

    const YANG_NETWORK: &str = r#"
module ex-reseau {
  yang-version 1.1;
  namespace "urn:nos:test:ex-reseau";
  prefix exr;
  identity media;
  identity fibre { base media; }
  identity radio { base media; }
  container reseau {
    leaf description { type string; }
    leaf actif { type boolean; }
    leaf mtu { type uint16; default 1500; }
    leaf debit { type uint64; }
    leaf delta { type int64; }
    leaf ratio { type decimal64 { fraction-digits 2; } }
    leaf mode { type enumeration { enum auto; enum manuel; } }
    leaf options { type bits { bit rapide { position 0; } bit chiffre { position 1; } } }
    leaf cle-publique { type binary; }
    leaf rafale { type empty; }
    leaf type { type identityref { base media; } }
    leaf cible { type instance-identifier; }
    leaf valeur { type union { type uint8; type string; } }
    leaf selon { type union { type string { pattern "[a-z]+"; } type uint8; } }
    leaf petit { type int8; }
    leaf moyen { type int16; }
    leaf signe { type int32; }
    leaf octet { type uint8; }
    leaf compte { type uint32; }
    leaf lien { type leafref { path "../mtu"; } }
    leaf lien-texte { type leafref { path "../description"; } }
    container secours { presence "secours actif"; }
    container groupe { leaf nom { type string; } }
    container resolveur {
      presence "resolveur actif";
      leaf-list dns { type string; default "1.1.1.1"; default "9.9.9.9"; }
    }
    leaf-list serveur { type string; ordered-by user; }
    leaf-list etiquette { type string; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf mtu { type uint16; default 1500; }
      leaf-list etiquette { type string; }
      container stats { config false; leaf paquets { type uint64; } }
      action tester {
        input {
          leaf delai { type uint8; }
          list cible { key id; leaf id { type string; } leaf poids { type uint8; } }
          leaf-list tag { type string; }
        }
        output {
          container resultat { leaf code { type uint8; } leaf message { type string; } }
        }
      }
    }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf action { type string; }
    }
    list voisin {
      key "adresse vrf";
      leaf vrf { type string; }
      leaf adresse { type string; }
      leaf poids { type uint8; }
    }
    anydata libre-d;
    anyxml libre-x;
  }
  rpc redemarrer {
    input { leaf delai { type uint8; } }
    output { leaf etat { type string; } }
  }
}
"#;

    const YANG_EXTRA: &str = r#"
module ex-extra {
  yang-version 1.1;
  namespace "urn:nos:test:ex-extra";
  prefix exe;
  import ex-reseau { prefix exr; }
  identity cuivre { base exr:media; }
  augment "/exr:reseau" { leaf bande { type string; } }
  container supplement { leaf note { type string; } }
}
"#;

    // ------------------------------------------------------------------ aides

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let c = ContextBuilder::new()
                .add_module_text(YANG_NETWORK, FormatSource::Yang)
                .unwrap()
                .add_module_text(YANG_EXTRA, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap();
            Arc::new(c)
        }))
    }

    fn e(module: &str, name: &str) -> Step {
        Step::simple(Some(module), name)
    }

    fn ek(module: &str, name: &str, keys: &[(&str, &str)]) -> Step {
        let keys = keys
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Step::new_value(Some(module), name, Predicate::Keys(keys))
    }

    fn evnt(module: &str, name: &str, value: &str) -> Step {
        Step::new_value(Some(module), name, Predicate::DataValue(value.to_owned()))
    }

    fn network() -> DataPath {
        DataPath::root().join(e(R, "reseau"))
    }

    fn son(parent: &DataPath, name: &str) -> DataPath {
        parent.join(e(R, name))
    }

    fn ifc(name: &str) -> DataPath {
        network().join(ek(R, "interface", &[("nom", name)]))
    }

    fn rule(seq: &str) -> DataPath {
        network().join(ek(R, "regle", &[("seq", seq)]))
    }

    fn band() -> DataPath {
        network().join(e(X, "bande"))
    }

    fn empty() -> DataTree {
        DataTree::new(ctx())
    }

    fn txt(a: &mut DataTree, c: &DataPath, t: &str) {
        a.define_text(c, t).unwrap();
    }

    fn set(a: &mut DataTree, c: &DataPath, v: DataValue) {
        a.define_leaf(c, v).unwrap();
    }

    fn mk(a: &mut DataTree, c: &DataPath) {
        a.create(c).unwrap();
    }

    fn chain(s: &str) -> DataValue {
        DataValue::Chain(s.to_owned())
    }

    /// Tree with the single leaf `path` (text value).
    fn tree_text(path: &DataPath, text: &str) -> DataTree {
        let mut a = empty();
        txt(&mut a, path, text);
        a
    }

    /// Tree with the single leaf `path` (typed value).
    fn tree_value(path: &DataPath, value: DataValue) -> DataTree {
        let mut a = empty();
        set(&mut a, path, value);
        a
    }

    fn opts() -> JsonDecodingOptions {
        JsonDecodingOptions::default()
    }

    fn opts_default() -> JsonDecodingOptions {
        JsonDecodingOptions {
            metadata_default: true,
            ..JsonDecodingOptions::default()
        }
    }

    fn opts_ignore() -> JsonDecodingOptions {
        JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            ..JsonDecodingOptions::default()
        }
    }

    fn opts_all() -> JsonDecodingOptions {
        JsonDecodingOptions {
            scope: Scope::All,
            ..JsonDecodingOptions::default()
        }
    }

    fn compact() -> JsonEncodingOptions {
        JsonEncodingOptions::default()
    }

    fn indented() -> JsonEncodingOptions {
        JsonEncodingOptions {
            indentation: Some(2),
            ..JsonEncodingOptions::default()
        }
    }

    fn mode(m: DefaultMode) -> JsonEncodingOptions {
        JsonEncodingOptions {
            defaults_mode: m,
            ..JsonEncodingOptions::default()
        }
    }

    fn decode_with(text: &str, options: &JsonDecodingOptions) -> Result<DataTree, DataError> {
        decoder_json(
            &ctx(),
            text.as_bytes(),
            &JsonDecodingContext::Data,
            options,
        )
    }

    fn dec(text: &str) -> Result<DataTree, DataError> {
        decode_with(text, &opts())
    }

    fn dec_ctx(
        text: &str,
        context: &JsonDecodingContext,
    ) -> Result<DataTree, DataError> {
        decoder_json(&ctx(), text.as_bytes(), context, &opts())
    }

    fn enc_short(a: &DataTree) -> String {
        encoder_json(a, &compact())
    }

    /// `{"example-network:network":{<members>}}`.
    fn body(members: &str) -> String {
        format!("{{\"ex-reseau:reseau\":{{{members}}}}}")
    }

    fn decode_body(members: &str) -> Result<DataTree, DataError> {
        dec(&body(members))
    }

    fn error<T: std::fmt::Debug>(r: Result<T, DataError>, label: &str) -> DataError {
        let err = r.unwrap_err();
        assert_eq!(err.netconf_label(), label);
        err
    }

    fn value_invalid<T: std::fmt::Debug>(r: Result<T, DataError>) {
        let err = error(r, "invalid-value");
        assert!(
            matches!(err, DataError::InvalidValue { .. }),
            "ValeurInvalide attendue, obtenu {err:?}"
        );
    }

    fn incompatible_kind<T: std::fmt::Debug>(r: Result<T, DataError>) {
        let err = error(r, "bad-element");
        assert!(
            matches!(err, DataError::IncompatibleKind { .. }),
            "GenreIncompatible attendue, obtenu {err:?}"
        );
    }

    fn value_of(a: &DataTree, path: &DataPath) -> Option<DataValue> {
        a.obtain(path).and_then(|v| v.value().cloned())
    }

    fn node_id(schema_path: &str) -> nos_yang::context::SchemaNodeId {
        ctx().node(schema_path).unwrap().id()
    }

    fn operation_restart() -> DataPath {
        DataPath::root().join(e(R, "redemarrer"))
    }

    fn operation_test() -> DataPath {
        ifc("eth0").join(e(R, "tester"))
    }

    fn dec_op(
        text: &str,
        context: &JsonDecodingContext,
    ) -> Result<OperationTree, DataError> {
        decoder_operation_json(&ctx(), text.as_bytes(), context, &opts())
    }

    // ------------------------------------------------- names and namespaces (§4)

    #[test]
    fn json_node_first_level_qualified() {
        // exigence: RFC7951-4-MUST-2
        let a = tree_text(&son(&network(), "description"), "coeur");
        assert_eq!(enc_short(&a), r#"{"ex-reseau:reseau":{"description":"coeur"}}"#);
        // each module carries its own top-level member, all qualified
        let mut two = a.clone();
        txt(
            &mut two,
            &DataPath::root()
                .join(e(X, "supplement"))
                .join(e(X, "note")),
            "n",
        );
        let text = enc_short(&two);
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let keys: std::collections::BTreeSet<&str> =
            v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            ["ex-extra:supplement", "ex-reseau:reseau"]
                .into_iter()
                .collect::<std::collections::BTreeSet<&str>>()
        );
        assert_eq!(v["ex-extra:supplement"], serde_json::json!({"note": "n"}));
        // and this text reads back as is
        assert_eq!(dec(&text).unwrap(), two);
    }

    #[test]
    fn json_child_same_module_simple_name() {
        // exigence: RFC7951-4-MUST-3
        let mut a = empty();
        set(&mut a, &son(&ifc("eth0"), "mtu"), DataValue::Uint16(9000));
        let text = enc_short(&a);
        assert_eq!(
            text,
            r#"{"ex-reseau:reseau":{"interface":[{"nom":"eth0","mtu":9000}]}}"#
        );
        assert_eq!(text.matches("ex-reseau:").count(), 1);
        assert_eq!(dec(&text).unwrap(), a);
    }

    #[test]
    fn json_child_augmented_qualified_name() {
        // exigence: RFC7951-4-MUST-2
        // Encoded example of the contract proposal (section 3), byte for byte.
        let mut a = empty();
        txt(&mut a, &son(&network(), "description"), "coeur");
        set(&mut a, &son(&network(), "mtu"), DataValue::Uint16(1500));
        set(
            &mut a,
            &ifc("eth0").join(evnt(R, "etiquette", "a")),
            chain("a"),
        );
        set(
            &mut a,
            &ifc("eth0").join(evnt(R, "etiquette", "b")),
            chain("b"),
        );
        txt(&mut a, &band(), "5g");
        let compact_expected = concat!(
            r#"{"ex-reseau:reseau":{"description":"coeur","mtu":1500,"#,
            r#""interface":[{"nom":"eth0","etiquette":["a","b"]}],"ex-extra:bande":"5g"}}"#
        );
        assert_eq!(enc_short(&a), compact_expected);
        let indented_expected = r#"{
  "ex-reseau:reseau": {
    "description": "coeur",
    "mtu": 1500,
    "interface": [
      {
        "nom": "eth0",
        "etiquette": [
          "a",
          "b"
        ]
      }
    ],
    "ex-extra:bande": "5g"
  }
}"#;
        assert_eq!(encoder_json(&a, &indented()), indented_expected);
        // both texts read back
        assert_eq!(dec(compact_expected).unwrap(), a);
        assert_eq!(dec(indented_expected).unwrap(), a);
        // an augmented member written without prefix is not from the parent's module
        let err = error(decode_body(r#""bande":"5g""#), "unknown-element");
        assert_eq!(
            err,
            DataError::UnknownPath {
                path: son(&network(), "bande")
            }
        );
    }

    #[test]
    fn json_decode_first_level_without_prefix() {
        // exigence: RFC7951-4-MUST-2, RFC7951-4-MUST-1
        let err = error(
            dec(r#"{"reseau":{"description":"x"}}"#),
            "unknown-namespace",
        );
        assert_eq!(
            err,
            DataError::UnknownNamespace {
                space: String::new()
            }
        );
        // even for a node of a module the schema knows
        let err = error(dec(r#"{"supplement":{"note":"x"}}"#), "unknown-namespace");
        assert_eq!(
            err,
            DataError::UnknownNamespace {
                space: String::new()
            }
        );
    }

    #[test]
    fn json_decode_unknown_module() {
        // exigence: RFC7951-4-MUST-1
        let err = error(
            dec(r#"{"module-inconnu:reseau":{"description":"x"}}"#),
            "unknown-namespace",
        );
        assert_eq!(
            err,
            DataError::UnknownNamespace {
                space: "module-inconnu".to_owned()
            }
        );
        // under a known parent, an unknown module is refused likewise
        let err = error(decode_body(r#""autre-module:truc":1"#), "unknown-namespace");
        assert_eq!(
            err,
            DataError::UnknownNamespace {
                space: "autre-module".to_owned()
            }
        );
        // with `Ignore`, the member is returned in the ignored list
        let (tree, ignored_fields) = decode_json_detailed(
            &ctx(),
            br#"{"module-inconnu:reseau":{"a":1},"ex-reseau:reseau":{"description":"x"}}"#,
            &JsonDecodingContext::Data,
            &opts_ignore(),
        )
        .unwrap();
        assert_eq!(tree, tree_text(&son(&network(), "description"), "x"));
        assert_eq!(
            ignored_fields,
            vec![ElementIgnore {
                parent: DataPath::root(),
                space: "module-inconnu".to_owned(),
                name: "reseau".to_owned(),
                is_attribute: false,
            }]
        );
    }

    #[test]
    fn json_decode_unknown_member() {
        // exigence: RFC7951-8-SHOULD-1
        let err = error(decode_body(r#""inconnu":"x""#), "unknown-element");
        assert_eq!(
            err,
            DataError::UnknownPath {
                path: son(&network(), "inconnu")
            }
        );
        // further down the tree, the path goes up to the unknown step
        let err = error(decode_body(r#""resolveur":{"zzz":1}"#), "unknown-element");
        assert_eq!(
            err,
            DataError::UnknownPath {
                path: son(&son(&network(), "resolveur"), "zzz")
            }
        );
        // with `Ignore`: the member and all its content are ignored and listed
        let (tree, ignored_fields) = decode_json_detailed(
            &ctx(),
            body(r#""description":"x","inconnu":{"a":[1,2,{"b":null}]}"#).as_bytes(),
            &JsonDecodingContext::Data,
            &opts_ignore(),
        )
        .unwrap();
        assert_eq!(tree, tree_text(&son(&network(), "description"), "x"));
        assert_eq!(
            ignored_fields,
            vec![ElementIgnore {
                parent: network(),
                space: R.to_owned(),
                name: "inconnu".to_owned(),
                is_attribute: false,
            }]
        );
        // with `Reject`, the detailed list does not exist: the call fails in the same way
        let r = decode_json_detailed(
            &ctx(),
            body(r#""inconnu":1"#).as_bytes(),
            &JsonDecodingContext::Data,
            &opts(),
        );
        assert_eq!(r.unwrap_err().netconf_label(), "unknown-element");
    }

    #[test]
    fn json_decode_unnecessary_qualification() {
        // exigence: RFC7951-4-MUST-3
        let expected = tree_text(&son(&network(), "description"), "x");
        let lu = dec(r#"{"ex-reseau:reseau":{"ex-reseau:description":"x"}}"#).unwrap();
        assert_eq!(lu, expected);
        // rewritten in the simple form
        assert_eq!(enc_short(&lu), r#"{"ex-reseau:reseau":{"description":"x"}}"#);
    }

    // ------------------------------------------------------------- nodes (§5)

    #[test]
    fn json_decode_invalid_utf8() {
        // exigence: RFC7951-5-MUST-1
        let mut bytes = br#"{"ex-reseau:reseau":{"description":""#.to_vec();
        bytes.extend_from_slice(&[0xff, 0xfe]);
        bytes.extend_from_slice(br#""}}"#);
        let r = decoder_json(&ctx(), &bytes, &JsonDecodingContext::Data, &opts());
        let err = error(r, "malformed-message");
        assert!(
            matches!(err, DataError::JsonMalformed { .. }),
            "JsonMalForme attendue, obtenu {err:?}"
        );
        let r = decoder_json(&ctx(), &[0xff], &JsonDecodingContext::Data, &opts());
        assert!(matches!(r.unwrap_err(), DataError::JsonMalformed { .. }));
        // a UTF-8 BOM is tolerated
        let mut with_bom = vec![0xef, 0xbb, 0xbf];
        with_bom.extend_from_slice(body(r#""description":"é""#).as_bytes());
        let lu = decoder_json(&ctx(), &with_bom, &JsonDecodingContext::Data, &opts()).unwrap();
        assert_eq!(lu, tree_text(&son(&network(), "description"), "é"));
    }

    #[test]
    fn json_leaf_list_user_order() {
        // exigence: RFC7951-5.3-MUST-1
        let mut a = empty();
        for v in ["z", "a", "m"] {
            set(&mut a, &network().join(evnt(R, "serveur", v)), chain(v));
        }
        let text = r#"{"ex-reseau:reseau":{"serveur":["z","a","m"]}}"#;
        assert_eq!(enc_short(&a), text);
        let lu = dec(text).unwrap();
        assert_eq!(lu, a);
        assert_eq!(enc_short(&lu), text);
        // another order is another tree (I6): the decoder does not sort
        let other = dec(r#"{"ex-reseau:reseau":{"serveur":["a","m","z"]}}"#).unwrap();
        assert_ne!(other, a);
        assert_eq!(
            enc_short(&other),
            r#"{"ex-reseau:reseau":{"serveur":["a","m","z"]}}"#
        );
    }

    #[test]
    fn json_list_user_order() {
        // exigence: RFC7951-5.4-MUST-1
        let mut a = empty();
        for (seq, action) in [("30", Some("a")), ("10", Some("b")), ("20", None)] {
            let c = rule(seq);
            mk(&mut a, &c);
            if let Some(t) = action {
                txt(&mut a, &son(&c, "action"), t);
            }
        }
        let text = concat!(
            r#"{"ex-reseau:reseau":{"regle":["#,
            r#"{"seq":30,"action":"a"},{"seq":10,"action":"b"},{"seq":20}]}}"#
        );
        assert_eq!(enc_short(&a), text);
        let lu = dec(text).unwrap();
        assert_eq!(lu, a);
        assert_eq!(enc_short(&lu), text);
        let sorted = dec(&body(
            r#""regle":[{"seq":10,"action":"b"},{"seq":20},{"seq":30,"action":"a"}]"#,
        ))
        .unwrap();
        assert_ne!(sorted, a);
    }

    #[test]
    fn json_list_stable_system_order() {
        // exigence: RFC7951-5.4-MUST-1
        let mut a = empty();
        mk(&mut a, &ifc("eth1"));
        mk(&mut a, &ifc("eth0"));
        let expected = r#"{"ex-reseau:reseau":{"interface":[{"nom":"eth0"},{"nom":"eth1"}]}}"#;
        assert_eq!(enc_short(&a), expected);
        // same tree built in the other order: same bytes
        let mut b = empty();
        mk(&mut b, &ifc("eth0"));
        mk(&mut b, &ifc("eth1"));
        assert_eq!(enc_short(&b), expected);
        // a document in disorder reads back as a sorted tree and is rewritten sorted
        let disorder = dec(&body(r#""interface":[{"nom":"eth1"},{"nom":"eth0"}]"#)).unwrap();
        assert_eq!(disorder, a);
        assert_eq!(enc_short(&disorder), expected);
        // leaf-list `ordered-by system`: sorted
        let mut c = empty();
        for v in ["b", "a"] {
            set(&mut c, &network().join(evnt(R, "etiquette", v)), chain(v));
        }
        assert_eq!(enc_short(&c), r#"{"ex-reseau:reseau":{"etiquette":["a","b"]}}"#);
    }

    #[test]
    fn json_decode_entry_without_key() {
        // exigence: RFC7950-8.1-MUST-7
        let err = error(
            decode_body(r#""interface":[{"mtu":1500}]"#),
            "missing-element",
        );
        match err {
            DataError::MissingKeys { path, keys } => {
                assert_eq!(keys, vec!["nom".to_owned()]);
                assert_eq!(
                    path.last_step().map(|p| p.name.as_str()),
                    Some("interface")
                );
            }
            other => panic!("ClesManquantes attendue, obtenu {other:?}"),
        }
        // two-key list: only the missing key is named, in the order of `key`
        let err = error(
            decode_body(r#""voisin":[{"adresse":"10.0.0.1","poids":3}]"#),
            "missing-element",
        );
        match err {
            DataError::MissingKeys { keys, .. } => {
                assert_eq!(keys, vec!["vrf".to_owned()]);
            }
            other => panic!("ClesManquantes attendue, obtenu {other:?}"),
        }
        // keys may be anywhere in the object
        let mut expected = empty();
        set(
            &mut expected,
            &son(&ifc("eth0"), "mtu"),
            DataValue::Uint16(1500),
        );
        let lu = decode_body(r#""interface":[{"mtu":1500,"nom":"eth0"}]"#).unwrap();
        assert_eq!(lu, expected);
    }

    #[test]
    fn json_empty_container_and_presence() {
        // exigence: BRIEF-TEST-1
        let mut a = empty();
        mk(&mut a, &son(&network(), "secours"));
        assert_eq!(enc_short(&a), r#"{"ex-reseau:reseau":{"secours":{}}}"#);
        let lu = dec(r#"{"ex-reseau:reseau":{"secours":{}}}"#).unwrap();
        assert_eq!(lu, a);
        assert!(lu.obtain(&son(&network(), "secours")).is_some());
        // empty tree: `{}`, round trip
        assert_eq!(enc_short(&empty()), "{}");
        assert_eq!(dec("{}").unwrap(), empty());
        assert_eq!(dec(" \n{ } \n").unwrap(), empty());
        // an object where the node is a leaf, an array where there is no list
        incompatible_kind(decode_body(r#""description":{}"#));
        incompatible_kind(decode_body(r#""secours":[]"#));
        incompatible_kind(decode_body(r#""secours":"x""#));
    }

    #[test]
    fn json_decode_anyxml_refused() {
        // exigence: RFC7951-8-SHOULD-1
        // exigence-na: RFC7951-5.6-MUST-1 anyxml not representable in ArbreDonnees
        incompatible_kind(decode_body(r#""libre-d":{"a":1}"#));
        incompatible_kind(decode_body(r#""libre-x":{"a":1}"#));
        incompatible_kind(decode_body(r#""libre-x":"texte""#));
        // the refusal does not depend on the position of the member
        incompatible_kind(decode_body(r#""description":"x","libre-d":{}"#));
        // direct assertion for the gate (the helpers above check the kind of error)
        assert!(decode_body(r#""libre-x":{"a":1}"#).is_err());
    }

    #[test]
    fn json_decode_duplicate_member() {
        // exigence: RFC7951-8-SHOULD-1
        let err = error(
            decode_body(r#""description":"a","description":"b""#),
            "malformed-message",
        );
        assert_eq!(
            err,
            DataError::DuplicateJsonMember {
                path: network(),
                name: "description".to_owned()
            }
        );
        // at top level: root path, name as written
        let err = error(
            dec(r#"{"ex-reseau:reseau":{"mtu":1},"ex-reseau:reseau":{"mtu":2}}"#),
            "malformed-message",
        );
        assert_eq!(
            err,
            DataError::DuplicateJsonMember {
                path: DataPath::root(),
                name: "ex-reseau:reseau".to_owned()
            }
        );
        // the same node under two spellings is not the same member name
        let err = error(decode_body(r#""mtu":1,"ex-reseau:mtu":2"#), "bad-element");
        assert!(
            matches!(err, DataError::DuplicatedItem { .. }),
            "ElementDuplique attendue, obtenu {err:?}"
        );
        // same value twice in a leaf-list, same entry twice in a list
        let err = error(decode_body(r#""etiquette":["a","a"]"#), "bad-element");
        assert!(matches!(err, DataError::DuplicatedItem { .. }));
        let err = error(
            decode_body(r#""interface":[{"nom":"eth0"},{"nom":"eth0"}]"#),
            "bad-element",
        );
        assert!(matches!(err, DataError::DuplicatedItem { .. }));
    }

    #[test]
    fn json_metadata_at() {
        // exigence: RFC8040-4.8.9-MUST-6
        let mtu = son(&network(), "mtu");
        // marked leaf
        let lu = decode_with(
            &body(&format!(r#""@mtu":{DEFAULT},"mtu":1500"#)),
            &opts_default(),
        )
        .unwrap();
        assert!(lu.obtain(&mtu).unwrap().is_default());
        assert_eq!(value_of(&lu, &mtu), Some(DataValue::Uint16(1500)));
        // `default: false`: accepted, the node is not marked
        let bogus = decode_with(
            &body(r#""@mtu":{"ietf-netconf-with-defaults:default":false},"mtu":1500"#),
            &opts_default(),
        )
        .unwrap();
        assert!(!bogus.obtain(&mtu).unwrap().is_default());
        // the member "@mtu" may follow "mtu"
        let after = decode_with(
            &body(&format!(r#""mtu":1500,"@mtu":{DEFAULT}"#)),
            &opts_default(),
        )
        .unwrap();
        assert!(after.obtain(&mtu).unwrap().is_default());

        // leaf-list: parallel array, `null` for an unmarked element
        let dns = son(&son(&network(), "resolveur"), "dns");
        let dns_text = body(&format!(
            r#""mtu":9000,"resolveur":{{"@dns":[{DEFAULT},null],"dns":["1.1.1.1","8.8.8.8"]}}"#
        ));
        let lu = decode_with(&dns_text, &opts_default()).unwrap();
        assert!(
            lu.obtain(&dns.parent().unwrap().join(evnt(R, "dns", "1.1.1.1")))
                .unwrap()
                .is_default()
        );
        assert!(
            !lu.obtain(&dns.parent().unwrap().join(evnt(R, "dns", "8.8.8.8")))
                .unwrap()
                .is_default()
        );
        // written in `report-all-tagged` mode, the parallel array comes back identical
        let brand = mode(DefaultMode::ReportAllBrands);
        let rewritten = encoder_json(&lu, &brand);
        assert_eq!(
            rewritten,
            body(&format!(
                r#""mtu":9000,"resolveur":{{"@dns":[{DEFAULT},null],"dns":["1.1.1.1","8.8.8.8"]}}"#
            ))
        );
        // no element marked: no "@dns" member
        let none = decode_with(
            &body(r#""mtu":9000,"resolveur":{"dns":["8.8.8.8"]}"#),
            &opts_default(),
        )
        .unwrap();
        assert_eq!(
            encoder_json(&none, &brand),
            body(r#""mtu":9000,"resolveur":{"dns":["8.8.8.8"]}"#)
        );

        // refusal
        let invalid = |members: &str| decode_with(&body(members), &opts_default());
        // array of different length
        incompatible_kind(invalid(&format!(
            r#""resolveur":{{"@dns":[{DEFAULT}],"dns":["1.1.1.1","9.9.9.9"]}}"#
        )));
        // element that is neither null nor an object; array on a leaf; object on a list
        incompatible_kind(invalid(r#""resolveur":{"@dns":[1],"dns":["1.1.1.1"]}"#));
        incompatible_kind(invalid(&format!(r#""@mtu":[{DEFAULT}],"mtu":1500"#)));
        incompatible_kind(invalid(&format!(
            r#""resolveur":{{"@dns":{DEFAULT},"dns":["1.1.1.1"]}}"#
        )));
        // "@nom" without "nom"
        let err = error(invalid(&format!(r#""@mtu":{DEFAULT}"#)), "unknown-element");
        assert!(matches!(err, DataError::UnknownPath { .. }));
        // `default` that is not a boolean
        value_invalid(invalid(
            r#""@mtu":{"ietf-netconf-with-defaults:default":"oui"},"mtu":1500"#,
        ));
        // `default: true` on a value that is not an effective default
        value_invalid(invalid(&format!(r#""@mtu":{DEFAULT},"mtu":9000"#)));

        // without `metadata_default`, `default` is an unknown metadata
        let text = body(&format!(r#""@mtu":{DEFAULT},"mtu":1500"#));
        let err = error(dec(&text), "unknown-attribute");
        assert!(
            matches!(err, DataError::UnknownAttribute { .. }),
            "AttributInconnu attendue, obtenu {err:?}"
        );
        if let DataError::UnknownAttribute { path, .. } = err {
            assert_eq!(path, mtu);
        }
        let ignore = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            metadata_default: false,
            ..JsonDecodingOptions::default()
        };
        let (tree, ignored_fields) = decode_json_detailed(
            &ctx(),
            text.as_bytes(),
            &JsonDecodingContext::Data,
            &ignore,
        )
        .unwrap();
        assert!(!tree.obtain(&mtu).unwrap().is_default());
        assert_eq!(ignored_fields.len(), 1);
        assert!(ignored_fields[0].is_attribute);

        // any other metadata: rejected, or returned as ignored
        let other = body(r#""@mtu":{"autre-module:truc":1},"mtu":1500"#);
        let err = error(decode_with(&other, &opts_default()), "unknown-attribute");
        assert!(matches!(err, DataError::UnknownAttribute { .. }));
        let (tree, ignored_fields) = decode_json_detailed(
            &ctx(),
            other.as_bytes(),
            &JsonDecodingContext::Data,
            &JsonDecodingOptions {
                unknown_fields: Unknowns::Ignore,
                metadata_default: true,
                ..JsonDecodingOptions::default()
            },
        )
        .unwrap();
        assert_eq!(value_of(&tree, &mtu), Some(DataValue::Uint16(1500)));
        assert_eq!(
            ignored_fields,
            vec![ElementIgnore {
                parent: mtu.clone(),
                space: "autre-module".to_owned(),
                name: "truc".to_owned(),
                is_attribute: true,
            }]
        );
        // the "@" member (metadata of the parent object) is an unknown metadata
        let err = error(
            decode_with(&body(r#""@":{"autre-module:truc":1}"#), &opts_default()),
            "unknown-attribute",
        );
        assert!(matches!(err, DataError::UnknownAttribute { .. }));
    }

    // -------------------------------------------------------------- types (§6)

    #[test]
    fn json_numbers_and_strings_64_bits() {
        // exigence: BRIEF-TEST-1
        let mut a = empty();
        let r = network();
        set(&mut a, &son(&r, "mtu"), DataValue::Uint16(9000));
        set(&mut a, &son(&r, "debit"), DataValue::Uint64(9_000_000_000));
        set(&mut a, &son(&r, "delta"), DataValue::Int64(-9_000_000_000));
        set(
            &mut a,
            &son(&r, "ratio"),
            DataValue::Decimal64 {
                mantissa: 350,
                digits: 2,
            },
        );
        set(&mut a, &son(&r, "petit"), DataValue::Int8(-5));
        set(&mut a, &son(&r, "moyen"), DataValue::Int16(-300));
        set(&mut a, &son(&r, "signe"), DataValue::Int32(-70_000));
        set(&mut a, &son(&r, "octet"), DataValue::Uint8(200));
        set(&mut a, &son(&r, "compte"), DataValue::Uint32(4_000_000_000));
        let text = concat!(
            r#"{"ex-reseau:reseau":{"mtu":9000,"debit":"9000000000","delta":"-9000000000","#,
            r#""ratio":"3.5","petit":-5,"moyen":-300,"signe":-70000,"octet":200,"#,
            r#""compte":4000000000}}"#
        );
        assert_eq!(enc_short(&a), text);
        assert_eq!(dec(text).unwrap(), a);
        // type bounds
        let bounds = tree_value(&son(&r, "debit"), DataValue::Uint64(u64::MAX));
        assert_eq!(
            enc_short(&bounds),
            r#"{"ex-reseau:reseau":{"debit":"18446744073709551615"}}"#
        );
        assert_eq!(dec(&enc_short(&bounds)).unwrap(), bounds);
        let min = tree_value(&son(&r, "delta"), DataValue::Int64(i64::MIN));
        assert_eq!(
            enc_short(&min),
            r#"{"ex-reseau:reseau":{"delta":"-9223372036854775808"}}"#
        );
        assert_eq!(dec(&enc_short(&min)).unwrap(), min);
        let small = decode_body(r#""petit":-128,"octet":255,"mtu":65535"#).unwrap();
        assert_eq!(
            value_of(&small, &son(&r, "petit")),
            Some(DataValue::Int8(-128))
        );
        assert_eq!(
            value_of(&small, &son(&r, "octet")),
            Some(DataValue::Uint8(255))
        );
        assert_eq!(
            value_of(&small, &son(&r, "mtu")),
            Some(DataValue::Uint16(65535))
        );
    }

    #[test]
    fn json_decode_int64_as_number_refused() {
        // exigence: RFC7950-8.1-MUST-6
        value_invalid(decode_body(r#""debit":5"#));
        value_invalid(decode_body(r#""delta":-5"#));
        value_invalid(decode_body(r#""ratio":3.5"#));
        // the string is the expected form
        let lu = decode_body(r#""debit":"5","delta":"-5""#).unwrap();
        assert_eq!(
            value_of(&lu, &son(&network(), "debit")),
            Some(DataValue::Uint64(5))
        );
        assert_eq!(
            value_of(&lu, &son(&network(), "delta")),
            Some(DataValue::Int64(-5))
        );
        // and an integer of 32 bits or less, written as a string, is refused
        value_invalid(decode_body(r#""mtu":"1500""#));
        value_invalid(decode_body(r#""petit":"5""#));
    }

    #[test]
    fn json_decode_out_of_range() {
        // exigence: RFC7950-8.1-MUST-6
        value_invalid(decode_body(r#""octet":256"#));
        value_invalid(decode_body(r#""octet":-1"#));
        value_invalid(decode_body(r#""petit":128"#));
        value_invalid(decode_body(r#""petit":-129"#));
        value_invalid(decode_body(r#""mtu":70000"#));
        value_invalid(decode_body(r#""compte":4294967296"#));
        value_invalid(decode_body(r#""debit":"18446744073709551616""#));
        value_invalid(decode_body(r#""delta":"-9223372036854775809""#));
        // a non-integer number for an integer type
        value_invalid(decode_body(r#""mtu":1.5"#));
        // boolean, string or null for an integer
        value_invalid(decode_body(r#""mtu":true"#));
        value_invalid(decode_body(r#""mtu":null"#));
        // the error designates the faulty leaf
        let err = decode_body(r#""octet":256"#).unwrap_err();
        if let DataError::InvalidValue { path, .. } = err {
            assert_eq!(
                path.last_step().map(|p| p.name.as_str()),
                Some("octet")
            );
        } else {
            panic!("ValeurInvalide attendue, obtenu {err:?}");
        }
    }

    #[test]
    fn json_decode_decimal64_too_many_digits() {
        // exigence: RFC7950-8.1-MUST-6, RFC7950-9.3.2-MUST-1
        let ratio = son(&network(), "ratio");
        value_invalid(decode_body(r#""ratio":"3.567""#));
        value_invalid(decode_body(r#""ratio":"abc""#));
        value_invalid(decode_body(r#""ratio":"""#));
        // trailing zeros are accepted and the written form is canonical
        let lu = decode_body(r#""ratio":"3.50""#).unwrap();
        assert_eq!(
            value_of(&lu, &ratio),
            Some(DataValue::Decimal64 {
                mantissa: 350,
                digits: 2
            })
        );
        assert_eq!(enc_short(&lu), r#"{"ex-reseau:reseau":{"ratio":"3.5"}}"#);
        // at least one digit on each side of the decimal point, without superfluous trailing zero
        let integer = tree_value(
            &ratio,
            DataValue::Decimal64 {
                mantissa: 300,
                digits: 2,
            },
        );
        assert_eq!(enc_short(&integer), r#"{"ex-reseau:reseau":{"ratio":"3.0"}}"#);
        let small = tree_value(
            &ratio,
            DataValue::Decimal64 {
                mantissa: 50,
                digits: 2,
            },
        );
        assert_eq!(enc_short(&small), r#"{"ex-reseau:reseau":{"ratio":"0.5"}}"#);
        let negative = tree_value(
            &ratio,
            DataValue::Decimal64 {
                mantissa: -5,
                digits: 2,
            },
        );
        assert_eq!(enc_short(&negative), r#"{"ex-reseau:reseau":{"ratio":"-0.05"}}"#);
        assert_eq!(dec(&enc_short(&negative)).unwrap(), negative);
    }

    #[test]
    fn json_boolean_strict() {
        // exigence: RFC7950-8.1-MUST-6
        let active = son(&network(), "actif");
        let is_true = decode_body(r#""actif":true"#).unwrap();
        assert_eq!(value_of(&is_true, &active), Some(DataValue::Boolean(true)));
        assert_eq!(enc_short(&is_true), r#"{"ex-reseau:reseau":{"actif":true}}"#);
        let bogus = decode_body(r#""actif":false"#).unwrap();
        assert_eq!(value_of(&bogus, &active), Some(DataValue::Boolean(false)));
        assert_eq!(enc_short(&bogus), r#"{"ex-reseau:reseau":{"actif":false}}"#);
        value_invalid(decode_body(r#""actif":"true""#));
        value_invalid(decode_body(r#""actif":"false""#));
        value_invalid(decode_body(r#""actif":1"#));
        value_invalid(decode_body(r#""actif":0"#));
        value_invalid(decode_body(r#""actif":null"#));
    }

    #[test]
    fn json_enumeration_name() {
        // exigence: RFC7950-8.1-MUST-6
        let mode_child = son(&network(), "mode");
        let lu = decode_body(r#""mode":"manuel""#).unwrap();
        assert_eq!(
            value_of(&lu, &mode_child),
            Some(DataValue::Enumeration("manuel".to_owned()))
        );
        assert_eq!(enc_short(&lu), r#"{"ex-reseau:reseau":{"mode":"manuel"}}"#);
        value_invalid(decode_body(r#""mode":"inconnu""#));
        value_invalid(decode_body(r#""mode":1"#));
        value_invalid(decode_body(r#""mode":true"#));
    }

    #[test]
    fn json_bits_names_separated() {
        // exigence: RFC7950-8.1-MUST-6
        let options = son(&network(), "options");
        let expected = DataValue::Bits(vec!["rapide".to_owned(), "chiffre".to_owned()]);
        let lu = decode_body(r#""options":"rapide chiffre""#).unwrap();
        assert_eq!(value_of(&lu, &options), Some(expected.clone()));
        assert_eq!(
            enc_short(&lu),
            r#"{"ex-reseau:reseau":{"options":"rapide chiffre"}}"#
        );
        // read back sorted by position
        let inverse = decode_body(r#""options":"chiffre rapide""#).unwrap();
        assert_eq!(value_of(&inverse, &options), Some(expected));
        assert_eq!(
            value_of(&decode_body(r#""options":"chiffre""#).unwrap(), &options),
            Some(DataValue::Bits(vec!["chiffre".to_owned()]))
        );
        value_invalid(decode_body(r#""options":"rapide zzz""#));
        value_invalid(decode_body(r#""options":["rapide"]"#));
        value_invalid(decode_body(r#""options":1"#));
    }

    #[test]
    fn json_binary_base64() {
        // exigence: RFC7950-8.1-MUST-6
        let key = son(&network(), "cle-publique");
        let lu = decode_body(r#""cle-publique":"AQID""#).unwrap();
        assert_eq!(value_of(&lu, &key), Some(DataValue::Binary(vec![1, 2, 3])));
        assert_eq!(enc_short(&lu), r#"{"ex-reseau:reseau":{"cle-publique":"AQID"}}"#);
        let a = tree_value(&key, DataValue::Binary(vec![0, 255, 16, 32]));
        assert_eq!(dec(&enc_short(&a)).unwrap(), a);
        value_invalid(decode_body(r#""cle-publique":"!!!!""#));
        value_invalid(decode_body(r#""cle-publique":"A Q""#));
        value_invalid(decode_body(r#""cle-publique":12"#));
    }

    #[test]
    fn json_empty_array_null() {
        // exigence: RFC7950-8.1-MUST-6
        let burst = son(&network(), "rafale");
        let mut a = empty();
        mk(&mut a, &burst);
        assert_eq!(enc_short(&a), r#"{"ex-reseau:reseau":{"rafale":[null]}}"#);
        let lu = decode_body(r#""rafale":[null]"#).unwrap();
        assert_eq!(lu, a);
        assert_eq!(value_of(&lu, &burst), Some(DataValue::Empty));
        value_invalid(decode_body(r#""rafale":null"#));
        value_invalid(decode_body(r#""rafale":[]"#));
        value_invalid(decode_body(r#""rafale":[null,null]"#));
        value_invalid(decode_body(r#""rafale":true"#));
    }

    #[test]
    fn json_identityref_other_module_qualified() {
        // exigence: RFC7951-6.8-MUST-1
        let child_type = son(&network(), "type");
        let copper = tree_value(
            &child_type,
            DataValue::Identityref(Identity::new_value(X, "cuivre")),
        );
        assert_eq!(
            enc_short(&copper),
            r#"{"ex-reseau:reseau":{"type":"ex-extra:cuivre"}}"#
        );
        assert_eq!(dec(&enc_short(&copper)).unwrap(), copper);
        // an identity of the leaf's module is also written qualified
        let fibre = tree_value(
            &child_type,
            DataValue::Identityref(Identity::new_value(R, "fibre")),
        );
        assert_eq!(
            enc_short(&fibre),
            r#"{"ex-reseau:reseau":{"type":"ex-reseau:fibre"}}"#
        );
        // simple form of an identity of another module: refused
        value_invalid(decode_body(r#""type":"cuivre""#));
        // unknown identity, unknown module, module prefix instead of the name
        value_invalid(decode_body(r#""type":"ex-reseau:zzz""#));
        value_invalid(decode_body(r#""type":"nope:fibre""#));
        value_invalid(decode_body(r#""type":"exe:cuivre""#));
        // an identity not derived from the base
        value_invalid(decode_body(r#""type":"ex-reseau:media2""#));
        value_invalid(decode_body(r#""type":5"#));
    }

    #[test]
    fn json_identityref_same_module_accepted() {
        // exigence: RFC7951-6.8-MUST-1
        let child_type = son(&network(), "type");
        let expected = tree_value(
            &child_type,
            DataValue::Identityref(Identity::new_value(R, "fibre")),
        );
        let simple = decode_body(r#""type":"fibre""#).unwrap();
        assert_eq!(simple, expected);
        let qualified = decode_body(r#""type":"ex-reseau:fibre""#).unwrap();
        assert_eq!(qualified, expected);
        // always rewritten qualified
        assert_eq!(
            enc_short(&simple),
            r#"{"ex-reseau:reseau":{"type":"ex-reseau:fibre"}}"#
        );
    }

    #[test]
    fn json_instance_identifier_modules() {
        // exigence: BRIEF-TEST-1
        let target = son(&network(), "cible");
        // keys in a predicate
        let a = tree_text(&target, "/ex-reseau:reseau/interface[nom='eth0']");
        let text = r#"{"ex-reseau:reseau":{"cible":"/ex-reseau:reseau/interface[nom='eth0']"}}"#;
        assert_eq!(enc_short(&a), text);
        assert_eq!(dec(text).unwrap(), a);
        // simple step in the same module, module name at change of module
        let b = tree_text(&target, "/ex-reseau:reseau/interface[nom='eth0']/mtu");
        assert_eq!(
            enc_short(&b),
            r#"{"ex-reseau:reseau":{"cible":"/ex-reseau:reseau/interface[nom='eth0']/mtu"}}"#
        );
        let c = tree_text(&target, "/ex-reseau:reseau/ex-extra:bande");
        assert_eq!(
            enc_short(&c),
            r#"{"ex-reseau:reseau":{"cible":"/ex-reseau:reseau/ex-extra:bande"}}"#
        );
        assert_eq!(dec(&enc_short(&c)).unwrap(), c);
        // the decoder accepts the qualified form at each step, and rewrites it minimal
        let verbose = body(
            r#""cible":"/ex-reseau:reseau/ex-reseau:interface[ex-reseau:nom='eth0']/ex-reseau:mtu""#,
        );
        let lu = dec(&verbose).unwrap();
        assert_eq!(lu, b);
        assert_eq!(enc_short(&lu), enc_short(&b));
        // schema prefix (exr) instead of the module name: refused
        value_invalid(decode_body(r#""cible":"/exr:reseau/interface[nom='eth0']""#));
        // path that designates nothing in the schema
        value_invalid(decode_body(r#""cible":"/ex-reseau:reseau/zzz""#));
        value_invalid(decode_body(r#""cible":12"#));
    }

    #[test]
    fn json_union_per_json_type() {
        // exigence: RFC7951-6.10-MUST-1
        let value_child = son(&network(), "valeur");
        // union `uint8 | string`
        let count = decode_body(r#""valeur":7"#).unwrap();
        assert_eq!(value_of(&count, &value_child), Some(DataValue::Uint8(7)));
        assert_eq!(enc_short(&count), r#"{"ex-reseau:reseau":{"valeur":7}}"#);
        let text = decode_body(r#""valeur":"haut""#).unwrap();
        assert_eq!(value_of(&text, &value_child), Some(chain("haut")));
        assert_eq!(enc_short(&text), r#"{"ex-reseau:reseau":{"valeur":"haut"}}"#);
        // a number does not suit member `string`, a boolean suits none
        value_invalid(decode_body(r#""valeur":300"#));
        value_invalid(decode_body(r#""valeur":true"#));
        value_invalid(decode_body(r#""valeur":1.5"#));
        value_invalid(decode_body(r#""valeur":null"#));

        // union `string{pattern} | uint8`: the received JSON type counts, not only the text
        let per = son(&network(), "selon");
        let count = decode_body(r#""selon":7"#).unwrap();
        assert_eq!(value_of(&count, &per), Some(DataValue::Uint8(7)));
        assert_eq!(enc_short(&count), r#"{"ex-reseau:reseau":{"selon":7}}"#);
        let text = decode_body(r#""selon":"abc""#).unwrap();
        assert_eq!(value_of(&text, &per), Some(chain("abc")));
        // the string "7" suits neither the pattern of member `string`, nor member `uint8`
        // (which wants a JSON number): refused
        value_invalid(decode_body(r#""selon":"7""#));
        value_invalid(decode_body(r#""selon":"ABC""#));
        value_invalid(decode_body(r#""selon":256"#));
    }

    #[test]
    fn json_leafref_as_target() {
        // exigence: BRIEF-TEST-1
        let link = son(&network(), "lien");
        // `../mtu` is a uint16: JSON number
        let a = tree_value(&link, DataValue::Uint16(1500));
        assert_eq!(enc_short(&a), r#"{"ex-reseau:reseau":{"lien":1500}}"#);
        assert_eq!(dec(&enc_short(&a)).unwrap(), a);
        value_invalid(decode_body(r#""lien":"1500""#));
        value_invalid(decode_body(r#""lien":70000"#));
        // `../description` is a string
        let link_text = son(&network(), "lien-texte");
        let b = tree_value(&link_text, chain("coeur"));
        assert_eq!(enc_short(&b), r#"{"ex-reseau:reseau":{"lien-texte":"coeur"}}"#);
        assert_eq!(dec(&enc_short(&b)).unwrap(), b);
        value_invalid(decode_body(r#""lien-texte":5"#));
    }

    #[test]
    fn json_string_unicode_escapes() {
        // exigence: BRIEF-TEST-1
        let description = son(&network(), "description");
        let value = "a\"b\\c\n\t\r/é€😀";
        let a = tree_value(&description, chain(value));
        let text = enc_short(&a);
        // only `"`, `\` and control characters are escaped; the rest is written in UTF-8
        assert_eq!(
            text,
            "{\"ex-reseau:reseau\":{\"description\":\"a\\\"b\\\\c\\n\\t\\r/é€😀\"}}"
        );
        assert_eq!(dec(&text).unwrap(), a);
        // the decoder also accepts \u escapes and surrogate pairs
        let escaped = body(r#""description":"aé😀\/A""#);
        assert_eq!(
            value_of(&dec(&escaped).unwrap(), &description),
            Some(chain("aé😀/A"))
        );
        // empty string
        let empty_child = tree_value(&description, chain(""));
        assert_eq!(enc_short(&empty_child), r#"{"ex-reseau:reseau":{"description":""}}"#);
        assert_eq!(dec(&enc_short(&empty_child)).unwrap(), empty_child);
        value_invalid(decode_body(r#""description":5"#));
        value_invalid(decode_body(r#""description":true"#));
        value_invalid(decode_body(r#""description":null"#));
    }

    // ----------------------------------------------- contexts and default values

    #[test]
    fn json_context_resource() {
        // exigence: RFC7951-4-MUST-2, RFC8040-4.4.1-MUST-1
        // container node
        let target = JsonDecodingContext::Resource(network());
        let lu = dec_ctx(r#"{"ex-reseau:reseau":{"description":"x"}}"#, &target).unwrap();
        assert_eq!(lu, tree_text(&son(&network(), "description"), "x"));

        // list entry: the returned tree is complete from the root, ancestors included
        let entry = JsonDecodingContext::Resource(ifc("eth0"));
        let lu = dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"eth0","mtu":9000}]}"#,
            &entry,
        )
        .unwrap();
        assert_eq!(
            lu,
            tree_value(&son(&ifc("eth0"), "mtu"), DataValue::Uint16(9000))
        );
        assert!(lu.obtain(&network()).is_some());
        // body keys different from those of the path
        value_invalid(dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"eth1","mtu":9000}]}"#,
            &entry,
        ));
        // list array that does not have exactly one element
        incompatible_kind(dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"eth0"},{"nom":"eth0"}]}"#,
            &entry,
        ));
        incompatible_kind(dec_ctx(r#"{"ex-reseau:interface":[]}"#, &entry));

        // leaf
        let leaf = JsonDecodingContext::Resource(son(&network(), "mtu"));
        let lu = dec_ctx(r#"{"ex-reseau:mtu":9000}"#, &leaf).unwrap();
        assert_eq!(
            lu,
            tree_value(&son(&network(), "mtu"), DataValue::Uint16(9000))
        );
        // leaf-list entry: the body value is that of the path
        let entry_f = JsonDecodingContext::Resource(network().join(evnt(R, "serveur", "a")));
        let lu = dec_ctx(r#"{"ex-reseau:serveur":["a"]}"#, &entry_f).unwrap();
        assert_eq!(
            lu,
            tree_value(&network().join(evnt(R, "serveur", "a")), chain("a"))
        );
        value_invalid(dec_ctx(r#"{"ex-reseau:serveur":["b"]}"#, &entry_f));
        incompatible_kind(dec_ctx(r#"{"ex-reseau:serveur":["a","a"]}"#, &entry_f));

        // a single top-level member
        incompatible_kind(dec_ctx(
            r#"{"ex-reseau:reseau":{"description":"x"},"ex-extra:supplement":{"note":"n"}}"#,
            &target,
        ));
        // wrong node: `unknown-element`
        let err = error(
            dec_ctx(r#"{"ex-extra:supplement":{"note":"n"}}"#, &target),
            "unknown-element",
        );
        assert!(matches!(err, DataError::UnknownPath { .. }));
        // top level without prefix: same rule as for `Data`
        let err = error(
            dec_ctx(r#"{"reseau":{"description":"x"}}"#, &target),
            "unknown-namespace",
        );
        assert_eq!(
            err,
            DataError::UnknownNamespace {
                space: String::new()
            }
        );
        // empty object body: zero members
        incompatible_kind(dec_ctx("{}", &target));
    }

    #[test]
    fn json_context_child() {
        // exigence: RFC8040-4.4.1-MUST-1, RFC7951-4-MUST-2
        // POST: the path is that of the parent, the body contains a direct child
        let parent = JsonDecodingContext::Child(network());
        let lu = dec_ctx(r#"{"ex-reseau:interface":[{"nom":"eth0"}]}"#, &parent).unwrap();
        let mut expected = empty();
        mk(&mut expected, &ifc("eth0"));
        assert_eq!(lu, expected);
        let lu = dec_ctx(r#"{"ex-reseau:description":"x"}"#, &parent).unwrap();
        assert_eq!(lu, tree_text(&son(&network(), "description"), "x"));
        // child of another module (augment)
        let lu = dec_ctx(r#"{"ex-extra:bande":"5g"}"#, &parent).unwrap();
        assert_eq!(lu, tree_text(&band(), "5g"));
        // child of a list entry: the returned tree carries the key taken from the path
        let sub_entry = JsonDecodingContext::Child(ifc("eth0"));
        let lu = dec_ctx(r#"{"ex-reseau:mtu":9000}"#, &sub_entry).unwrap();
        assert_eq!(
            lu,
            tree_value(&son(&ifc("eth0"), "mtu"), DataValue::Uint16(9000))
        );
        // list or leaf-list: an array of a single entry
        incompatible_kind(dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"a"},{"nom":"b"}]}"#,
            &parent,
        ));
        incompatible_kind(dec_ctx(r#"{"ex-reseau:interface":[]}"#, &parent));
        incompatible_kind(dec_ctx(r#"{"ex-reseau:etiquette":["a","b"]}"#, &parent));
        // more than one member
        incompatible_kind(dec_ctx(
            r#"{"ex-reseau:description":"x","ex-reseau:actif":true}"#,
            &parent,
        ));
        // the member is not a direct child of the parent
        let err = error(
            dec_ctx(r#"{"ex-reseau:reseau":{"description":"x"}}"#, &parent),
            "unknown-element",
        );
        assert!(matches!(err, DataError::UnknownPath { .. }));
        let err = error(
            dec_ctx(r#"{"ex-reseau:stats":{"paquets":"1"}}"#, &parent),
            "unknown-element",
        );
        assert!(matches!(err, DataError::UnknownPath { .. }));
        // operation contexts are refused by `decoder_json`
        incompatible_kind(dec_ctx(
            r#"{"ex-reseau:input":{}}"#,
            &JsonDecodingContext::OperationEntry(operation_restart()),
        ));
        incompatible_kind(dec_ctx(
            r#"{"ex-reseau:output":{}}"#,
            &JsonDecodingContext::OperationOutput(operation_restart()),
        ));
    }

    #[test]
    fn json_context_entry_output_operation() {
        // exigence: RFC8040-3.6.1-MUST-1, RFC8040-3.6.2-MUST-1
        let entry = JsonDecodingContext::OperationEntry(operation_restart());
        let read_data = dec_op(r#"{"ex-reseau:input":{"delai":5}}"#, &entry).unwrap();
        let expected_value = OperationTree {
            schema: ctx(),
            operation: operation_restart(),
            direction: OperationDirection::Entry,
            nodes: vec![NodeOperation::Leaf {
                node: node_id("/ex-reseau:redemarrer/input/delai"),
                value: DataValue::Uint8(5),
            }],
        };
        assert_eq!(read_data, expected_value);
        assert_eq!(
            encoder_operation_json(&expected_value, &compact()).unwrap(),
            r#"{"ex-reseau:input":{"delai":5}}"#
        );
        // an operation without parameter
        let without = dec_op(r#"{"ex-reseau:input":{}}"#, &entry).unwrap();
        assert!(without.nodes.is_empty());
        assert_eq!(without.direction, OperationDirection::Entry);
        assert_eq!(
            encoder_operation_json(&without, &compact()).unwrap(),
            r#"{"ex-reseau:input":{}}"#
        );

        let output = JsonDecodingContext::OperationOutput(operation_restart());
        let read_data = dec_op(r#"{"ex-reseau:output":{"etat":"ok"}}"#, &output).unwrap();
        let expected_value = OperationTree {
            schema: ctx(),
            operation: operation_restart(),
            direction: OperationDirection::Output,
            nodes: vec![NodeOperation::Leaf {
                node: node_id("/ex-reseau:redemarrer/output/etat"),
                value: chain("ok"),
            }],
        };
        assert_eq!(read_data, expected_value);
        assert_eq!(
            encoder_operation_json(&expected_value, &compact()).unwrap(),
            r#"{"ex-reseau:output":{"etat":"ok"}}"#
        );
        // input and output are not interchangeable
        assert_ne!(
            dec_op(r#"{"ex-reseau:input":{}}"#, &entry).unwrap(),
            OperationTree {
                direction: OperationDirection::Output,
                ..dec_op(r#"{"ex-reseau:input":{}}"#, &entry).unwrap()
            }
        );

        // false value, unknown member
        value_invalid(dec_op(r#"{"ex-reseau:input":{"delai":300}}"#, &entry));
        let err = error(
            dec_op(r#"{"ex-reseau:input":{"zzz":1}}"#, &entry),
            "unknown-element",
        );
        assert!(matches!(err, DataError::UnknownPath { .. }));
        // empty body: this is not JSON
        let err = error(dec_op("", &entry), "malformed-message");
        assert!(matches!(err, DataError::JsonMalformed { .. }));
        // data contexts are refused by `decoder_operation_json`
        for context in [
            JsonDecodingContext::Data,
            JsonDecodingContext::Resource(network()),
            JsonDecodingContext::Child(network()),
        ] {
            incompatible_kind(dec_op(r#"{"ex-reseau:input":{}}"#, &context));
        }
    }

    #[test]
    fn json_report_all_tagged_default() {
        // exigence: RFC8040-4.8.9-MUST-6, RFC8040-4.8.9-MUST-7, RFC6243-4.1-MUST-3
        let mtu = son(&network(), "mtu");
        let mut a = empty();
        txt(&mut a, &son(&network(), "description"), "x");
        a.define_default(&mtu, DataValue::Uint16(1500)).unwrap();
        let brand = mode(DefaultMode::ReportAllBrands);
        let expected =
            format!(r#"{{"ex-reseau:reseau":{{"description":"x","@mtu":{DEFAULT},"mtu":1500}}}}"#);
        assert_eq!(encoder_json(&a, &brand), expected);
        // the module name of the metadata is that of the "with-defaults" module
        let v: serde_json::Value = serde_json::from_str(&expected).unwrap();
        assert_eq!(
            v["ex-reseau:reseau"]["@mtu"]["ietf-netconf-with-defaults:default"],
            serde_json::Value::Bool(true)
        );
        // read back with the option, the node is marked again
        let lu = decode_with(&expected, &opts_default()).unwrap();
        assert_eq!(lu, a);
        assert!(lu.obtain(&mtu).unwrap().is_default());
        assert_eq!(encoder_json(&lu, &brand), expected);
        // a value set by a client, even equal to the default, is never marked
        let mut client = empty();
        txt(&mut client, &son(&network(), "description"), "x");
        set(&mut client, &mtu, DataValue::Uint16(1500));
        assert_eq!(
            encoder_json(&client, &brand),
            r#"{"ex-reseau:reseau":{"description":"x","mtu":1500}}"#
        );
        // the other modes never write metadata
        for m in [
            DefaultMode::ReportAll,
            DefaultMode::Reduce,
            DefaultMode::Explicit,
        ] {
            assert!(!encoder_json(&a, &mode(m)).contains('@'));
        }
        // list entry: the mark is written in the entry's object, before the leaf
        let mut b = empty();
        mk(&mut b, &ifc("eth0"));
        b.define_default(&son(&ifc("eth0"), "mtu"), DataValue::Uint16(1500))
            .unwrap();
        set(&mut b, &mtu, DataValue::Uint16(9000));
        assert_eq!(
            encoder_json(&b, &brand),
            format!(
                r#"{{"ex-reseau:reseau":{{"mtu":9000,"interface":[{{"nom":"eth0","@mtu":{DEFAULT},"mtu":1500}}]}}}}"#
            )
        );
    }

    #[test]
    fn json_modes_trim_explicit_report_all() {
        // exigence: RFC6243-3.1-MUST-1, RFC6243-3.2-MUST-1, RFC6243-3.3-MUST-1
        let mtu = son(&network(), "mtu");
        let description = son(&network(), "description");
        // A: mtu absent; B: mtu set by a client to its default value;
        // C: mtu set by the server (marked); D: mtu set to something other than the default
        let mut a = empty();
        txt(&mut a, &description, "x");
        let mut b = a.clone();
        set(&mut b, &mtu, DataValue::Uint16(1500));
        let mut c = a.clone();
        c.define_default(&mtu, DataValue::Uint16(1500)).unwrap();
        let mut d = a.clone();
        set(&mut d, &mtu, DataValue::Uint16(9000));

        let without = r#"{"ex-reseau:reseau":{"description":"x"}}"#;
        let with_default = r#"{"ex-reseau:reseau":{"description":"x","mtu":1500}}"#;
        let with_9000 = r#"{"ex-reseau:reseau":{"description":"x","mtu":9000}}"#;
        let everything = mode(DefaultMode::ReportAll);
        let reduced = mode(DefaultMode::Reduce);
        let explicit = mode(DefaultMode::Explicit);

        // report-all: all nodes, defaults included (even the one nobody wrote)
        assert_eq!(encoder_json(&a, &everything), with_default);
        assert_eq!(encoder_json(&b, &everything), with_default);
        assert_eq!(encoder_json(&c, &everything), with_default);
        assert_eq!(encoder_json(&d, &everything), with_9000);
        // trim: no node equal to its default
        assert_eq!(encoder_json(&a, &reduced), without);
        assert_eq!(encoder_json(&b, &reduced), without);
        assert_eq!(encoder_json(&c, &reduced), without);
        assert_eq!(encoder_json(&d, &reduced), with_9000);
        // explicit: what a client wrote, even equal to the default; not what the server set
        assert_eq!(encoder_json(&a, &explicit), without);
        assert_eq!(encoder_json(&b, &explicit), with_default);
        assert_eq!(encoder_json(&c, &explicit), without);
        assert_eq!(encoder_json(&d, &explicit), with_9000);
        // the default mode of the options is `explicit`
        assert_eq!(
            JsonEncodingOptions::default().defaults_mode,
            DefaultMode::Explicit
        );
        assert_eq!(enc_short(&c), without);
        // a container without `presence` that became empty disappears
        let only = tree_value(&mtu, DataValue::Uint16(1500));
        assert_eq!(encoder_json(&only, &reduced), "{}");
    }

    #[test]
    fn json_operation_entry_output_round_trip() {
        // exigence: RFC8040-3.6.1-MUST-1, RFC8040-3.6.2-MUST-1
        let entry = JsonDecodingContext::OperationEntry(operation_test());
        let text = concat!(
            r#"{"ex-reseau:input":{"delai":5,"cible":[{"id":"a","poids":3},{"id":"b"}],"#,
            r#""tag":["x","y"]}}"#
        );
        let read_data = dec_op(text, &entry).unwrap();
        assert_eq!(read_data.operation, operation_test());
        assert_eq!(read_data.direction, OperationDirection::Entry);
        assert_eq!(read_data.nodes.len(), 5);
        assert_eq!(
            read_data.nodes[0],
            NodeOperation::Leaf {
                node: node_id("/ex-reseau:reseau/interface/tester/input/delai"),
                value: DataValue::Uint8(5),
            }
        );
        let id_target = node_id("/ex-reseau:reseau/interface/tester/input/cible");
        let id_id = node_id("/ex-reseau:reseau/interface/tester/input/cible/id");
        let id_weight = node_id("/ex-reseau:reseau/interface/tester/input/cible/poids");
        match &read_data.nodes[1] {
            NodeOperation::List {
                node,
                keys,
                children,
            } => {
                assert_eq!(*node, id_target);
                assert_eq!(keys, &vec![(id_id, chain("a"))]);
                assert!(children.contains(&NodeOperation::Leaf {
                    node: id_weight,
                    value: DataValue::Uint8(3),
                }));
            }
            other => panic!("Liste attendue, obtenu {other:?}"),
        }
        match &read_data.nodes[2] {
            NodeOperation::List { node, keys, .. } => {
                assert_eq!(*node, id_target);
                assert_eq!(keys, &vec![(id_id, chain("b"))]);
            }
            other => panic!("Liste attendue, obtenu {other:?}"),
        }
        let id_tag = node_id("/ex-reseau:reseau/interface/tester/input/tag");
        assert_eq!(
            read_data.nodes[3],
            NodeOperation::ListLeaf {
                node: id_tag,
                value: chain("x"),
            }
        );
        assert_eq!(
            read_data.nodes[4],
            NodeOperation::ListLeaf {
                node: id_tag,
                value: chain("y"),
            }
        );
        // re-encoded identically
        assert_eq!(encoder_operation_json(&read_data, &compact()).unwrap(), text);
        // and indented, the text reads back as the same operation
        let indent = encoder_operation_json(&read_data, &indented()).unwrap();
        assert_eq!(dec_op(&indent, &entry).unwrap(), read_data);

        // output with a container
        let output = JsonDecodingContext::OperationOutput(operation_test());
        let output_text = r#"{"ex-reseau:output":{"resultat":{"code":0,"message":"ok"}}}"#;
        let read_data = dec_op(output_text, &output).unwrap();
        assert_eq!(
            read_data.nodes,
            vec![NodeOperation::Container {
                node: node_id("/ex-reseau:reseau/interface/tester/output/resultat"),
                children: vec![
                    NodeOperation::Leaf {
                        node: node_id("/ex-reseau:reseau/interface/tester/output/resultat/code"),
                        value: DataValue::Uint8(0),
                    },
                    NodeOperation::Leaf {
                        node: node_id(
                            "/ex-reseau:reseau/interface/tester/output/resultat/message"
                        ),
                        value: chain("ok"),
                    },
                ],
            }]
        );
        assert_eq!(read_data.direction, OperationDirection::Output);
        assert_eq!(
            encoder_operation_json(&read_data, &compact()).unwrap(),
            output_text
        );

        // unknown member in `input`, missing key, false value
        let err = error(
            dec_op(r#"{"ex-reseau:input":{"zzz":1}}"#, &entry),
            "unknown-element",
        );
        assert!(matches!(err, DataError::UnknownPath { .. }));
        let err = error(
            dec_op(r#"{"ex-reseau:input":{"cible":[{"poids":1}]}}"#, &entry),
            "missing-element",
        );
        assert!(matches!(err, DataError::MissingKeys { .. }));
        value_invalid(dec_op(r#"{"ex-reseau:input":{"delai":"5"}}"#, &entry));
    }

    // ----------------------------------------------------- limits and hostile inputs

    #[test]
    fn json_excessive_depth() {
        // exigence: BRIEF-TEST-7
        // 10,000 levels built in memory, under an unknown member that `Ignore` skips:
        // only the depth limit can refuse this document, and without stack overflow
        let deep = 10_000;
        let text = format!(
            r#"{{"ex-reseau:reseau":{{"inconnu":{}{}}}}}"#,
            "[".repeat(deep),
            "]".repeat(deep)
        );
        let err = decoder_json(
            &ctx(),
            text.as_bytes(),
            &JsonDecodingContext::Data,
            &opts_ignore(),
        )
        .unwrap_err();
        assert_eq!(err, DataError::ExcessiveDepth { limit: 256 });
        assert_eq!(err.netconf_label(), "malformed-message");
        // with `Reject`, the document is refused by a typed error, never by a crash
        let err = decoder_json(
            &ctx(),
            text.as_bytes(),
            &JsonDecodingContext::Data,
            &opts(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                DataError::ExcessiveDepth { .. } | DataError::UnknownPath { .. }
            ),
            "erreur typée attendue, obtenu {err:?}"
        );
        // depth counts objects and arrays; the top-level value is at level 1
        let text = body(r#""interface":[{"nom":"a"}]"#);
        let level_4 = JsonDecodingOptions {
            max_depth: 4,
            ..JsonDecodingOptions::default()
        };
        assert!(decode_with(&text, &level_4).is_ok());
        let level_3 = JsonDecodingOptions {
            max_depth: 3,
            ..JsonDecodingOptions::default()
        };
        let err = decode_with(&text, &level_3).unwrap_err();
        assert_eq!(err, DataError::ExcessiveDepth { limit: 3 });
        let level_1 = JsonDecodingOptions {
            max_depth: 1,
            ..JsonDecodingOptions::default()
        };
        assert!(decode_with("{}", &level_1).is_ok());
        assert_eq!(
            decode_with(&body(r#""description":"x""#), &level_1).unwrap_err(),
            DataError::ExcessiveDepth { limit: 1 }
        );
    }

    #[test]
    fn json_excessive_size() {
        // exigence: BRIEF-TEST-7
        let small = JsonDecodingOptions {
            max_size: 10,
            ..JsonDecodingOptions::default()
        };
        let text = body(r#""description":"x""#);
        let err = error(decode_with(&text, &small), "too-big");
        assert_eq!(err, DataError::ExcessiveSize { limit: 10 });
        // size is compared before any reading: a non-JSON text that is too long is "too big"
        let err = error(decode_with(&"x".repeat(1000), &small), "too-big");
        assert_eq!(err, DataError::ExcessiveSize { limit: 10 });
        // exactly at the limit: accepted
        let just = JsonDecodingOptions {
            max_size: 2,
            ..JsonDecodingOptions::default()
        };
        assert_eq!(decode_with("{}", &just).unwrap(), empty());
        let err = error(decode_with("{ }", &just), "too-big");
        assert_eq!(err, DataError::ExcessiveSize { limit: 2 });
        // default limit: 16 MiB
        assert_eq!(JsonDecodingOptions::default().max_size, 16 * 1024 * 1024);
        let mut huge = vec![b' '; 16 * 1024 * 1024 + 1];
        huge[0] = b'{';
        let r = decoder_json(&ctx(), &huge, &JsonDecodingContext::Data, &opts());
        assert_eq!(
            error(r, "too-big"),
            DataError::ExcessiveSize {
                limit: 16 * 1024 * 1024
            }
        );
    }

    #[test]
    fn json_text_malformed() {
        // exigence: BRIEF-TEST-7
        let malformed_inputs: [&str; 17] = [
            // truncated
            r#"{"ex-reseau:reseau":{"description":"a""#,
            r#"{"ex-reseau:reseau":"#,
            "{",
            // trailing comma
            r#"{"ex-reseau:reseau":{"description":"a",}}"#,
            r#"{"ex-reseau:reseau":{"etiquette":["a",]}}"#,
            // comments
            "// c\n{}",
            "{} // c",
            "/* c */ {}",
            // empty text or whitespace only
            "",
            "   \n ",
            // the top level must be an object
            "[]",
            r#""x""#,
            "42",
            "null",
            // two values, or text after the value
            "{}{}",
            "{} x",
            // single quotes and non-JSON literals
            "{'a':1}",
        ];
        for text in malformed_inputs {
            let err = dec(text).unwrap_err();
            assert!(
                matches!(err, DataError::JsonMalformed { .. }),
                "JsonMalForme attendue pour {text:?}, obtenu {err:?}"
            );
            assert_eq!(err.netconf_label(), "malformed-message");
        }
        assert!(matches!(
            dec(r#"{"ex-reseau:reseau":{"mtu":NaN}}"#).unwrap_err(),
            DataError::JsonMalformed { .. }
        ));
        // line and column: starting from 1
        let err = dec("{\n  \"ex-reseau:reseau\": x\n}").unwrap_err();
        match err {
            DataError::JsonMalformed {
                line,
                column,
                reason,
            } => {
                assert_eq!(line, 2);
                assert!(column >= 1);
                assert!(!reason.is_empty());
            }
            other => panic!("JsonMalForme attendue, obtenu {other:?}"),
        }
        match dec("{\"a\" 1}").unwrap_err() {
            DataError::JsonMalformed { line, column, .. } => {
                assert_eq!(line, 1);
                assert!(column >= 1);
            }
            other => panic!("JsonMalForme attendue, obtenu {other:?}"),
        }
        // whitespace around a valid document is allowed
        assert_eq!(dec("\n\t {} \r\n").unwrap(), empty());
    }

    #[test]
    fn json_giant_number() {
        // exigence: BRIEF-TEST-7
        value_invalid(decode_body(r#""mtu":1e999999"#));
        value_invalid(decode_body(r#""mtu":-1e999999"#));
        value_invalid(decode_body(r#""petit":1e5"#));
        value_invalid(decode_body(r#""compte":99999999999999999999999999999"#));
        value_invalid(decode_body(r#""signe":-99999999999999999999999999999"#));
        value_invalid(decode_body(&format!(r#""moyen":{}"#, "9".repeat(5000))));
        // out of the type even when the number fits in 64 bits
        value_invalid(decode_body(r#""octet":18446744073709551615"#));
        // a number for a leaf that does not want one
        value_invalid(decode_body(r#""description":1e999999"#));
        value_invalid(decode_body(r#""actif":1e999999"#));
        // direct assertion for the gate (the helpers above check the kind of error)
        assert!(decode_body(r#""mtu":1e999999"#).is_err());
    }

    // ------------------------------------------------ read errors and JSON-RPC

    #[test]
    fn json_typed_read_errors() {
        // exigence: NSO-NB-JSONRPC-02
        // a parse error is `JsonMalformed` (which JSON-RPC files under -32700)
        for text in ["", "{", "[]", "{\"a\":}"] {
            let err = dec(text).unwrap_err();
            assert!(
                matches!(err, DataError::JsonMalformed { .. }),
                "JsonMalForme attendue pour {text:?}, obtenu {err:?}"
            );
        }
        assert!(matches!(
            decoder_json(
                &ctx(),
                &[0xc3, 0x28],
                &JsonDecodingContext::Data,
                &opts()
            )
            .unwrap_err(),
            DataError::JsonMalformed { .. }
        ));
        // well-formed but wrong data is not `JsonMalformed` (invalid parameters, -32602)
        let spurious_entries = [
            decode_body(r#""mtu":"x""#),
            decode_body(r#""inconnu":1"#),
            dec(r#"{"reseau":{}}"#),
            decode_body(r#""interface":[{"mtu":1}]"#),
        ];
        for r in spurious_entries {
            let err = r.unwrap_err();
            assert!(
                !matches!(err, DataError::JsonMalformed { .. }),
                "{err:?} ne doit pas être JsonMalForme"
            );
        }
        // operations too
        let entry = JsonDecodingContext::OperationEntry(operation_restart());
        assert!(matches!(
            dec_op("{", &entry).unwrap_err(),
            DataError::JsonMalformed { .. }
        ));
    }

    // --------------------------------------------- envelope, target, stream, scope

    #[test]
    fn json_envelope_data() {
        // exigence: RFC7951-4-MUST-2
        let a = tree_text(&son(&network(), "description"), "x");
        let with = JsonEncodingOptions {
            envelope: Some(EnvelopeJson::Data),
            ..JsonEncodingOptions::default()
        };
        let envelope = r#"{"ietf-restconf:data":{"ex-reseau:reseau":{"description":"x"}}}"#;
        assert_eq!(encoder_json(&a, &with), envelope);
        assert_eq!(encoder_json(&empty(), &with), r#"{"ietf-restconf:data":{}}"#);
        // `Data` accepts the bare document and the wrapped document
        assert_eq!(dec(envelope).unwrap(), a);
        assert_eq!(dec(&enc_short(&a)).unwrap(), a);
        assert_eq!(dec(r#"{"ietf-restconf:data":{}}"#).unwrap(), empty());
        // indented
        let indented_env = JsonEncodingOptions {
            indentation: Some(2),
            envelope: Some(EnvelopeJson::Data),
            ..JsonEncodingOptions::default()
        };
        assert_eq!(
            encoder_json(&a, &indented_env),
            r#"{
  "ietf-restconf:data": {
    "ex-reseau:reseau": {
      "description": "x"
    }
  }
}"#
        );
        // the envelope must not be mixed with other members
        let err = dec(r#"{"ietf-restconf:data":{},"ex-reseau:reseau":{"mtu":1}}"#).unwrap_err();
        assert_eq!(err.netconf_label(), "bad-element");
    }

    #[test]
    fn json_encode_target() {
        // exigence: RFC7951-4-MUST-2
        let mut a = empty();
        txt(&mut a, &son(&network(), "description"), "x");
        set(&mut a, &son(&ifc("eth0"), "mtu"), DataValue::Uint16(9000));
        mk(&mut a, &ifc("eth1"));
        set(
            &mut a,
            &network().join(evnt(R, "serveur", "s1")),
            chain("s1"),
        );
        txt(&mut a, &band(), "5g");
        txt(&mut a, &son(&son(&ifc("eth0"), "stats"), "paquets"), "12");

        // a single top-level member, qualified, the designated node
        let with_envelope = JsonEncodingOptions {
            envelope: Some(EnvelopeJson::Data),
            scope: Scope::All,
            ..JsonEncodingOptions::default()
        };
        assert_eq!(
            encode_json_target(&a, &network().join(e(R, "description")), &compact()).unwrap(),
            r#"{"ex-reseau:description":"x"}"#
        );
        assert_eq!(
            encode_json_target(&a, &ifc("eth0"), &compact()).unwrap(),
            r#"{"ex-reseau:interface":[{"nom":"eth0","mtu":9000}]}"#
        );
        assert_eq!(
            encode_json_target(&a, &network().join(evnt(R, "serveur", "s1")), &compact()).unwrap(),
            r#"{"ex-reseau:serveur":["s1"]}"#
        );
        assert_eq!(
            encode_json_target(&a, &band(), &compact()).unwrap(),
            r#"{"ex-extra:bande":"5g"}"#
        );
        // never an envelope, even if requested
        assert_eq!(
            encode_json_target(&a, &ifc("eth1"), &with_envelope).unwrap(),
            r#"{"ex-reseau:interface":[{"nom":"eth1"}]}"#
        );
        // path absent from the tree
        let err = encode_json_target(&a, &ifc("eth9"), &compact()).unwrap_err();
        assert_eq!(err.netconf_label(), "unknown-element");
        assert!(matches!(err, DataError::UnknownPath { .. }));
        // node `config false` with `Scope::Config`
        let stats = son(&ifc("eth0"), "stats");
        let err = encode_json_target(&a, &stats, &compact()).unwrap_err();
        assert_eq!(err.netconf_label(), "bad-element");
        assert!(matches!(err, DataError::NodeNotConfig { .. }));
        let everything = JsonEncodingOptions {
            scope: Scope::All,
            ..JsonEncodingOptions::default()
        };
        assert_eq!(
            encode_json_target(&a, &stats, &everything).unwrap(),
            r#"{"ex-reseau:stats":{"paquets":"12"}}"#
        );
    }

    #[test]
    fn json_encode_to_identical() {
        // exigence: BRIEF-TEST-1
        let mut a = empty();
        txt(&mut a, &son(&network(), "description"), "é\n");
        set(&mut a, &son(&ifc("eth0"), "mtu"), DataValue::Uint16(9000));
        txt(&mut a, &band(), "5g");
        let variants = [
            compact(),
            indented(),
            JsonEncodingOptions {
                indentation: Some(4),
                envelope: Some(EnvelopeJson::Data),
                ..JsonEncodingOptions::default()
            },
            mode(DefaultMode::ReportAll),
        ];
        for options in variants {
            let mut output: Vec<u8> = Vec::new();
            encode_json_to(&a, &options, &mut output).unwrap();
            assert_eq!(
                String::from_utf8(output).unwrap(),
                encoder_json(&a, &options)
            );
        }
        // indentation of 4 spaces per level, without `\n` at the end
        let four = JsonEncodingOptions {
            indentation: Some(4),
            ..JsonEncodingOptions::default()
        };
        let text = encoder_json(&tree_text(&son(&network(), "description"), "x"), &four);
        assert_eq!(
            text,
            "{\n    \"ex-reseau:reseau\": {\n        \"description\": \"x\"\n    }\n}"
        );
        assert!(!text.ends_with('\n'));
        // a write error is returned as is
        struct Broken;
        impl std::io::Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("sortie fermée"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(encode_json_to(&a, &compact(), &mut Broken).is_err());
    }

    #[test]
    fn json_scope_config_false() {
        // exigence: BRIEF-TEST-1
        let packages = son(&son(&ifc("eth0"), "stats"), "paquets");
        let text = body(r#""interface":[{"nom":"eth0","stats":{"paquets":"12"}}]"#);
        // `Scope::Config` (default): a state node is refused
        let err = error(dec(&text), "bad-element");
        assert!(matches!(err, DataError::NodeNotConfig { .. }));
        // `Scope::All`: accepted, and written only with the same scope
        let lu = decode_with(&text, &opts_all()).unwrap();
        assert_eq!(value_of(&lu, &packages), Some(DataValue::Uint64(12)));
        let everything = JsonEncodingOptions {
            scope: Scope::All,
            ..JsonEncodingOptions::default()
        };
        assert_eq!(encoder_json(&lu, &everything), text);
        assert_eq!(
            enc_short(&lu),
            r#"{"ex-reseau:reseau":{"interface":[{"nom":"eth0"}]}}"#
        );
        // round trip with the scope that guarantees it
        assert_eq!(
            decode_with(&encoder_json(&lu, &everything), &opts_all()).unwrap(),
            lu
        );
    }
}
