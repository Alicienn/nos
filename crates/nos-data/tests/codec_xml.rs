//! Tests d'acceptation du codec XML de `nos-data` (WP113T).
//!
//! Les fixtures (modules YANG inventés et documents XML écrits à la main) sont dans
//! `tests/fixtures/codec_xml/`. Les propriétés sont dans `tests/prop_codec_xml.rs`.
//!
//! Choix de lecture du contrat par ces tests :
//! - `UnknownPath` pour un élément inconnu porte le chemin jusqu'au pas inconnu compris ;
//! - `MissingKeys` porte le chemin de la liste (sans prédicat) ;
//! - `MultipleCases` porte le chemin de l'entrée ou du conteneur qui contient le choix ;
//! - dans `UnknownAttribute`, `InvalidAttribute` et `MissingAttribute`, `attribute` est le nom local
//!   (`operation`, `insert`, `key`, `value`, `default`) et `path` celui de l'élément.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use nos_data::tree::{DataTree, Position};
    use nos_data::path::{DataPath, Step, Predicate};
    use nos_data::codec_xml::{
        ElementIgnore, Envelope, Unknowns, DecodingOptions, EncodingOptions, decoder_edition_xml,
        decode_xml_edition_detailed, decoder_xml, decode_xml_detailed, encoder_edition_xml,
        encoder_xml,
    };
    use nos_data::errors::DataError;
    use nos_data::merge::{Edition, OperationKind, Insertion, NodeEdition};
    use nos_data::value::DataValue;
    use nos_data::validation::Scope;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource, Identity};

    const TD: &str = "t-donnees";
    const TA: &str = "t-aug";
    const NS_TD: &str = "urn:nos:test:donnees";
    const NS_NC: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";

    // ------------------------------------------------------------------ aides

    fn folder() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codec_xml")
    }

    fn bytes(name: &str) -> Vec<u8> {
        std::fs::read(folder().join(name)).unwrap()
    }

    fn text(name: &str) -> String {
        String::from_utf8(bytes(name)).unwrap()
    }

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let c = ContextBuilder::new()
                .add_module_text(&text("schema/t-donnees.yang"), FormatSource::Yang)
                .unwrap()
                .add_module_text(&text("schema/t-aug.yang"), FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap();
            Arc::new(c)
        }))
    }

    fn opts() -> DecodingOptions {
        DecodingOptions::default()
    }

    fn compact() -> EncodingOptions {
        EncodingOptions::default()
    }

    fn indented() -> EncodingOptions {
        EncodingOptions {
            indentation: Some(2),
            ..EncodingOptions::default()
        }
    }

    fn decode_bytes(o: &[u8]) -> Result<DataTree, DataError> {
        decoder_xml(&ctx(), o, &opts())
    }

    fn dec(name: &str) -> Result<DataTree, DataError> {
        decode_bytes(&bytes(name))
    }

    fn dec_str(s: &str) -> Result<DataTree, DataError> {
        decode_bytes(s.as_bytes())
    }

    fn ed_str(s: &str) -> Result<Edition, DataError> {
        decoder_edition_xml(&ctx(), s.as_bytes(), &opts())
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

    fn root_child() -> DataPath {
        DataPath::root().join(e(TD, "racine"))
    }

    fn ifc(name: &str) -> DataPath {
        root_child().join(ek(TD, "interface", &[("nom", name)]))
    }

    fn son(parent: &DataPath, name: &str) -> DataPath {
        parent.join(e(TD, name))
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

    /// L'arbre de `complete-compact.xml`, construit par l'API.
    fn tree_complete() -> DataTree {
        let mut a = empty();
        let r = root_child();
        txt(&mut a, &son(&r, "nom-hote"), "routeur1");
        txt(&mut a, &son(&r, "note"), "coeur de reseau");
        txt(&mut a, &son(&r, "actif"), "true");
        let g0 = ifc("ge0");
        txt(&mut a, &son(&g0, "description"), "lien amont");
        txt(&mut a, &son(&g0, "mtu"), "9000");
        txt(&mut a, &son(&g0, "etat"), "inactive");
        txt(&mut a, &son(&g0, "genre"), "t-aug:rapide");
        txt(&mut a, &son(&g0, "vitesse"), "1000");
        txt(&mut a, &son(&g0, "poids"), "1.5");
        txt(&mut a, &son(&g0, "drapeaux"), "a c");
        mk(&mut a, &son(&g0, "boucle-locale"));
        txt(&mut a, &son(&g0, "cle-publique"), "AAEC");
        set(&mut a, &g0.join(evnt(TD, "groupes", "g2")), chain("g2"));
        set(&mut a, &g0.join(evnt(TD, "groupes", "g1")), chain("g1"));
        set(&mut a, &g0.join(evnt(TD, "etiquettes", "z")), chain("z"));
        set(&mut a, &g0.join(evnt(TD, "etiquettes", "y")), chain("y"));
        mk(&mut a, &son(&g0, "surveillance"));
        txt(&mut a, &son(&g0, "vlan"), "10");
        txt(&mut a, &g0.join(e(TA, "cout")), "7");
        let g1 = ifc("ge1");
        txt(&mut a, &son(&g1, "vitesse"), "auto");
        set(
            &mut a,
            &g1.join(evnt(TD, "vlans", "100")),
            DataValue::Uint16(100),
        );
        set(&mut a, &g1.join(evnt(TD, "vlans", "9")), DataValue::Uint16(9));
        let v1 = r.join(ek(
            TD,
            "voisin",
            &[("adresse", "10.0.0.1"), ("vrf", "rouge")],
        ));
        txt(&mut a, &son(&v1, "poids"), "5");
        mk(
            &mut a,
            &r.join(ek(
                TD,
                "voisin",
                &[("adresse", "10.0.0.9"), ("vrf", "bleu")],
            )),
        );
        for (seq, action, comment) in [
            ("30", "accepter", Some("a & b")),
            ("10", "refuser", None),
            ("20", "accepter", None),
        ] {
            let c = r.join(ek(TD, "regle", &[("seq", seq)]));
            txt(&mut a, &son(&c, "action"), action);
            if let Some(t) = comment {
                txt(&mut a, &son(&c, "commentaire"), t);
            }
        }
        mk(&mut a, &r.join(ek(TD, "port", &[("id", "100")])));
        mk(&mut a, &r.join(ek(TD, "port", &[("id", "9")])));
        let p10 = r.join(ek(TD, "port", &[("id", "10")]));
        txt(&mut a, &son(&p10, "principal"), "ge0");
        txt(
            &mut a,
            &son(&p10, "cible"),
            "/t-donnees:racine/interface[nom='ge0']/t-aug:cout",
        );
        set(
            &mut a,
            &r.join(evnt(TD, "serveurs", "ntp2")),
            chain("ntp2"),
        );
        set(
            &mut a,
            &r.join(evnt(TD, "serveurs", "ntp1")),
            chain("ntp1"),
        );
        for p in [8080u16, 80, 443] {
            let c = r.join(evnt(TD, "ports-libres", &p.to_string()));
            set(&mut a, &c, DataValue::Uint16(p));
        }
        a
    }

    /// Arbre avec `name-host` = `r1` et `active` = `false` (sans l'élément inconnu).
    fn tree_r1() -> DataTree {
        let mut a = empty();
        txt(&mut a, &son(&root_child(), "nom-hote"), "r1");
        txt(&mut a, &son(&root_child(), "actif"), "false");
        a
    }

    fn root_xml(body: &str) -> String {
        format!("<racine xmlns=\"{NS_TD}\">{body}</racine>")
    }

    fn root_xml_yang(body: &str) -> String {
        format!("<racine xmlns=\"{NS_TD}\" xmlns:yang=\"{NS_YANG}\">{body}</racine>")
    }

    fn error(r: Result<DataTree, DataError>, label: &str) -> DataError {
        let err = r.unwrap_err();
        assert_eq!(err.netconf_label(), label);
        err
    }

    fn error_ed(r: Result<Edition, DataError>, label: &str) -> DataError {
        let err = r.unwrap_err();
        assert_eq!(err.netconf_label(), label);
        err
    }

    /// Le contrat promet le chemin de l'instance quand il est connu ; on accepte aussi la forme
    /// sans prédicat (chemin du nœud de schéma).
    fn same_leaf(obtained: &DataPath, expected: &DataPath) -> bool {
        let without_predicate = DataPath::from_steps(
            expected
                .steps()
                .iter()
                .map(|p| Step::simple(p.module.as_deref(), &p.name))
                .collect(),
        );
        obtained == expected || *obtained == without_predicate
    }

    fn node(
        path: DataPath,
        value: Option<DataValue>,
        operation: Option<OperationKind>,
        insertion: Option<Position>,
        children: Vec<NodeEdition>,
    ) -> NodeEdition {
        NodeEdition {
            path,
            value,
            operation,
            insertion: insertion.map(|position| Insertion { position }),
            children,
        }
    }

    fn leaf(parent: &DataPath, name: &str, v: DataValue) -> NodeEdition {
        node(son(parent, name), Some(v), None, None, Vec::new())
    }

    fn groups_entry(
        parent: &DataPath,
        value: &str,
        operation: Option<OperationKind>,
        insertion: Option<Position>,
    ) -> NodeEdition {
        node(
            parent.join(evnt(TD, "groupes", value)),
            Some(chain(value)),
            operation,
            insertion,
            Vec::new(),
        )
    }

    fn interface_entry(
        name: &str,
        operation: Option<OperationKind>,
        sequence: Vec<NodeEdition>,
    ) -> NodeEdition {
        let c = ifc(name);
        let mut children = vec![leaf(&c, "nom", chain(name))];
        children.extend(sequence);
        node(c, None, operation, None, children)
    }

    fn rule_entry(
        seq: u32,
        action: &str,
        operation: Option<OperationKind>,
        insertion: Option<Position>,
    ) -> NodeEdition {
        let c = root_child().join(ek(TD, "regle", &[("seq", &seq.to_string())]));
        let children = vec![
            leaf(&c, "seq", DataValue::Uint32(seq)),
            leaf(&c, "action", DataValue::Enumeration(action.to_owned())),
        ];
        node(c, None, operation, insertion, children)
    }

    fn revision_root(children: Vec<NodeEdition>) -> Edition {
        Edition {
            schema: ctx(),
            roots: vec![node(root_child(), None, None, None, children)],
        }
    }

    /// L'édition de `edition.xml`, écrite par littéraux.
    fn expected_revision() -> Edition {
        use OperationKind::{Creation, Erasure, Merge, Replacement, Removal};
        let r = root_child();
        let ge0 = ifc("ge0");
        let neighbor = r.join(ek(
            TD,
            "voisin",
            &[("adresse", "10.0.0.1"), ("vrf", "rouge")],
        ));
        revision_root(vec![
            node(
                son(&r, "nom-hote"),
                Some(chain("r2")),
                Some(Replacement),
                None,
                Vec::new(),
            ),
            node(son(&r, "note"), None, Some(Erasure), None, Vec::new()),
            node(
                son(&r, "actif"),
                Some(DataValue::Boolean(true)),
                Some(Removal),
                None,
                Vec::new(),
            ),
            interface_entry(
                "ge0",
                Some(Merge),
                vec![
                    leaf(&ge0, "mtu", DataValue::Uint16(9000)),
                    node(
                        son(&ge0, "surveillance"),
                        None,
                        Some(Creation),
                        None,
                        Vec::new(),
                    ),
                    groups_entry(&ge0, "g0", None, Some(Position::First)),
                    groups_entry(
                        &ge0,
                        "g3",
                        None,
                        Some(Position::After(Predicate::DataValue("g1".to_owned()))),
                    ),
                    groups_entry(&ge0, "g9", Some(Erasure), None),
                    groups_entry(&ge0, "g8", Some(Removal), None),
                    groups_entry(&ge0, "g5", Some(Creation), Some(Position::Last)),
                ],
            ),
            interface_entry("ge1", Some(Erasure), Vec::new()),
            interface_entry(
                "lo9",
                Some(Replacement),
                vec![leaf(&ifc("lo9"), "mtu", DataValue::Uint16(1500))],
            ),
            node(
                neighbor.clone(),
                None,
                Some(Removal),
                None,
                vec![
                    leaf(&neighbor, "adresse", chain("10.0.0.1")),
                    leaf(&neighbor, "vrf", chain("rouge")),
                ],
            ),
            rule_entry(5, "accepter", None, Some(Position::First)),
            rule_entry(
                7,
                "refuser",
                None,
                Some(Position::Before(Predicate::Keys(vec![(
                    "seq".to_owned(),
                    "10".to_owned(),
                )]))),
            ),
            rule_entry(50, "accepter", Some(Creation), Some(Position::Last)),
        ])
    }

    fn envelope_xml(name: &str, content: &str) -> String {
        format!("<{name} xmlns=\"{NS_NC}\">{content}</{name}>")
    }

    /// `n` éléments `<x>` imbriqués dans `<root>` (élément inconnu du schéma).
    fn nested(n: usize, envelope: Option<&str>) -> Vec<u8> {
        let core = format!(
            "<racine xmlns=\"{NS_TD}\">{}{}</racine>",
            "<x>".repeat(n),
            "</x>".repeat(n)
        );
        match envelope {
            Some(name) => envelope_xml(name, &core).into_bytes(),
            None => core.into_bytes(),
        }
    }

    fn ignore() -> DecodingOptions {
        DecodingOptions {
            unknown_fields: Unknowns::Ignore,
            ..DecodingOptions::default()
        }
    }

    // ------------------------------------------------------------------ X01 à X10

    #[test]
    fn x01_decode_complete() {
        // exigence: RFC7950-7.7.8-MUST-1, RFC7950-7.8.5-MUST-1
        let lu = dec("complet-compact.xml").unwrap();
        assert_eq!(lu, tree_complete());
        assert_eq!(lu.size(), tree_complete().size());
    }

    #[test]
    fn x02_encode_compact_byte_exact() {
        // exigence: RFC7950-9.1-MUST-2, RFC7950-7.8.5-MUST-1
        let output = encoder_xml(&tree_complete(), &compact());
        assert_eq!(output, text("complet-compact.xml"));
    }

    #[test]
    fn x03_encode_indented_byte_exact() {
        // exigence: RFC7950-9.1-MUST-2
        let output = encoder_xml(&tree_complete(), &indented());
        assert_eq!(output, text("complet-indente.xml"));
        assert!(!output.ends_with('\n'));
    }

    #[test]
    fn x04_decode_disordered() {
        // exigence: RFC7950-7.8.5-MUST-1, RFC7950-9.1-MUST-2
        let lu = dec("desordonne.xml").unwrap();
        assert_eq!(lu, tree_complete());
        assert_eq!(
            encoder_xml(&lu, &compact()),
            text("complet-compact.xml"),
            "l'ordre de sortie ne dépend pas de l'ordre d'entrée"
        );
        let indented_read = dec("complet-indente.xml").unwrap();
        assert_eq!(indented_read, tree_complete());
    }

    #[test]
    fn x05_user_order_preserved() {
        // exigence: RFC7950-7.7.8-MUST-1, RFC7950-7.8.5-MUST-1
        let lu = dec("complet-compact.xml").unwrap();
        let rules: Vec<String> = lu
            .obtain(&root_child())
            .unwrap()
            .children()
            .iter()
            .filter(|n| n.name() == "regle")
            .map(|n| n.path().to_string())
            .collect();
        assert_eq!(
            rules,
            vec![
                "/t-donnees:racine/regle[seq='30']",
                "/t-donnees:racine/regle[seq='10']",
                "/t-donnees:racine/regle[seq='20']",
            ]
        );
        let output = encoder_xml(&lu, &compact());
        let p30 = output.find("<seq>30</seq>").unwrap();
        let p10 = output.find("<seq>10</seq>").unwrap();
        let p20 = output.find("<seq>20</seq>").unwrap();
        assert!(p30 < p10 && p10 < p20);
        let g2 = output.find("<groupes>g2</groupes>").unwrap();
        let g1 = output.find("<groupes>g1</groupes>").unwrap();
        assert!(g2 < g1);
        let s2 = output.find("<serveurs>ntp2</serveurs>").unwrap();
        let s1 = output.find("<serveurs>ntp1</serveurs>").unwrap();
        assert!(s2 < s1);
        // une liste `ordered-by system` est triée, quel que soit l'ordre du document
        let inverse = root_xml(
            "<interface><nom>ge1</nom></interface><interface><nom>ge0</nom></interface>",
        );
        let sortie2 = encoder_xml(&dec_str(&inverse).unwrap(), &compact());
        assert_eq!(
            sortie2,
            root_xml(
                "<interface><nom>ge0</nom></interface><interface><nom>ge1</nom></interface>"
            )
        );
    }

    #[test]
    fn x06_augment_namespace() {
        // exigence: BRIEF-TEST-3
        let output = encoder_xml(&tree_complete(), &compact());
        assert!(output.contains("<cout xmlns=\"urn:nos:test:aug\">7</cout>"));
        assert!(!output.contains("<vlan xmlns="));
        let without_space = root_xml("<interface><nom>ge0</nom><cout>7</cout></interface>");
        let err = error(dec_str(&without_space), "unknown-element");
        assert_eq!(
            err,
            DataError::UnknownPath {
                path: son(&ifc("ge0"), "cout")
            }
        );
        let with = format!(
            "<racine xmlns=\"{NS_TD}\"><interface><nom>ge0</nom><cout xmlns=\"urn:nos:test:aug\">7</cout></interface></racine>"
        );
        let mut expected = empty();
        txt(&mut expected, &ifc("ge0").join(e(TA, "cout")), "7");
        assert_eq!(dec_str(&with).unwrap(), expected);
    }

    #[test]
    fn x07_identityref_prefixes() {
        // exigence: RFC7950-9.10.3-MUST-1
        let xml = root_xml(
            "<interface><nom>ge0</nom><genre xmlns:p=\"urn:nos:test:aug\">p:rapide</genre></interface>",
        );
        let a = dec_str(&xml).unwrap();
        let kind = ifc("ge0").join(e(TD, "genre"));
        assert_eq!(
            a.obtain(&kind).unwrap().value(),
            Some(&DataValue::Identityref(Identity::new_value(TA, "rapide")))
        );
        assert_eq!(
            encoder_xml(&a, &compact()),
            root_xml(
                "<interface><nom>ge0</nom><genre xmlns:ta=\"urn:nos:test:aug\">ta:rapide</genre></interface>"
            )
        );
        // sans préfixe : l'espace de noms par défaut en portée désigne le module
        let without = format!(
            "<racine xmlns=\"{NS_TD}\"><interface><nom>ge0</nom><genre>ethernet</genre></interface></racine>"
        );
        let b = dec_str(&without).unwrap();
        assert_eq!(
            b.obtain(&kind).unwrap().value(),
            Some(&DataValue::Identityref(Identity::new_value(TD, "ethernet")))
        );
        assert_eq!(
            encoder_xml(&b, &compact()),
            root_xml(
                "<interface><nom>ge0</nom><genre xmlns:td=\"urn:nos:test:donnees\">td:ethernet</genre></interface>"
            )
        );
    }

    #[test]
    fn x08_instance_identifier_prefixes() {
        // exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2
        let xml = root_xml(
            "<port><id>1</id><cible xmlns:a=\"urn:nos:test:donnees\" xmlns:b=\"urn:nos:test:aug\">/a:racine/a:interface[a:nom='ge0']/b:cout</cible></port>",
        );
        let a = dec_str(&xml).unwrap();
        let target = root_child()
            .join(ek(TD, "port", &[("id", "1")]))
            .join(e(TD, "cible"));
        let expected_path = DataPath::from_steps(vec![
            e(TD, "racine"),
            ek(TD, "interface", &[("nom", "ge0")]),
            e(TA, "cout"),
        ]);
        assert_eq!(
            a.obtain(&target).unwrap().value(),
            Some(&DataValue::InstanceIdentifier(expected_path))
        );
        assert_eq!(
            encoder_xml(&a, &compact()),
            root_xml(
                "<port><id>1</id><cible xmlns:ta=\"urn:nos:test:aug\" xmlns:td=\"urn:nos:test:donnees\">/td:racine/td:interface[td:nom='ge0']/ta:cout</cible></port>"
            )
        );
    }

    #[test]
    fn x09_undeclared_prefix() {
        // exigence: BRIEF-TEST-3
        let err = error(dec("err-prefixe-non-declare.xml"), "invalid-value");
        match err {
            DataError::InvalidValue { path, .. } => {
                assert!(same_leaf(&path, &ifc("ge0").join(e(TD, "genre"))));
            }
            other => panic!("variante inattendue : {other:?}"),
        }
    }

    #[test]
    fn x10_envelopes() {
        // exigence: BRIEF-TEST-3
        let reference = dec("complet-compact.xml").unwrap();
        assert_eq!(dec("envelope-config.xml").unwrap(), reference);
        assert_eq!(dec("envelope-data.xml").unwrap(), reference);
        assert_eq!(reference, tree_complete());
        let err = error(dec("envelope-autre.xml"), "unknown-element");
        assert_eq!(
            err,
            DataError::UnknownPath {
                path: DataPath::root().join(e(TD, "autre"))
            }
        );
        let config = EncodingOptions {
            envelope: Some(Envelope::Config),
            ..compact()
        };
        assert_eq!(
            encoder_xml(&tree_complete(), &config),
            text("envelope-config.xml")
        );
        let data = EncodingOptions {
            envelope: Some(Envelope::Data),
            ..compact()
        };
        assert_eq!(
            encoder_xml(&tree_complete(), &data),
            text("envelope-data.xml")
        );
        assert_eq!(encoder_xml(&empty(), &compact()), "");
        assert_eq!(
            encoder_xml(&empty(), &data),
            format!("<data xmlns=\"{NS_NC}\"/>")
        );
        // enveloppe vide ou document vide : arbre vide
        assert_eq!(
            dec_str(&format!("<data xmlns=\"{NS_NC}\"/>")).unwrap(),
            empty()
        );
        assert_eq!(dec_str("  \n ").unwrap(), empty());
    }

    // ------------------------------------------------------------------ X11 à X18

    #[test]
    fn x11_declaration_xml() {
        // exigence: RFC6241-3-MUST-1
        let with = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}",
            text("complet-compact.xml")
        );
        assert_eq!(dec_str(&with).unwrap(), tree_complete());
        let latin = format!(
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>{}",
            text("complet-compact.xml")
        );
        error(dec_str(&latin), "malformed-message");
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend(bytes("complet-compact.xml"));
        assert_eq!(decode_bytes(&bom).unwrap(), tree_complete());
    }

    #[test]
    fn x12_unknown_element_rejected() {
        // exigence: RFC7950-8.3.1-MUST-1
        let err = error(dec("err-element-inconnu.xml"), "unknown-element");
        assert_eq!(
            err,
            DataError::UnknownPath {
                path: son(&root_child(), "inconnu")
            }
        );
        let attr = root_xml("<nom-hote bidule=\"1\">r</nom-hote>");
        let err2 = error(dec_str(&attr), "unknown-attribute");
        assert_eq!(
            err2,
            DataError::UnknownAttribute {
                path: son(&root_child(), "nom-hote"),
                attribute: "bidule".to_owned(),
            }
        );
    }

    #[test]
    fn x13_unknown_element_ignored() {
        // exigence: RFC7950-8.3.1-MUST-1
        let lu = decoder_xml(&ctx(), &bytes("err-element-inconnu.xml"), &ignore()).unwrap();
        assert_eq!(lu, tree_r1());
        let attr = root_xml("<nom-hote bidule=\"1\">r1</nom-hote><actif>false</actif>");
        let lu2 = decoder_xml(&ctx(), attr.as_bytes(), &ignore()).unwrap();
        assert_eq!(lu2, tree_r1());
        // la version détaillée liste ce qui a été ignoré, dans l'ordre du document
        let (lu3, ignored_fields) =
            decode_xml_detailed(&ctx(), &bytes("err-element-inconnu.xml"), &ignore()).unwrap();
        assert_eq!(lu3, tree_r1());
        assert_eq!(
            ignored_fields,
            vec![ElementIgnore {
                parent: root_child(),
                space: NS_TD.to_owned(),
                name: "inconnu".to_owned(),
                is_attribute: false,
            }]
        );
        let (_, ignores2) = decode_xml_detailed(&ctx(), attr.as_bytes(), &ignore()).unwrap();
        assert_eq!(
            ignores2,
            vec![ElementIgnore {
                parent: son(&root_child(), "nom-hote"),
                space: String::new(),
                name: "bidule".to_owned(),
                is_attribute: true,
            }]
        );
        let (_, nothing) = decode_xml_detailed(
            &ctx(),
            attr.replace(" bidule=\"1\"", "").as_bytes(),
            &opts(),
        )
        .unwrap();
        assert!(nothing.is_empty());
        let (ed, ignores3) =
            decode_xml_edition_detailed(&ctx(), &bytes("err-espace-inconnu.xml"), &ignore())
                .unwrap();
        assert_eq!(ed.roots[0].children.len(), 2);
        assert_eq!(
            ignores3,
            vec![ElementIgnore {
                parent: root_child(),
                space: "urn:nos:test:inconnu".to_owned(),
                name: "etranger".to_owned(),
                is_attribute: false,
            }]
        );
    }

    #[test]
    fn x14_unknown_space() {
        // exigence: RFC7950-8.3.1-MUST-1
        let err = error(dec("err-espace-inconnu.xml"), "unknown-namespace");
        assert_eq!(
            err,
            DataError::UnknownNamespace {
                space: "urn:nos:test:inconnu".to_owned()
            }
        );
        let lu = decoder_xml(&ctx(), &bytes("err-espace-inconnu.xml"), &ignore()).unwrap();
        assert_eq!(lu, tree_r1());
    }

    #[test]
    fn x15_missing_key() {
        // exigence: RFC7950-8.3.1-MUST-3, RFC7950-7.8.2-MUST-4
        let err = error(dec("err-cle-manquante.xml"), "missing-element");
        assert_eq!(
            err,
            DataError::MissingKeys {
                path: son(&root_child(), "voisin"),
                keys: vec!["adresse".to_owned(), "vrf".to_owned()],
            }
        );
    }

    #[test]
    fn x16_invalid_value() {
        // exigence: RFC7950-8.3.1-MUST-2
        let err = error(dec("err-valeur.xml"), "invalid-value");
        match err {
            DataError::InvalidValue { path, value, .. } => {
                assert!(same_leaf(&path, &son(&ifc("ge0"), "mtu")));
                assert_eq!(value, "70000");
            }
            other => panic!("variante inattendue : {other:?}"),
        }
    }

    #[test]
    fn x17_two_cases() {
        // exigence: RFC7950-8.3.1-MUST-4
        let err = error(dec("err-deux-cas.xml"), "bad-element");
        assert_eq!(err, DataError::MultipleCases { path: ifc("ge0") });
    }

    #[test]
    fn x18_duplicates() {
        // exigence: RFC7950-8.3.1-MUST-4
        let err = error(dec("err-feuille-double.xml"), "bad-element");
        assert_eq!(
            err,
            DataError::DuplicatedItem {
                path: son(&ifc("ge0"), "mtu")
            }
        );
        let err2 = error(dec("err-entree-double.xml"), "bad-element");
        assert_eq!(err2, DataError::DuplicatedItem { path: ifc("ge0") });
        let list = root_xml("<ports-libres>5</ports-libres><ports-libres>5</ports-libres>");
        let err3 = error(dec_str(&list), "bad-element");
        assert_eq!(
            err3,
            DataError::DuplicatedItem {
                path: root_child().join(evnt(TD, "ports-libres", "5"))
            }
        );
    }

    // ------------------------------------------------------------------ X19 à X26

    #[test]
    fn x19_doctype_refused() {
        // exigence: RFC6241-3.2-MUST-1
        let start = Instant::now();
        let err = error(dec("err-doctype.xml"), "malformed-message");
        assert_eq!(err, DataError::ForbiddenDoctype);
        assert!(start.elapsed() < Duration::from_secs(1));
        let ed = decoder_edition_xml(&ctx(), &bytes("err-doctype.xml"), &opts());
        assert_eq!(
            error_ed(ed, "malformed-message"),
            DataError::ForbiddenDoctype
        );
        // une entité autre que les cinq prédéfinies, sans DOCTYPE, est mal formée
        let entity = root_xml("<note>&inconnue;</note>");
        let err2 = error(dec_str(&entity), "malformed-message");
        assert!(matches!(err2, DataError::XmlMalformed { .. }));
    }

    #[test]
    fn x20_malformed() {
        // exigence: RFC6241-3-MUST-1, RFC6241-3-SHOULD-1
        // `0` signifie « position inconnue » dans le contrat : ligne et colonne ne sont pas figées.
        let err = error(dec("err-mal-forme.xml"), "malformed-message");
        match err {
            DataError::XmlMalformed { reason, .. } => {
                assert!(!reason.is_empty());
            }
            other => panic!("variante inattendue : {other:?}"),
        }
    }

    #[test]
    fn x21_not_utf8() {
        // exigence: RFC6241-3-MUST-1, RFC6241-3-SHOULD-1
        // Un seul octet 0xFF, jamais valide en UTF-8. Écrit ici plutôt que dans un fichier
        // `.bin` : la règle juridique du dépôt interdit tout fichier `.bin` (BRIEF-JUR-1).
        let not_utf8: &[u8] = &[0xFF];
        let err = error(decode_bytes(not_utf8), "malformed-message");
        assert!(matches!(err, DataError::XmlMalformed { .. }));
        let ed = decoder_edition_xml(&ctx(), not_utf8, &opts());
        assert!(matches!(
            error_ed(ed, "malformed-message"),
            DataError::XmlMalformed { .. }
        ));
    }

    #[test]
    fn x22_state_in_config_scope() {
        // exigence: BRIEF-TEST-3
        let err = error(dec("err-etat-en-config.xml"), "bad-element");
        assert_eq!(
            err,
            DataError::NodeNotConfig {
                path: son(&ifc("ge0"), "compteurs")
            }
        );
        let everything = DecodingOptions {
            scope: Scope::All,
            ..DecodingOptions::default()
        };
        let lu = decoder_xml(&ctx(), &bytes("err-etat-en-config.xml"), &everything).unwrap();
        let mut expected = empty();
        let entries = son(&son(&ifc("ge0"), "compteurs"), "entrees");
        set(&mut expected, &entries, DataValue::Uint64(3));
        assert_eq!(lu, expected);
    }

    #[test]
    fn x23_limited_depth() {
        // exigence: BRIEF-TEST-3
        let limit = DataError::ExcessiveDepth { limit: 256 };
        // 100 000 éléments inconnus imbriqués, ignorés : refus sans débordement de pile
        let huge = nested(100_000, None);
        let r = decoder_xml(&ctx(), &huge, &ignore());
        assert_eq!(error(r, "malformed-message"), limit);
        let r = decoder_edition_xml(&ctx(), &huge, &ignore());
        assert_eq!(error_ed(r, "malformed-message"), limit);
        // sans `Ignore`, le premier inconnu est refusé
        let r = decoder_xml(&ctx(), &huge, &opts());
        assert_eq!(
            error(r, "unknown-element"),
            DataError::UnknownPath {
                path: son(&root_child(), "x")
            }
        );
        // 300 niveaux
        let r = decoder_xml(&ctx(), &nested(300, None), &ignore());
        assert_eq!(error(r, "malformed-message"), limit);
        // limite exacte : `root` + 255 `x` = 256 niveaux acceptés, 257 refusés
        let ok = decoder_xml(&ctx(), &nested(255, None), &ignore()).unwrap();
        assert_eq!(ok, empty());
        let r = decoder_xml(&ctx(), &nested(256, None), &ignore());
        assert_eq!(error(r, "malformed-message"), limit);
        // l'enveloppe ne compte pas
        let ok = decoder_xml(&ctx(), &nested(255, Some("config")), &ignore()).unwrap();
        assert_eq!(ok, empty());
        let r = decoder_xml(&ctx(), &nested(256, Some("data")), &ignore());
        assert_eq!(error(r, "malformed-message"), limit);
        // limite personnalisée
        let small_value = DecodingOptions {
            max_depth: 10,
            ..ignore()
        };
        assert!(decoder_xml(&ctx(), &nested(9, None), &small_value).is_ok());
        let r = decoder_xml(&ctx(), &nested(10, None), &small_value);
        assert_eq!(
            error(r, "malformed-message"),
            DataError::ExcessiveDepth { limit: 10 }
        );
    }

    #[test]
    fn x24_escape() {
        // exigence: RFC7950-9.1-MUST-2
        let raw = "a<b>&\"c'\x5d\x5d>\r\n";
        let mut a = empty();
        set(&mut a, &son(&root_child(), "note"), chain(raw));
        let expected = format!(
            "<racine xmlns=\"{NS_TD}\"><note>a&lt;b&gt;&amp;\"c']]&gt;&#13;\n</note></racine>"
        );
        let output = encoder_xml(&a, &compact());
        assert_eq!(output, expected);
        assert_eq!(dec_str(&output).unwrap(), a);
        let ind = encoder_xml(&a, &indented());
        assert_eq!(
            ind,
            format!(
                "<racine xmlns=\"{NS_TD}\">\n  <note>a&lt;b&gt;&amp;\"c']]&gt;&#13;\n</note>\n</racine>"
            )
        );
        assert_eq!(dec_str(&ind).unwrap(), a);
        // les valeurs d'attribut yang:value : `"` devient `&quot;`, `'` reste tel quel
        let ge0 = ifc("ge0");
        let edition = revision_root(vec![interface_entry(
            "ge0",
            None,
            vec![
                groups_entry(
                    &ge0,
                    "g2",
                    None,
                    Some(Position::After(Predicate::DataValue("g\"1".to_owned()))),
                ),
                groups_entry(
                    &ge0,
                    "g3",
                    None,
                    Some(Position::Before(Predicate::DataValue("g'1".to_owned()))),
                ),
            ],
        )]);
        let xml = encoder_edition_xml(&edition, &compact()).unwrap();
        assert!(xml.contains("yang:insert=\"after\""));
        assert!(xml.contains("yang:insert=\"before\""));
        assert!(!xml.contains("yang:value=\"g\"1"));
        assert_eq!(ed_str(&xml).unwrap(), edition);
        // `yang:value` est une valeur brute : une valeur qui mêle `'` et `"` est représentable
        let mix = revision_root(vec![interface_entry(
            "ge0",
            None,
            vec![groups_entry(
                &ge0,
                "g2",
                None,
                Some(Position::Before(Predicate::DataValue("a'b\"c".to_owned()))),
            )],
        )]);
        let xml2 = encoder_edition_xml(&mix, &compact()).unwrap();
        assert!(xml2.contains("&quot;"));
        assert_eq!(ed_str(&xml2).unwrap(), mix);
    }

    #[test]
    fn x25_presence_and_empty_container() {
        // exigence: BRIEF-TEST-3
        let xml = root_xml("<interface><nom>a</nom><surveillance/></interface>");
        let mut expected = empty();
        mk(&mut expected, &son(&ifc("a"), "surveillance"));
        let lu = dec_str(&xml).unwrap();
        assert_eq!(lu, expected);
        assert!(lu.obtain(&son(&ifc("a"), "surveillance")).is_some());
        let only = dec_str(&format!("<racine xmlns=\"{NS_TD}\"/>")).unwrap();
        assert!(only.is_empty());
        assert_eq!(only.size(), 0);
        assert_eq!(only, empty());
        assert_eq!(encoder_xml(&only, &compact()), "");
    }

    #[test]
    fn x26_empty_type() {
        // exigence: BRIEF-TEST-3
        let xml = root_xml("<interface><nom>ge0</nom><boucle-locale/></interface>");
        let lu = dec_str(&xml).unwrap();
        let c = son(&ifc("ge0"), "boucle-locale");
        assert_eq!(lu.obtain(&c).unwrap().value(), Some(&DataValue::Empty));
        assert_eq!(encoder_xml(&lu, &compact()), xml);
        let err = error(dec("err-vide-avec-texte.xml"), "invalid-value");
        match err {
            DataError::InvalidValue { path, .. } => assert!(same_leaf(&path, &c)),
            other => panic!("variante inattendue : {other:?}"),
        }
    }

    // ------------------------------------------------------------------ X27 à X33

    fn xml_default(value_attribute: &str) -> String {
        format!(
            "<racine xmlns=\"{NS_TD}\" xmlns:wd=\"{NS_WD}\"><interface><nom>ge0</nom><mtu wd:default=\"{value_attribute}\">1500</mtu></interface></racine>"
        )
    }

    fn with_defaults() -> DecodingOptions {
        DecodingOptions {
            attribute_default: true,
            ..DecodingOptions::default()
        }
    }

    #[test]
    fn x27_default_attribute_accepted() {
        // exigence: RFC6243-6-MUST-1
        // exigence-na: RFC6243-3.4-MUST-2 serveurs seulement, aucune édition avec wd:default en J1
        let mtu = son(&ifc("ge0"), "mtu");
        let lu = decoder_xml(&ctx(), xml_default("true").as_bytes(), &with_defaults()).unwrap();
        let mtu_node = lu.obtain(&mtu).unwrap();
        assert!(mtu_node.is_default());
        assert_eq!(mtu_node.value(), Some(&DataValue::Uint16(1500)));
        let one = decoder_xml(&ctx(), xml_default("1").as_bytes(), &with_defaults()).unwrap();
        assert!(one.obtain(&mtu).unwrap().is_default());
        let bogus = decoder_xml(&ctx(), xml_default("false").as_bytes(), &with_defaults()).unwrap();
        assert!(!bogus.obtain(&mtu).unwrap().is_default());
        let err = error(dec_str(&xml_default("true")), "unknown-attribute");
        assert_eq!(
            err,
            DataError::UnknownAttribute {
                path: mtu.clone(),
                attribute: "default".to_owned()
            }
        );
        // dans une édition, `wd:default` est toujours refusé (même avec l'option)
        let r = decoder_edition_xml(&ctx(), xml_default("true").as_bytes(), &with_defaults());
        assert_eq!(
            error_ed(r, "unknown-attribute"),
            DataError::UnknownAttribute {
                path: mtu.clone(),
                attribute: "default".to_owned()
            }
        );
        let r = decoder_xml(&ctx(), xml_default("peut-etre").as_bytes(), &with_defaults());
        assert_eq!(
            error(r, "bad-attribute"),
            DataError::InvalidAttribute {
                path: mtu,
                attribute: "default".to_owned(),
                value: "peut-etre".to_owned(),
            }
        );
    }

    #[test]
    fn x28_mark_defaults() {
        // exigence: RFC6243-3.4-MUST-1
        let lu = decoder_xml(&ctx(), xml_default("true").as_bytes(), &with_defaults()).unwrap();
        let brand = EncodingOptions {
            mark_defaults: true,
            ..compact()
        };
        assert_eq!(encoder_xml(&lu, &brand), xml_default("true"));
        assert_eq!(
            encoder_xml(&lu, &compact()),
            root_xml("<interface><nom>ge0</nom><mtu>1500</mtu></interface>")
        );
        // une valeur explicite n'est jamais marquée
        let explicit = dec_str(&root_xml(
            "<interface><nom>ge0</nom><mtu>1500</mtu></interface>",
        ))
        .unwrap();
        assert_eq!(
            encoder_xml(&explicit, &brand),
            root_xml("<interface><nom>ge0</nom><mtu>1500</mtu></interface>")
        );
    }

    #[test]
    fn x29_decoder_edition() {
        // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2, RFC7950-7.7.9-MUST-1, RFC7950-7.8.6-MUST-1
        let read_data = decoder_edition_xml(&ctx(), &bytes("edition.xml"), &opts()).unwrap();
        let expected_value = expected_revision();
        assert_eq!(read_data.roots.len(), 1);
        let a = &read_data.roots[0].children;
        let b = &expected_value.roots[0].children;
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x, y);
        }
        assert_eq!(read_data, expected_value);
        assert_eq!(read_data.fingerprint_schema(), ctx().fingerprint());
    }

    #[test]
    fn x30_encode_edition_byte_exact() {
        // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
        let output = encoder_edition_xml(&expected_revision(), &compact()).unwrap();
        assert_eq!(output, text("edition-attendue.xml"));
        let reread_entry = ed_str(&output).unwrap();
        assert_eq!(reread_entry, expected_revision());
    }

    #[test]
    fn x31_invalid_operation() {
        // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
        let r = decoder_edition_xml(&ctx(), &bytes("err-operation.xml"), &opts());
        assert_eq!(
            error_ed(r, "bad-attribute"),
            DataError::InvalidAttribute {
                path: son(&root_child(), "nom-hote"),
                attribute: "operation".to_owned(),
                value: "frobnicate".to_owned(),
            }
        );
        let uppercase = format!(
            "<racine xmlns=\"{NS_TD}\" xmlns:nc=\"{NS_NC}\"><actif nc:operation=\"MERGE\">true</actif></racine>"
        );
        assert!(matches!(
            error_ed(ed_str(&uppercase), "bad-attribute"),
            DataError::InvalidAttribute { .. }
        ));
        // `operation` sans espace de noms : attribut inconnu
        let without = root_xml("<actif operation=\"merge\">true</actif>");
        assert_eq!(
            error_ed(ed_str(&without), "unknown-attribute"),
            DataError::UnknownAttribute {
                path: son(&root_child(), "actif"),
                attribute: "operation".to_owned(),
            }
        );
        // chaque valeur permise est acceptée
        for op in ["merge", "replace", "create", "delete", "remove"] {
            let xml = format!(
                "<racine xmlns=\"{NS_TD}\" xmlns:nc=\"{NS_NC}\"><actif nc:operation=\"{op}\">true</actif></racine>"
            );
            let read_data = ed_str(&xml).unwrap();
            let kind = OperationKind::from_xml(op);
            assert_eq!(read_data.roots[0].children[0].operation, kind);
        }
    }

    #[test]
    fn x32_insert_on_system_list() {
        // exigence: RFC7950-8.3.1-MUST-8
        let r = decoder_edition_xml(&ctx(), &bytes("err-insert-systeme.xml"), &opts());
        assert_eq!(
            error_ed(r, "unknown-attribute"),
            DataError::UnknownAttribute {
                path: ifc("ge0"),
                attribute: "insert".to_owned(),
            }
        );
        // `insert` sur une feuille ordinaire
        let leaf_xml = root_xml_yang("<actif yang:insert=\"first\">true</actif>");
        assert!(matches!(
            error_ed(ed_str(&leaf_xml), "unknown-attribute"),
            DataError::UnknownAttribute { .. }
        ));
        // `insert` sur une liste de feuilles `ordered-by system`
        let system = root_xml_yang("<ports-libres yang:insert=\"first\">5</ports-libres>");
        assert!(matches!(
            error_ed(ed_str(&system), "unknown-attribute"),
            DataError::UnknownAttribute { .. }
        ));
    }

    #[test]
    fn x33_insert_without_key() {
        // exigence: RFC7950-8.3.1-MUST-7, RFC7950-7.8.6-MUST-1
        let regle5 = root_child().join(ek(TD, "regle", &[("seq", "5")]));
        let r = decoder_edition_xml(&ctx(), &bytes("err-insert-sans-cle.xml"), &opts());
        assert_eq!(
            error_ed(r, "missing-attribute"),
            DataError::MissingAttribute {
                path: regle5.clone(),
                attribute: "key".to_owned(),
            }
        );
        for (key, expected) in [
            ("nimporte", "nimporte"),
            ("[id='3']", "[id='3']"),
            ("[seq='abc']", "[seq='abc']"),
            ("[seq='1'][seq='2']", "[seq='1'][seq='2']"),
        ] {
            let xml = root_xml_yang(&format!(
                "<regle yang:insert=\"before\" yang:key=\"{key}\"><seq>5</seq><action>accepter</action></regle>"
            ));
            assert_eq!(
                error_ed(ed_str(&xml), "bad-attribute"),
                DataError::InvalidAttribute {
                    path: regle5.clone(),
                    attribute: "key".to_owned(),
                    value: expected.to_owned(),
                }
            );
        }
        // liste de feuilles : `before` / `after` exigent `value`
        let without_value = root_xml_yang(
            "<interface><nom>ge0</nom><groupes yang:insert=\"after\">g</groupes></interface>",
        );
        assert_eq!(
            error_ed(ed_str(&without_value), "missing-attribute"),
            DataError::MissingAttribute {
                path: ifc("ge0").join(evnt(TD, "groupes", "g")),
                attribute: "value".to_owned(),
            }
        );
        // `key` sans `before` / `after` : attribut inconnu
        let key_only = root_xml_yang(
            "<regle yang:insert=\"first\" yang:key=\"[seq='1']\"><seq>5</seq><action>accepter</action></regle>",
        );
        assert!(matches!(
            error_ed(ed_str(&key_only), "unknown-attribute"),
            DataError::UnknownAttribute { .. }
        ));
    }

    // ------------------------------------------------------------------ X38

    #[test]
    fn x38_big_document() {
        // exigence: BRIEF-TEST-3
        let mut a = empty();
        for i in 0..5000u32 {
            let c = ifc(&format!("if{i:05}"));
            set(
                &mut a,
                &son(&c, "description"),
                chain(&format!("interface numero {i}")),
            );
            set(
                &mut a,
                &son(&c, "mtu"),
                DataValue::Uint16(68 + (i % 9000) as u16),
            );
            set(
                &mut a,
                &son(&c, "etat"),
                DataValue::Enumeration("active".to_owned()),
            );
            set(&mut a, &son(&c, "vitesse"), DataValue::Uint32(i));
            set(
                &mut a,
                &son(&c, "poids"),
                DataValue::Decimal64 {
                    mantissa: i64::from(i),
                    digits: 2,
                },
            );
            set(
                &mut a,
                &son(&c, "drapeaux"),
                DataValue::Bits(vec!["a".to_owned(), "c".to_owned()]),
            );
            set(
                &mut a,
                &son(&c, "cle-publique"),
                DataValue::Binary(vec![1, 2, 3]),
            );
            set(&mut a, &son(&c, "vlan"), DataValue::Uint16((i % 4000) as u16));
            set(&mut a, &c.join(e(TA, "cout")), DataValue::Uint32(i));
        }
        // racine + 5 000 entrées + 5 000 x 10 feuilles (clé comprise)
        assert_eq!(a.size(), 55_001);
        let start = Instant::now();
        let xml = encoder_xml(&a, &compact());
        let reread = dec_str(&xml).unwrap();
        assert_eq!(reread, a);
        assert!(start.elapsed() < Duration::from_secs(10));
    }
    #[test]
    fn x24b_yang_key_literals() {
        // exigence: RFC7950-7.8.6-MUST-1, RFC7950-8.3.1-MUST-7
        let entry = |name: &str, reference: &str| {
            let c = root_child().join(ek(TD, "alias", &[("nom", name)]));
            let ref_pred = Predicate::Keys(vec![("nom".to_owned(), reference.to_owned())]);
            node(
                c.clone(),
                None,
                None,
                Some(Position::Before(ref_pred)),
                vec![leaf(&c, "nom", chain(name))],
            )
        };
        for (reference, attribute) in [
            ("ab", "[nom='ab']"),
            ("o'k", "[nom=&quot;o'k&quot;]"),
            ("a\"b", "[nom='a&quot;b']"),
        ] {
            let edition = revision_root(vec![entry("n1", reference)]);
            let xml = encoder_edition_xml(&edition, &compact()).unwrap();
            assert_eq!(
                xml,
                format!(
                    "<racine xmlns=\"{NS_TD}\" xmlns:yang=\"{NS_YANG}\"><alias yang:insert=\"before\" yang:key=\"{attribute}\"><nom>n1</nom></alias></racine>"
                )
            );
            assert_eq!(ed_str(&xml).unwrap(), edition);
        }
        let mix = revision_root(vec![entry("n1", "a'b\"c")]);
        let err = encoder_edition_xml(&mix, &compact()).unwrap_err();
        assert_eq!(err.netconf_label(), "bad-attribute");
        assert!(matches!(
            err,
            DataError::InvalidAttribute { ref attribute, .. } if attribute == "key"
        ));
        // l'ordre utilisateur de `alias` est conservé au décodage
        let two = root_xml("<alias><nom>z</nom></alias><alias><nom>a</nom></alias>");
        let lu = dec_str(&two).unwrap();
        assert_eq!(encoder_xml(&lu, &compact()), two);
    }

    fn ctx_reserve() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let mut c = ContextBuilder::new();
            for f in [
                "schema/t-donnees.yang",
                "schema/t-aug.yang",
                "schema/t-res-prefixe-n.yang",
                "schema/t-res-prefixe-y.yang",
            ] {
                c = c
                    .add_module_text(&text(f), FormatSource::Yang)
                    .unwrap();
            }
            Arc::new(c.compile().unwrap())
        }))
    }

    #[test]
    fn x39_reserved_prefixes() {
        // exigence: RFC7950-9.10.3-MUST-1
        let kind = son(&ifc("ge0"), "genre");
        for (module, space, path_prefix) in [
            ("t-res-pn", "urn:nos:test:reserve-nc", "nc2"),
            ("t-res-py", "urn:nos:test:reserve-yang", "yang2"),
        ] {
            let mut a = DataTree::new(ctx_reserve());
            let v = DataValue::Identityref(Identity::new_value(module, "special"));
            set(&mut a, &kind, v);
            let expected = root_xml(&format!(
                "<interface><nom>ge0</nom><genre xmlns:{path_prefix}=\"{space}\">{path_prefix}:special</genre></interface>"
            ));
            let output = encoder_xml(&a, &compact());
            assert_eq!(output, expected);
            let reread = decoder_xml(&ctx_reserve(), output.as_bytes(), &opts()).unwrap();
            assert_eq!(reread, a);
            // un document qui lie lui-même `nc` ou `yang` à ce module est aussi accepté
            let free = root_xml(&format!(
                "<interface><nom>ge0</nom><genre xmlns:nc=\"{space}\">nc:special</genre></interface>"
            ));
            let relu2 = decoder_xml(&ctx_reserve(), free.as_bytes(), &opts()).unwrap();
            assert_eq!(relu2, a);
        }
    }

    #[test]
    fn x40_config_false_with_scope_all() {
        // exigence: RFC7950-9.1-MUST-2
        let mut a = tree_complete();
        let entries = son(&son(&ifc("ge1"), "compteurs"), "entrees");
        set(&mut a, &entries, DataValue::Uint64(18_446_744_073_709_551_615));
        let xml = encoder_xml(&a, &compact());
        assert!(xml.contains("<compteurs><entrees>18446744073709551615</entrees></compteurs>"));
        let err = error(dec_str(&xml), "bad-element");
        assert_eq!(
            err,
            DataError::NodeNotConfig {
                path: son(&ifc("ge1"), "compteurs")
            }
        );
        let everything = DecodingOptions {
            scope: Scope::All,
            ..DecodingOptions::default()
        };
        let reread = decoder_xml(&ctx(), xml.as_bytes(), &everything).unwrap();
        assert_eq!(reread, a);
        assert_eq!(encoder_xml(&reread, &compact()), xml);
    }

    #[test]
    fn x41_exception_i13_erasure_empty_value() {
        // exigence: RFC6241-7.2-MUST-1
        for op in [OperationKind::Erasure, OperationKind::Removal] {
            let note = son(&root_child(), "note");
            let edition = revision_root(vec![node(
                note,
                Some(chain("")),
                Some(op),
                None,
                Vec::new(),
            )]);
            let xml = encoder_edition_xml(&edition, &compact()).unwrap();
            assert!(xml.contains(&format!("<note nc:operation=\"{}\"/>", op.xml_name())));
            let reread_entry = ed_str(&xml).unwrap();
            let n = &reread_entry.roots[0].children[0];
            assert_eq!(n.value, None);
            assert_eq!(n.operation, Some(op));
        }
        // hors effacement, la chaîne vide fait l'aller-retour
        let empty_ok = revision_root(vec![leaf(&root_child(), "note", chain(""))]);
        let xml = encoder_edition_xml(&empty_ok, &compact()).unwrap();
        assert_eq!(ed_str(&xml).unwrap(), empty_ok);
    }
}
