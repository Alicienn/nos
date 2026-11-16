//! Propriétés du codec XML de `nos-data` (WP113T) : aller-retour, stabilité des octets, éditions,
//! robustesse face à des octets hostiles. Les modules YANG viennent de
//! `tests/fixtures/codec_xml/schema/`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use nos_data::tree::{DataTree, Position};
    use nos_data::path::{DataPath, Step, Predicate};
    use nos_data::codec_xml::{
        Unknowns, DecodingOptions, EncodingOptions, decoder_edition_xml, decoder_xml,
        encoder_edition_xml, encoder_xml,
    };
    use nos_data::merge::{Edition, OperationKind, Insertion, NodeEdition};
    use nos_data::value::DataValue;
    use nos_data::validation::Scope;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource, Identity};
    use proptest::prelude::*;

    const TD: &str = "t-donnees";
    const TA: &str = "t-aug";

    // ------------------------------------------------------------------ aides

    fn folder() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codec_xml")
    }

    fn file_text(name: &str) -> String {
        std::fs::read_to_string(folder().join(name)).unwrap()
    }

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let c = ContextBuilder::new()
                .add_module_text(&file_text("schema/t-donnees.yang"), FormatSource::Yang)
                .unwrap()
                .add_module_text(&file_text("schema/t-aug.yang"), FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap();
            Arc::new(c)
        }))
    }

    fn config() -> ProptestConfig {
        ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    /// Décodage avec les nœuds `config false` (I12).
    fn everything() -> DecodingOptions {
        DecodingOptions {
            scope: Scope::All,
            ..DecodingOptions::default()
        }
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

    fn chain(s: &str) -> DataValue {
        DataValue::Chain(s.to_owned())
    }

    fn set(a: &mut DataTree, c: &DataPath, v: DataValue) {
        a.define_leaf(c, v).unwrap();
    }

    fn mk(a: &mut DataTree, c: &DataPath) {
        a.create(c).unwrap();
    }

    // ------------------------------------------------------------ générateurs

    /// Texte libre : caractères spéciaux du XML, retours chariot, tabulations, accents.
    fn text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 <>&\"'é\r\n\t]{0,20}"
    }

    fn not_text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 <>&\"'é\r\n\t]{1,20}"
    }

    /// Texte sûr pour une valeur d'attribut (pas de `\n` ni de tabulation).
    fn attribute_text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 <>&\"'é]{1,10}"
    }

    #[derive(Debug, Clone)]
    struct Iface {
        desc: Option<String>,
        mtu: Option<u16>,
        state: Option<bool>,
        kind: Option<u8>,
        speed: Option<Option<u32>>,
        weight: Option<i64>,
        flags: Option<(bool, bool, bool)>,
        iteration: bool,
        key: Option<Vec<u8>>,
        groups: Vec<String>,
        labels: BTreeSet<String>,
        watch: Option<Option<u8>>,
        mode: (u8, u16, BTreeSet<u16>),
        cost: Option<u32>,
        counter: Option<u64>,
    }

    fn iface() -> impl Strategy<Value = Iface> {
        let a = (
            proptest::option::of(text()),
            proptest::option::of(68u16..=9216),
            proptest::option::of(any::<bool>()),
            proptest::option::of(0u8..3),
            proptest::option::of(proptest::option::of(any::<u32>())),
            proptest::option::of(-100_000i64..100_000),
            proptest::option::of((any::<bool>(), any::<bool>(), any::<bool>())),
        );
        let b = (
            any::<bool>(),
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..8)),
            proptest::collection::vec(not_text(), 0..4),
            proptest::collection::btree_set(not_text(), 0..4),
            proptest::option::of(proptest::option::of(any::<u8>())),
            (
                0u8..3,
                any::<u16>(),
                proptest::collection::btree_set(any::<u16>(), 0..4),
            ),
            proptest::option::of(any::<u32>()),
            proptest::option::of(any::<u64>()),
        );
        (a, b).prop_map(|(a, b)| Iface {
            desc: a.0,
            mtu: a.1,
            state: a.2,
            kind: a.3,
            speed: a.4,
            weight: a.5,
            flags: a.6,
            iteration: b.0,
            key: b.1,
            groups: b.2,
            labels: b.3,
            watch: b.4,
            mode: b.5,
            cost: b.6,
            counter: b.7,
        })
    }

    #[derive(Debug, Clone)]
    struct Spec {
        host_name: Option<String>,
        note: Option<String>,
        active: Option<bool>,
        ifaces: BTreeMap<String, Iface>,
        neighbors: BTreeMap<(String, String), Option<u8>>,
        rules: Vec<(u32, bool, Option<String>)>,
        servers: Vec<String>,
        free_list: BTreeSet<u16>,
    }

    fn spec() -> impl Strategy<Value = Spec> {
        (
            proptest::option::of(not_text()),
            proptest::option::of(text()),
            proptest::option::of(any::<bool>()),
            proptest::collection::btree_map(not_text(), iface(), 0..5),
            proptest::collection::btree_map(
                (not_text(), not_text()),
                proptest::option::of(any::<u8>()),
                0..4,
            ),
            proptest::collection::vec(
                (any::<u32>(), any::<bool>(), proptest::option::of(text())),
                0..6,
            ),
            proptest::collection::vec(not_text(), 0..4),
            proptest::collection::btree_set(any::<u16>(), 0..5),
        )
            .prop_map(
                |(host_name, note, active, ifaces, neighbors, rules, servers, free_list)| Spec {
                    host_name: host_name.map(|s| s.chars().take(32).collect()),
                    note,
                    active,
                    ifaces,
                    neighbors,
                    rules,
                    servers,
                    free_list,
                },
            )
    }

    fn add_interface(a: &mut DataTree, name: &str, i: &Iface, inverse: bool) {
        let c = ifc(name);
        mk(a, &c);
        if let Some(d) = &i.desc {
            set(a, &son(&c, "description"), chain(d));
        }
        if let Some(m) = i.mtu {
            set(a, &son(&c, "mtu"), DataValue::Uint16(m));
        }
        if let Some(active) = i.state {
            let enum_name = if active { "active" } else { "inactive" };
            set(
                a,
                &son(&c, "etat"),
                DataValue::Enumeration(enum_name.to_owned()),
            );
        }
        if let Some(g) = i.kind {
            let id = match g {
                0 => Identity::new_value(TD, "ethernet"),
                1 => Identity::new_value(TD, "boucle"),
                _ => Identity::new_value(TA, "rapide"),
            };
            set(a, &son(&c, "genre"), DataValue::Identityref(id));
        }
        match i.speed {
            Some(Some(n)) => set(a, &son(&c, "vitesse"), DataValue::Uint32(n)),
            Some(None) => set(
                a,
                &son(&c, "vitesse"),
                DataValue::Enumeration("auto".to_owned()),
            ),
            None => {}
        }
        if let Some(mantissa) = i.weight {
            let v = DataValue::Decimal64 {
                mantissa,
                digits: 2,
            };
            set(a, &son(&c, "poids"), v);
        }
        if let Some((x, y, z)) = i.flags {
            let mut bits = Vec::new();
            for (present, nom_bit) in [(x, "a"), (y, "b"), (z, "c")] {
                if present {
                    bits.push(nom_bit.to_owned());
                }
            }
            set(a, &son(&c, "drapeaux"), DataValue::Bits(bits));
        }
        if i.iteration {
            mk(a, &son(&c, "boucle-locale"));
        }
        if let Some(bytes) = &i.key {
            set(
                a,
                &son(&c, "cle-publique"),
                DataValue::Binary(bytes.clone()),
            );
        }
        let mut seen_items = HashSet::new();
        for g in &i.groups {
            if seen_items.insert(g.clone()) {
                set(a, &c.join(evnt(TD, "groupes", g)), chain(g));
            }
        }
        let labels: Vec<&String> = if inverse {
            i.labels.iter().rev().collect()
        } else {
            i.labels.iter().collect()
        };
        for t in labels {
            set(a, &c.join(evnt(TD, "etiquettes", t)), chain(t));
        }
        match i.watch {
            Some(Some(threshold)) => set(
                a,
                &son(&son(&c, "surveillance"), "seuil"),
                DataValue::Uint8(threshold),
            ),
            Some(None) => mk(a, &son(&c, "surveillance")),
            None => {}
        }
        match i.mode.0 {
            1 => set(a, &son(&c, "vlan"), DataValue::Uint16(i.mode.1)),
            2 => {
                for v in &i.mode.2 {
                    set(
                        a,
                        &c.join(evnt(TD, "vlans", &v.to_string())),
                        DataValue::Uint16(*v),
                    );
                }
            }
            _ => {}
        }
        if let Some(n) = i.counter {
            let c2 = son(&son(&c, "compteurs"), "entrees");
            set(a, &c2, DataValue::Uint64(n));
        }
        if let Some(n) = i.cost {
            set(a, &c.join(e(TA, "cout")), DataValue::Uint32(n));
        }
    }

    /// Construit l'arbre de `s`. Avec `inverse`, les listes `ordered-by system` sont insérées
    /// dans l'ordre inverse (l'arbre obtenu doit être le même).
    fn build(s: &Spec, inverse: bool) -> DataTree {
        let mut a = DataTree::new(ctx());
        let r = root_child();
        if let Some(n) = &s.host_name {
            set(&mut a, &son(&r, "nom-hote"), chain(n));
        }
        if let Some(n) = &s.note {
            set(&mut a, &son(&r, "note"), chain(n));
        }
        if let Some(b) = s.active {
            set(&mut a, &son(&r, "actif"), DataValue::Boolean(b));
        }
        let ifaces: Vec<(&String, &Iface)> = if inverse {
            s.ifaces.iter().rev().collect()
        } else {
            s.ifaces.iter().collect()
        };
        for (name, i) in ifaces {
            add_interface(&mut a, name, i, inverse);
        }
        let neighbors: Vec<(&(String, String), &Option<u8>)> = if inverse {
            s.neighbors.iter().rev().collect()
        } else {
            s.neighbors.iter().collect()
        };
        for ((address, vrf), weight) in neighbors {
            let c = r.join(ek(TD, "voisin", &[("adresse", address), ("vrf", vrf)]));
            mk(&mut a, &c);
            if let Some(p) = weight {
                set(&mut a, &son(&c, "poids"), DataValue::Uint8(*p));
            }
        }
        let mut seen_items = HashSet::new();
        for (seq, accepter, comment) in &s.rules {
            if !seen_items.insert(*seq) {
                continue;
            }
            let c = r.join(ek(TD, "regle", &[("seq", &seq.to_string())]));
            let action = if *accepter { "accepter" } else { "refuser" };
            set(
                &mut a,
                &son(&c, "action"),
                DataValue::Enumeration(action.to_owned()),
            );
            if let Some(t) = comment {
                set(&mut a, &son(&c, "commentaire"), chain(t));
            }
        }
        let mut seen_items = HashSet::new();
        for t in &s.servers {
            if seen_items.insert(t.clone()) {
                set(&mut a, &r.join(evnt(TD, "serveurs", t)), chain(t));
            }
        }
        let free_list: Vec<&u16> = if inverse {
            s.free_list.iter().rev().collect()
        } else {
            s.free_list.iter().collect()
        };
        for p in free_list {
            set(
                &mut a,
                &r.join(evnt(TD, "ports-libres", &p.to_string())),
                DataValue::Uint16(*p),
            );
        }
        a
    }

    // ------------------------------------------------------- éditions tirées

    #[derive(Debug, Clone)]
    struct EdIface {
        op: u8,
        mtu: Option<u16>,
        groups: BTreeMap<String, (u8, u8, String)>,
    }

    #[derive(Debug, Clone)]
    struct EdSpec {
        host_name: (u8, String, bool),
        ifaces: BTreeMap<String, EdIface>,
        rules: BTreeMap<u32, (u8, u8, u32, bool)>,
    }

    fn operation(n: u8) -> Option<OperationKind> {
        match n % 6 {
            0 => None,
            1 => Some(OperationKind::Merge),
            2 => Some(OperationKind::Replacement),
            3 => Some(OperationKind::Creation),
            4 => Some(OperationKind::Erasure),
            _ => Some(OperationKind::Removal),
        }
    }

    fn ed_spec() -> impl Strategy<Value = EdSpec> {
        let group = (0u8..6, 0u8..5, attribute_text());
        let iface_ed = (
            0u8..6,
            proptest::option::of(68u16..=9216),
            proptest::collection::btree_map(not_text(), group, 0..4),
        )
            .prop_map(|(op, mtu, groups)| EdIface { op, mtu, groups });
        (
            (0u8..6, not_text(), any::<bool>()),
            proptest::collection::btree_map(not_text(), iface_ed, 0..3),
            proptest::collection::btree_map(
                any::<u32>(),
                (0u8..6, 0u8..5, any::<u32>(), any::<bool>()),
                0..4,
            ),
        )
            .prop_map(|(host_name, ifaces, rules)| EdSpec {
                host_name,
                ifaces,
                rules,
            })
    }

    fn position(code: u8, reference: Predicate) -> Option<Position> {
        match code % 5 {
            0 => None,
            1 => Some(Position::First),
            2 => Some(Position::Last),
            3 => Some(Position::Before(reference)),
            _ => Some(Position::After(reference)),
        }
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

    fn build_edition(s: &EdSpec) -> Edition {
        let r = root_child();
        let mut children = Vec::new();
        let (op, texte_nom, without_value) = &s.host_name;
        let op_name = operation(*op);
        let erase = matches!(
            op_name,
            Some(OperationKind::Erasure | OperationKind::Removal)
        );
        let value = if erase && *without_value {
            None
        } else {
            Some(chain(texte_nom))
        };
        children.push(node(
            son(&r, "nom-hote"),
            value,
            op_name,
            None,
            Vec::new(),
        ));
        for (name, i) in &s.ifaces {
            let c = ifc(name);
            let mut sub = vec![leaf(&c, "nom", chain(name))];
            if let Some(m) = i.mtu {
                sub.push(leaf(&c, "mtu", DataValue::Uint16(m)));
            }
            for (value, (op, pos, reference)) in &i.groups {
                let mut reference = if reference == value {
                    format!("{reference}z")
                } else {
                    reference.clone()
                };
                if reference.contains('\'') && reference.contains('"') {
                    reference = reference.replace('\'', "");
                }
                sub.push(node(
                    c.join(evnt(TD, "groupes", value)),
                    Some(chain(value)),
                    operation(*op),
                    position(*pos, Predicate::DataValue(reference)),
                    Vec::new(),
                ));
            }
            children.push(node(c, None, operation(i.op), None, sub));
        }
        for (seq, (op, pos, reference, accepter)) in &s.rules {
            let c = r.join(ek(TD, "regle", &[("seq", &seq.to_string())]));
            let action = if *accepter { "accepter" } else { "refuser" };
            let sub = vec![
                leaf(&c, "seq", DataValue::Uint32(*seq)),
                leaf(&c, "action", DataValue::Enumeration(action.to_owned())),
            ];
            let reference = if reference == seq {
                reference.wrapping_add(1)
            } else {
                *reference
            };
            let ref_pred = Predicate::Keys(vec![("seq".to_owned(), reference.to_string())]);
            children.push(node(
                c,
                None,
                operation(*op),
                position(*pos, ref_pred),
                sub,
            ));
        }
        Edition {
            schema: ctx(),
            roots: vec![node(root_child(), None, None, None, children)],
        }
    }

    // ------------------------------------------------------- octets hostiles

    fn random_bytes() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 0..2048)
    }

    fn mutations() -> impl Strategy<Value = Vec<u8>> {
        (
            0usize..2,
            0usize..3,
            any::<usize>(),
            any::<usize>(),
            any::<u8>(),
        )
            .prop_map(|(quel, kind, p, q, byte)| {
                let name = if quel == 0 {
                    "complet-compact.xml"
                } else {
                    "edition.xml"
                };
                let mut doc = std::fs::read(folder().join(name)).unwrap();
                let n = doc.len();
                match kind {
                    0 => doc.truncate(p % (n + 1)),
                    1 => {
                        let i = p % n;
                        doc[i] = byte;
                    }
                    _ => {
                        let start = p % n;
                        let end = (start + 1 + q % 64).min(n);
                        let copy: Vec<u8> = doc[start..end].to_vec();
                        let _ = doc.splice(start..start, copy);
                    }
                }
                doc
            })
    }

    fn soup() -> impl Strategy<Value = Vec<u8>> {
        let chunks: Vec<&'static str> = vec![
            "<racine xmlns=\"urn:nos:test:donnees\">",
            "</racine>",
            "<interface>",
            "</interface>",
            "<nom>",
            "</nom>",
            "<",
            ">",
            "&",
            "&amp;",
            "&#",
            "<!--",
            "-->",
            "<![CDATA[",
            "]]>",
            "<?",
            "?>",
            "<!DOCTYPE",
            " xmlns:p=\"",
            "\"",
            "=",
            " nc:operation=\"merge\"",
            "yang:insert=\"before\"",
            "x",
            "/",
        ];
        proptest::collection::vec(proptest::sample::select(chunks), 0..40)
            .prop_map(|v| v.concat().into_bytes())
    }

    fn verify_robust(bytes: &[u8]) -> Result<(), TestCaseError> {
        let c = ctx();
        let variants = [
            DecodingOptions::default(),
            DecodingOptions {
                unknown_fields: Unknowns::Ignore,
                attribute_default: true,
                ..DecodingOptions::default()
            },
        ];
        let start = Instant::now();
        for o in &variants {
            let _ = decoder_xml(&c, bytes, o);
            let _ = decoder_edition_xml(&c, bytes, o);
        }
        prop_assert!(start.elapsed() < Duration::from_secs(1));
        Ok(())
    }

    // ------------------------------------------------------------- propriétés

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn x34_prop_aller_retour_arbre(s in spec()) {
            // exigence: RFC7950-9.1-MUST-2, RFC7950-7.8.5-MUST-1
            let a = build(&s, false);
            for o in [compact(), indented()] {
                let xml = encoder_xml(&a, &o);
                let reread = decoder_xml(&ctx(), xml.as_bytes(), &everything());
                prop_assert_eq!(reread, Ok(a.clone()));
            }
        }

        #[test]
        fn x35_prop_encodage_stable(s in spec()) {
            // exigence: RFC7950-9.1-MUST-2, RFC7950-7.7.8-MUST-1
            let a = build(&s, false);
            let xml = encoder_xml(&a, &compact());
            let reread = decoder_xml(&ctx(), xml.as_bytes(), &everything()).unwrap();
            prop_assert_eq!(encoder_xml(&reread, &compact()), xml.clone());
            let ind = encoder_xml(&a, &indented());
            let relu_ind = decoder_xml(&ctx(), ind.as_bytes(), &everything()).unwrap();
            prop_assert_eq!(encoder_xml(&relu_ind, &indented()), ind);
            let autre_ordre = build(&s, true);
            prop_assert_eq!(encoder_xml(&autre_ordre, &compact()), xml);
        }

        #[test]
        fn x36_prop_aller_retour_edition(s in ed_spec()) {
            // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2, RFC7950-7.7.9-MUST-1, RFC7950-7.8.6-MUST-1
            let edition = build_edition(&s);
            for o in [compact(), indented()] {
                let xml = encoder_edition_xml(&edition, &o).unwrap();
                let reread_entry = decoder_edition_xml(&ctx(), xml.as_bytes(), &DecodingOptions::default());
                match reread_entry {
                    Ok(r) => prop_assert_eq!(r.roots, edition.roots.clone()),
                    Err(err) => prop_assert!(false, "décodage refusé : {err} pour {xml}"),
                }
            }
        }

        #[test]
        fn x37_prop_jamais_de_panique_aleatoire(bytes in random_bytes()) {
            // exigence: BRIEF-TEST-3
            verify_robust(&bytes)?;
        }

        #[test]
        fn x37_prop_jamais_de_panique_mutations(bytes in mutations()) {
            // exigence: BRIEF-TEST-3
            verify_robust(&bytes)?;
        }

        #[test]
        fn x37_prop_jamais_de_panique_soupe(bytes in soup()) {
            // exigence: BRIEF-TEST-3
            verify_robust(&bytes)?;
        }
    }
}
