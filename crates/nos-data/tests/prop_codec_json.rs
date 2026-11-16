//! Propriétés du codec JSON de `nos-data` (WP410T) : aller-retour, UTF-8 sans doublon, noms
//! qualifiés, cohérence avec le codec XML, encodage déterministe, métadonnée `default`, robustesse
//! face à des entrées hostiles. Les modules YANG d'exemple (`example-network`, `example-extra`) sont écrits par
//! le projet, dans ce fichier ; ils sont identiques à ceux de `tests/codec_json.rs`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::sync::{Arc, OnceLock};

    use nos_data::tree::DataTree;
    use nos_data::path::{DataPath, Step, Predicate};
    use nos_data::codec_json::{
        JsonDecodingContext, EnvelopeJson, JsonDecodingOptions, JsonEncodingOptions,
        decoder_json, decode_json_detailed, decoder_operation_json, encoder_json,
        encode_json_to,
    };
    use nos_data::codec_xml::{Unknowns, DecodingOptions, decoder_xml, encoder_xml};
    use nos_data::defaults::DefaultMode;
    use nos_data::errors::DataError;
    use nos_data::value::DataValue;
    use nos_data::validation::Scope;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource, Identity};
    use proptest::prelude::*;

    const R: &str = "ex-reseau";
    const X: &str = "ex-extra";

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

    /// Étiquettes NETCONF permises pour une erreur de lecture (contrat WP401, section 4).
    const READ_LABELS: [&str; 8] = [
        "malformed-message",
        "unknown-element",
        "unknown-namespace",
        "bad-element",
        "invalid-value",
        "missing-element",
        "too-big",
        "unknown-attribute",
    ];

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

    fn config() -> ProptestConfig {
        ProptestConfig {
            cases: 256,
            failure_persistence: None,
            ..ProptestConfig::default()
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

    fn network() -> DataPath {
        DataPath::root().join(e(R, "reseau"))
    }

    fn son(parent: &DataPath, name: &str) -> DataPath {
        parent.join(e(R, name))
    }

    fn ifc(name: &str) -> DataPath {
        network().join(ek(R, "interface", &[("nom", name)]))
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

    fn empty() -> DataTree {
        DataTree::new(ctx())
    }

    fn decode_all() -> JsonDecodingOptions {
        JsonDecodingOptions {
            scope: Scope::All,
            ..JsonDecodingOptions::default()
        }
    }

    fn encode_all(indentation: Option<u8>, envelope: bool) -> JsonEncodingOptions {
        JsonEncodingOptions {
            indentation,
            scope: Scope::All,
            envelope: if envelope {
                Some(EnvelopeJson::Data)
            } else {
                None
            },
            ..JsonEncodingOptions::default()
        }
    }

    // ------------------------------------------------------------ générateurs

    /// Texte libre : caractères à échapper en JSON, accents, symboles, plan supplémentaire.
    fn text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 \"\\\\é€😀\n\t/:<>&']{0,12}"
    }

    fn not_text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 \"\\\\é€😀\n\t/:<>&']{1,8}"
    }

    /// Texte sans caractère que XML normalise ou refuse (pour la comparaison avec le codec XML).
    fn xml_text() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9<>&\"'é][a-zA-Z0-9 <>&\"'é]{0,10}"
    }

    #[derive(Debug, Clone)]
    struct Iface {
        mtu: Option<u16>,
        labels: BTreeSet<String>,
        packages: Option<u64>,
    }

    #[derive(Debug, Clone)]
    struct Spec {
        description: Option<String>,
        active: Option<bool>,
        mtu: Option<u16>,
        throughput: Option<u64>,
        delta: Option<i64>,
        ratio: Option<i64>,
        mode: Option<bool>,
        options: Option<(bool, bool)>,
        key: Option<Vec<u8>>,
        burst: bool,
        media: Option<u8>,
        value: Option<(bool, u8, String)>,
        small: Option<i8>,
        average: Option<i16>,
        signed: Option<i32>,
        byte: Option<u8>,
        count: Option<u32>,
        target: Option<u8>,
        band: Option<String>,
        servers: Vec<String>,
        labels: BTreeSet<String>,
        ifaces: BTreeMap<String, Iface>,
        rules: Vec<(u32, Option<String>)>,
        neighbors: BTreeMap<(String, String), Option<u8>>,
    }

    fn iface(chains: BoxedStrategy<String>) -> impl Strategy<Value = Iface> {
        (
            proptest::option::of(any::<u16>()),
            proptest::collection::btree_set(chains, 0..4),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(mtu, labels, packages)| Iface {
                mtu,
                labels,
                packages,
            })
    }

    fn spec_with(
        free: BoxedStrategy<String>,
        not_empty: BoxedStrategy<String>,
    ) -> impl Strategy<Value = Spec> {
        let a = (
            proptest::option::of(free.clone()),
            proptest::option::of(any::<bool>()),
            proptest::option::of(any::<u16>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<i64>()),
            proptest::option::of(-1_000_000i64..1_000_000),
            proptest::option::of(any::<bool>()),
            proptest::option::of((any::<bool>(), any::<bool>())),
        );
        let b = (
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..8)),
            any::<bool>(),
            proptest::option::of(0u8..3),
            proptest::option::of((any::<bool>(), any::<u8>(), free.clone())),
            proptest::option::of(any::<i8>()),
            proptest::option::of(any::<i16>()),
            proptest::option::of(any::<i32>()),
            proptest::option::of(any::<u8>()),
        );
        let c = (
            proptest::option::of(any::<u32>()),
            proptest::option::of(0u8..3),
            proptest::option::of(free.clone()),
            proptest::collection::vec(not_empty.clone(), 0..4),
            proptest::collection::btree_set(not_empty.clone(), 0..4),
            proptest::collection::btree_map(not_empty.clone(), iface(not_empty.clone()), 0..4),
            proptest::collection::vec((any::<u32>(), proptest::option::of(free)), 0..5),
            proptest::collection::btree_map(
                (not_empty.clone(), not_empty),
                proptest::option::of(any::<u8>()),
                0..3,
            ),
        );
        (a, b, c).prop_map(|(a, b, c)| Spec {
            description: a.0,
            active: a.1,
            mtu: a.2,
            throughput: a.3,
            delta: a.4,
            ratio: a.5,
            mode: a.6,
            options: a.7,
            key: b.0,
            burst: b.1,
            media: b.2,
            value: b.3,
            small: b.4,
            average: b.5,
            signed: b.6,
            byte: b.7,
            count: c.0,
            target: c.1,
            band: c.2,
            servers: c.3,
            labels: c.4,
            ifaces: c.5,
            rules: c.6,
            neighbors: c.7,
        })
    }

    fn spec() -> impl Strategy<Value = Spec> {
        spec_with(text().boxed(), not_text().boxed())
    }

    fn spec_xml() -> impl Strategy<Value = Spec> {
        spec_with(xml_text().boxed(), xml_text().boxed())
    }

    /// Construit l'arbre d'une spécification. `inverse` renverse l'ordre d'insertion des
    /// collections `ordered-by system` ; les collections `ordered-by user` gardent leur ordre.
    fn build(s: &Spec, inverse: bool) -> DataTree {
        let mut a = empty();
        let r = network();
        if let Some(d) = &s.description {
            set(&mut a, &son(&r, "description"), chain(d));
        }
        if let Some(v) = s.active {
            set(&mut a, &son(&r, "actif"), DataValue::Boolean(v));
        }
        if let Some(v) = s.mtu {
            set(&mut a, &son(&r, "mtu"), DataValue::Uint16(v));
        }
        if let Some(v) = s.throughput {
            set(&mut a, &son(&r, "debit"), DataValue::Uint64(v));
        }
        if let Some(v) = s.delta {
            set(&mut a, &son(&r, "delta"), DataValue::Int64(v));
        }
        if let Some(mantissa) = s.ratio {
            let v = DataValue::Decimal64 {
                mantissa,
                digits: 2,
            };
            set(&mut a, &son(&r, "ratio"), v);
        }
        if let Some(m) = s.mode {
            let name = if m { "auto" } else { "manuel" };
            set(
                &mut a,
                &son(&r, "mode"),
                DataValue::Enumeration(name.to_owned()),
            );
        }
        if let Some((x, y)) = s.options {
            let mut bits = Vec::new();
            if x {
                bits.push("rapide".to_owned());
            }
            if y {
                bits.push("chiffre".to_owned());
            }
            set(&mut a, &son(&r, "options"), DataValue::Bits(bits));
        }
        if let Some(bytes) = &s.key {
            set(
                &mut a,
                &son(&r, "cle-publique"),
                DataValue::Binary(bytes.clone()),
            );
        }
        if s.burst {
            mk(&mut a, &son(&r, "rafale"));
        }
        if let Some(m) = s.media {
            let id = match m {
                0 => Identity::new_value(R, "fibre"),
                1 => Identity::new_value(R, "radio"),
                _ => Identity::new_value(X, "cuivre"),
            };
            set(&mut a, &son(&r, "type"), DataValue::Identityref(id));
        }
        if let Some((count, n, text)) = &s.value {
            let v = if *count {
                DataValue::Uint8(*n)
            } else {
                // une lettre en tête : jamais lue comme un nombre par le membre `uint8`
                DataValue::Chain(format!("x{text}"))
            };
            set(&mut a, &son(&r, "valeur"), v);
        }
        if let Some(v) = s.small {
            set(&mut a, &son(&r, "petit"), DataValue::Int8(v));
        }
        if let Some(v) = s.average {
            set(&mut a, &son(&r, "moyen"), DataValue::Int16(v));
        }
        if let Some(v) = s.signed {
            set(&mut a, &son(&r, "signe"), DataValue::Int32(v));
        }
        if let Some(v) = s.byte {
            set(&mut a, &son(&r, "octet"), DataValue::Uint8(v));
        }
        if let Some(v) = s.count {
            set(&mut a, &son(&r, "compte"), DataValue::Uint32(v));
        }
        if let Some(c) = s.target {
            let text = match c {
                0 => "/ex-reseau:reseau/mtu",
                1 => "/ex-reseau:reseau/ex-extra:bande",
                _ => "/ex-reseau:reseau/interface[nom='eth0']",
            };
            a.define_text(&son(&r, "cible"), text).unwrap();
        }
        if let Some(b) = &s.band {
            set(&mut a, &r.join(e(X, "bande")), chain(b));
        }
        let mut seen_items = HashSet::new();
        for v in &s.servers {
            if seen_items.insert(v.clone()) {
                set(&mut a, &r.join(evnt(R, "serveur", v)), chain(v));
            }
        }
        let labels: Vec<&String> = if inverse {
            s.labels.iter().rev().collect()
        } else {
            s.labels.iter().collect()
        };
        for t in labels {
            set(&mut a, &r.join(evnt(R, "etiquette", t)), chain(t));
        }
        let ifaces: Vec<(&String, &Iface)> = if inverse {
            s.ifaces.iter().rev().collect()
        } else {
            s.ifaces.iter().collect()
        };
        for (name, i) in ifaces {
            let c = ifc(name);
            mk(&mut a, &c);
            if let Some(v) = i.mtu {
                set(&mut a, &son(&c, "mtu"), DataValue::Uint16(v));
            }
            for t in &i.labels {
                set(&mut a, &c.join(evnt(R, "etiquette", t)), chain(t));
            }
            if let Some(p) = i.packages {
                set(
                    &mut a,
                    &son(&son(&c, "stats"), "paquets"),
                    DataValue::Uint64(p),
                );
            }
        }
        let mut seqs = HashSet::new();
        for (seq, action) in &s.rules {
            if seqs.insert(*seq) {
                let c = r.join(ek(R, "regle", &[("seq", &seq.to_string())]));
                mk(&mut a, &c);
                if let Some(t) = action {
                    set(&mut a, &son(&c, "action"), chain(t));
                }
            }
        }
        let neighbors: Vec<(&(String, String), &Option<u8>)> = if inverse {
            s.neighbors.iter().rev().collect()
        } else {
            s.neighbors.iter().collect()
        };
        for ((address, vrf), weight) in neighbors {
            let c = r.join(ek(R, "voisin", &[("adresse", address), ("vrf", vrf)]));
            mk(&mut a, &c);
            if let Some(p) = weight {
                set(&mut a, &son(&c, "poids"), DataValue::Uint8(*p));
            }
        }
        a
    }

    // ------------------------------------------------- vérificateur de doublons

    fn blanks(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\n' | b'\r' | b'\t') {
            *i += 1;
        }
    }

    /// Lit une chaîne JSON à partir du guillemet ouvrant et rend son texte brut (échappements
    /// non interprétés : deux orthographes d'un même nom restent distinctes, ce qui suffit ici).
    fn read_string(b: &[u8], i: &mut usize) -> Option<Vec<u8>> {
        if b.get(*i) != Some(&b'"') {
            return None;
        }
        *i += 1;
        let start = *i;
        while *i < b.len() {
            match b[*i] {
                b'\\' => *i += 2,
                b'"' => {
                    let raw = b[start..*i].to_vec();
                    *i += 1;
                    return Some(raw);
                }
                _ => *i += 1,
            }
        }
        None
    }

    /// `Some(true)` : valeur bien formée sans membre en double ; `Some(false)` : doublon ;
    /// `None` : texte mal formé.
    fn without_duplicate_value(b: &[u8], i: &mut usize) -> Option<bool> {
        blanks(b, i);
        match *b.get(*i)? {
            b'{' => {
                *i += 1;
                let mut ok = true;
                let mut seen_items: HashSet<Vec<u8>> = HashSet::new();
                blanks(b, i);
                if b.get(*i) == Some(&b'}') {
                    *i += 1;
                    return Some(true);
                }
                loop {
                    blanks(b, i);
                    let key = read_string(b, i)?;
                    if !seen_items.insert(key) {
                        ok = false;
                    }
                    blanks(b, i);
                    if b.get(*i) != Some(&b':') {
                        return None;
                    }
                    *i += 1;
                    ok &= without_duplicate_value(b, i)?;
                    blanks(b, i);
                    match *b.get(*i)? {
                        b',' => *i += 1,
                        b'}' => {
                            *i += 1;
                            return Some(ok);
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                *i += 1;
                let mut ok = true;
                blanks(b, i);
                if b.get(*i) == Some(&b']') {
                    *i += 1;
                    return Some(true);
                }
                loop {
                    ok &= without_duplicate_value(b, i)?;
                    blanks(b, i);
                    match *b.get(*i)? {
                        b',' => *i += 1,
                        b']' => {
                            *i += 1;
                            return Some(ok);
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => {
                read_string(b, i)?;
                Some(true)
            }
            _ => {
                let start = *i;
                while *i < b.len()
                    && !matches!(b[*i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
                {
                    *i += 1;
                }
                if *i == start { None } else { Some(true) }
            }
        }
    }

    fn without_duplicate(text: &str) -> bool {
        let b = text.as_bytes();
        let mut i = 0;
        let r = without_duplicate_value(b, &mut i);
        blanks(b, &mut i);
        r == Some(true) && i == b.len()
    }

    // --------------------------------------------------- générateur d'entrées hostiles

    /// Un JSON quelconque, déjà écrit en texte, avec des noms de membres du schéma d'exemple.
    #[derive(Debug, Clone)]
    enum Day {
        Reads(String),
        Tab(Vec<Day>),
        Obj(Vec<(String, Day)>),
    }

    fn render(j: &Day, output: &mut String) {
        match j {
            Day::Reads(t) => output.push_str(t),
            Day::Tab(v) => {
                output.push('[');
                for (n, x) in v.iter().enumerate() {
                    if n > 0 {
                        output.push(',');
                    }
                    render(x, output);
                }
                output.push(']');
            }
            Day::Obj(v) => render_as_object(v, output),
        }
    }

    fn render_as_object(v: &[(String, Day)], output: &mut String) {
        output.push('{');
        for (n, (k, x)) in v.iter().enumerate() {
            if n > 0 {
                output.push(',');
            }
            output.push('"');
            output.push_str(k);
            output.push_str("\":");
            render(x, output);
        }
        output.push('}');
    }

    fn member_name() -> impl Strategy<Value = String> {
        prop::sample::select(vec![
            "ex-reseau:reseau",
            "ex-extra:supplement",
            "ietf-restconf:data",
            "ex-reseau:input",
            "ex-reseau:output",
            "reseau",
            "description",
            "mtu",
            "@mtu",
            "ex-reseau:mtu",
            "interface",
            "nom",
            "etiquette",
            "serveur",
            "regle",
            "seq",
            "voisin",
            "adresse",
            "vrf",
            "stats",
            "paquets",
            "secours",
            "resolveur",
            "dns",
            "@dns",
            "ex-extra:bande",
            "ietf-netconf-with-defaults:default",
            "type",
            "cible",
            "valeur",
            "selon",
            "rafale",
            "delai",
            "@",
            "libre-d",
            "zzz",
        ])
        .prop_map(str::to_owned)
    }

    fn literal() -> impl Strategy<Value = Day> {
        prop::sample::select(vec![
            "null",
            "true",
            "false",
            "0",
            "1",
            "-1",
            "1500",
            "70000",
            "1.5",
            "1e999999",
            "18446744073709551616",
            "\"\"",
            "\"a\"",
            "\"7\"",
            "\"ex-reseau:fibre\"",
            "\"ex-extra:cuivre\"",
            "\"auto\"",
            "\"AQID\"",
            "\"3.50\"",
            "\"rapide chiffre\"",
            "\"/ex-reseau:reseau/mtu\"",
        ])
        .prop_map(|t| Day::Reads(t.to_owned()))
    }

    fn json_any() -> impl Strategy<Value = Day> {
        literal().prop_recursive(6, 48, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Day::Tab),
                proptest::collection::vec((member_name(), inner), 0..4).prop_map(Day::Obj),
            ]
        })
    }

    fn document_arbitrary() -> impl Strategy<Value = String> {
        proptest::collection::vec((member_name(), json_any()), 0..4).prop_map(|members| {
            let mut s = String::new();
            render_as_object(&members, &mut s);
            s
        })
    }

    /// Un document valide et riche, point de départ des mutations.
    const BASE: &str = concat!(
        r#"{"ex-reseau:reseau":{"description":"coeur","mtu":1500,"debit":"9000000000","#,
        r#""ratio":"3.5","mode":"auto","options":"rapide","rafale":[null],"#,
        r#""type":"ex-extra:cuivre","valeur":7,"serveur":["b","a"],"#,
        r#""interface":[{"nom":"eth0","mtu":9000,"etiquette":["x"]}],"#,
        r#""regle":[{"seq":2},{"seq":1,"action":"a"}],"ex-extra:bande":"5g"},"#,
        r#""ex-extra:supplement":{"note":"n"}}"#
    );

    fn mutate(base: &[u8], kind: u8, pos: usize, length: usize, bytes: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        let p = pos % (v.len() + 1);
        let end = (p + length).min(v.len());
        match kind % 5 {
            0 => {
                v.drain(p..end);
            }
            1 => {
                for (n, o) in bytes.iter().enumerate() {
                    v.insert(p + n, *o);
                }
            }
            2 => {
                v.splice(p..end, bytes.iter().copied());
            }
            3 => v.truncate(p),
            _ => {
                let copy = v[p..end].to_vec();
                for (n, o) in copy.iter().enumerate() {
                    v.insert(p + n, *o);
                }
            }
        }
        v
    }

    /// Passe `bytes` à tous les décodeurs : aucun ne panique, chaque erreur a une étiquette de la
    /// liste fermée du contrat, et un arbre lu se réécrit puis se relit à l'identique.
    fn attempt(bytes: &[u8]) -> Result<(), TestCaseError> {
        let strict = JsonDecodingOptions {
            max_depth: 3,
            max_size: 64,
            ..JsonDecodingOptions::default()
        };
        let flexible = JsonDecodingOptions {
            unknown_fields: Unknowns::Ignore,
            metadata_default: true,
            scope: Scope::All,
            ..JsonDecodingOptions::default()
        };
        for options in [JsonDecodingOptions::default(), strict, flexible] {
            let contexts = [
                JsonDecodingContext::Data,
                JsonDecodingContext::Resource(network()),
                JsonDecodingContext::Child(network()),
            ];
            for context in &contexts {
                match decoder_json(&ctx(), bytes, context, &options) {
                    Ok(a) => {
                        if matches!(context, JsonDecodingContext::Data)
                            && !options.metadata_default
                            && options.scope == Scope::Config
                        {
                            let text = encoder_json(&a, &JsonEncodingOptions::default());
                            let reread = decoder_json(&ctx(), text.as_bytes(), context, &options);
                            prop_assert_eq!(reread, Ok(a));
                        }
                    }
                    Err(err) => {
                        prop_assert!(
                            READ_LABELS.contains(&err.netconf_label()),
                            "étiquette hors contrat : {:?}",
                            err
                        );
                    }
                }
            }
            if let Err(err) =
                decode_json_detailed(&ctx(), bytes, &JsonDecodingContext::Data, &options)
            {
                prop_assert!(READ_LABELS.contains(&err.netconf_label()));
            }
            for context in [
                JsonDecodingContext::OperationEntry(
                    DataPath::root().join(e(R, "redemarrer")),
                ),
                JsonDecodingContext::OperationOutput(ifc("eth0").join(e(R, "tester"))),
            ] {
                if let Err(err) = decoder_operation_json(&ctx(), bytes, &context, &options) {
                    prop_assert!(READ_LABELS.contains(&err.netconf_label()));
                }
            }
        }
        Ok(())
    }

    // ---------------------------------------------- arbres pour la métadonnée default

    #[derive(Debug, Clone)]
    struct DefaultsSpec {
        mtu: (bool, u16),
        ifaces: BTreeMap<String, (bool, u16)>,
        description: Option<String>,
        dns: Option<(u8, bool, bool)>,
    }

    fn spec_defaults() -> impl Strategy<Value = DefaultsSpec> {
        (
            (any::<bool>(), any::<u16>()),
            proptest::collection::btree_map("[a-z]{1,4}", (any::<bool>(), any::<u16>()), 0..4),
            proptest::option::of("[a-z\"é]{0,6}"),
            proptest::option::of((1u8..16, any::<bool>(), any::<bool>())),
        )
            .prop_map(|(mtu, ifaces, description, dns)| DefaultsSpec {
                mtu,
                ifaces,
                description,
                dns,
            })
    }

    /// Toutes les valeurs par défaut en usage sont présentes (marquées ou posées) : l'arbre est donc
    /// sa propre « forme complète ».
    fn build_defaults(s: &DefaultsSpec) -> DataTree {
        let mut a = empty();
        let r = network();
        if let Some(d) = &s.description {
            set(&mut a, &son(&r, "description"), chain(d));
        }
        let (brand, v) = s.mtu;
        if brand {
            a.define_default(&son(&r, "mtu"), DataValue::Uint16(1500))
                .unwrap();
        } else {
            set(&mut a, &son(&r, "mtu"), DataValue::Uint16(v));
        }
        for (name, (brand, v)) in &s.ifaces {
            let c = ifc(name);
            mk(&mut a, &c);
            if *brand {
                a.define_default(&son(&c, "mtu"), DataValue::Uint16(1500))
                    .unwrap();
            } else {
                set(&mut a, &son(&c, "mtu"), DataValue::Uint16(*v));
            }
        }
        if let Some((masked, marque_1, marque_2)) = s.dns {
            let resolver = son(&r, "resolveur");
            mk(&mut a, &resolver);
            let candidates = [
                ("1.1.1.1", marque_1),
                ("9.9.9.9", marque_2),
                ("8.8.8.8", false),
                ("4.4.4.4", false),
            ];
            for (n, (value, brand)) in candidates.iter().enumerate() {
                if masked & (1 << n) == 0 {
                    continue;
                }
                let c = resolver.join(evnt(R, "dns", value));
                if *brand {
                    a.define_default(&c, chain(value)).unwrap();
                } else {
                    set(&mut a, &c, chain(value));
                }
            }
        }
        a
    }

    // ------------------------------------------------------------- propriétés

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn prop_json_aller_retour(
            s in spec(),
            indentation in proptest::option::of(1u8..5),
            envelope in any::<bool>(),
        ) {
            // exigence: BRIEF-TEST-2, RFC7951-4-MUST-2
            let a = build(&s, false);
            let options = encode_all(indentation, envelope);
            let text = encoder_json(&a, &options);
            let reread = decoder_json(
                &ctx(),
                text.as_bytes(),
                &JsonDecodingContext::Data,
                &decode_all(),
            );
            prop_assert_eq!(reread.as_ref(), Ok(&a));
            // réencoder l'arbre relu donne les mêmes octets
            if let Ok(reread) = reread {
                prop_assert_eq!(encoder_json(&reread, &options), text);
            }
        }

        #[test]
        fn prop_json_utf8_sans_doublon(s in spec(), indentation in proptest::option::of(1u8..5)) {
            // exigence: RFC7951-5-MUST-1
            let a = build(&s, false);
            let options = encode_all(indentation, false);
            let mut output: Vec<u8> = Vec::new();
            encode_json_to(&a, &options, &mut output).unwrap();
            let text = String::from_utf8(output);
            prop_assert!(text.is_ok(), "le JSON produit n'est pas de l'UTF-8");
            let text = text.unwrap_or_default();
            prop_assert_eq!(&text, &encoder_json(&a, &options));
            prop_assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
            prop_assert!(without_duplicate(&text), "membre en double dans {}", text);
        }

        #[test]
        fn prop_json_premier_niveau_qualifie(s in spec()) {
            // exigence: RFC7951-4-MUST-2, RFC7951-4-MUST-3
            let a = build(&s, false);
            let text = encoder_json(&a, &encode_all(None, false));
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let root = v.as_object().unwrap();
            for (name, value) in root {
                prop_assert!(name.contains(':'), "membre de premier niveau non qualifié : {}", name);
                prop_assert_eq!(name.as_str(), "ex-reseau:reseau");
                // dessous : nom simple, sauf le membre ajouté par l'autre module
                let inner = value.as_object().unwrap();
                for (key, sub) in inner {
                    if key.contains(':') {
                        prop_assert_eq!(key.as_str(), "ex-extra:bande");
                    }
                    // les objets des listes n'ont que des noms simples
                    if let Some(entries) = sub.as_array() {
                        for entry in entries {
                            if let Some(object_value) = entry.as_object() {
                                for k in object_value.keys() {
                                    prop_assert!(!k.contains(':'), "nom qualifié inutile : {}", k);
                                }
                            }
                        }
                    }
                }
            }
        }

        #[test]
        fn prop_json_coherent_avec_xml(s in spec_xml()) {
            // exigence: BRIEF-TEST-2
            let a = build(&s, false);
            let xml = encoder_xml(&a, &nos_data::codec_xml::EncodingOptions::default());
            let par_xml = decoder_xml(
                &ctx(),
                xml.as_bytes(),
                &DecodingOptions { scope: Scope::All, ..DecodingOptions::default() },
            );
            let json = encoder_json(&a, &encode_all(None, false));
            let par_json = decoder_json(
                &ctx(),
                json.as_bytes(),
                &JsonDecodingContext::Data,
                &decode_all(),
            );
            prop_assert!(par_xml.is_ok());
            prop_assert_eq!(par_xml.as_ref().ok(), par_json.as_ref().ok());
            prop_assert_eq!(par_json.as_ref(), Ok(&a));
        }

        #[test]
        fn prop_json_encodage_deterministe(s in spec()) {
            // exigence: BRIEF-TEST-2
            let a = build(&s, false);
            let b = build(&s, true);
            prop_assert_eq!(&a, &b);
            for options in [encode_all(None, false), encode_all(Some(2), false), encode_all(None, true)] {
                prop_assert_eq!(encoder_json(&a, &options), encoder_json(&b, &options));
            }
            // et deux appels sur le même arbre donnent les mêmes octets
            prop_assert_eq!(
                encoder_json(&a, &encode_all(None, false)),
                encoder_json(&a, &encode_all(None, false))
            );
        }

        #[test]
        fn prop_json_default_aller_retour(s in spec_defaults()) {
            // exigence: RFC8040-4.8.9-MUST-6
            let a = build_defaults(&s);
            let options = JsonEncodingOptions {
                defaults_mode: DefaultMode::ReportAllBrands,
                ..JsonEncodingOptions::default()
            };
            let text = encoder_json(&a, &options);
            let reading = JsonDecodingOptions {
                metadata_default: true,
                ..JsonDecodingOptions::default()
            };
            let reread = decoder_json(&ctx(), text.as_bytes(), &JsonDecodingContext::Data, &reading);
            prop_assert_eq!(reread.as_ref(), Ok(&a));
            if let Ok(reread) = reread {
                // les marques reviennent nœud par nœud (l'égalité les ignore)
                for (path, view) in a.browse() {
                    let reread_entry = reread.obtain(&path);
                    prop_assert!(reread_entry.is_some(), "nœud perdu : {}", path);
                    if let Some(reread_entry) = reread_entry {
                        prop_assert_eq!(reread_entry.is_default(), view.is_default(), "marque de {}", path);
                    }
                }
                prop_assert_eq!(encoder_json(&reread, &options), text.clone());
            }
            // sans l'option, la métadonnée est refusée dès qu'un nœud est marqué
            if a.browse().any(|(_, v)| v.is_default()) {
                let without = decoder_json(
                    &ctx(),
                    text.as_bytes(),
                    &JsonDecodingContext::Data,
                    &JsonDecodingOptions::default(),
                );
                let label = without.err().map(|e: DataError| e.netconf_label());
                prop_assert_eq!(label, Some("unknown-attribute"));
            }
        }

        #[test]
        fn prop_json_decoder_sans_panique(
            raw in proptest::collection::vec(any::<u8>(), 0..200),
            document in document_arbitrary(),
            kind in any::<u8>(),
            pos in any::<usize>(),
            length in 0usize..8,
            bytes in proptest::collection::vec(any::<u8>(), 0..6),
        ) {
            // exigence: BRIEF-TEST-7
            attempt(&raw)?;
            attempt(document.as_bytes())?;
            attempt(&mutate(BASE.as_bytes(), kind, pos, length, &bytes))?;
            attempt(&mutate(document.as_bytes(), kind, pos, length, &bytes))?;
        }
    }
}
