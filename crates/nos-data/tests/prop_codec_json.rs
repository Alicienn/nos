//! Propriétés du codec JSON de `nos-data` (WP410T) : aller-retour, UTF-8 sans doublon, noms
//! qualifiés, cohérence avec le codec XML, encodage déterministe, métadonnée `default`, robustesse
//! face à des entrées hostiles. Les modules YANG d'exemple (`ex-reseau`, `ex-extra`) sont écrits par
//! le projet, dans ce fichier ; ils sont identiques à ceux de `tests/codec_json.rs`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::sync::{Arc, OnceLock};

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::{CheminDonnees, Etape, Predicat};
    use nos_data::codec_json::{
        ContexteDecodageJson, EnveloppeJson, OptionsDecodageJson, OptionsEncodageJson,
        decoder_json, decoder_json_detaille, decoder_operation_json, encoder_json,
        encoder_json_vers,
    };
    use nos_data::codec_xml::{Inconnus, OptionsDecodage, decoder_xml, encoder_xml};
    use nos_data::defauts::ModeDefauts;
    use nos_data::erreurs::ErreurDonnees;
    use nos_data::valeur::Valeur;
    use nos_data::validation::Portee;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, Identite};
    use proptest::prelude::*;

    const R: &str = "ex-reseau";
    const X: &str = "ex-extra";

    const YANG_RESEAU: &str = r#"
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
    const ETIQUETTES_LECTURE: [&str; 8] = [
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

    fn ctx() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let c = ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG_RESEAU, FormatSource::Yang)
                .unwrap()
                .ajouter_module_texte(YANG_EXTRA, FormatSource::Yang)
                .unwrap()
                .compiler()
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

    fn e(module: &str, nom: &str) -> Etape {
        Etape::simple(Some(module), nom)
    }

    fn ek(module: &str, nom: &str, cles: &[(&str, &str)]) -> Etape {
        let cles = cles
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Etape::nouvelle(Some(module), nom, Predicat::Cles(cles))
    }

    fn ev(module: &str, nom: &str, valeur: &str) -> Etape {
        Etape::nouvelle(Some(module), nom, Predicat::Valeur(valeur.to_owned()))
    }

    fn reseau() -> CheminDonnees {
        CheminDonnees::racine().joindre(e(R, "reseau"))
    }

    fn fils(parent: &CheminDonnees, nom: &str) -> CheminDonnees {
        parent.joindre(e(R, nom))
    }

    fn ifc(nom: &str) -> CheminDonnees {
        reseau().joindre(ek(R, "interface", &[("nom", nom)]))
    }

    fn chaine(s: &str) -> Valeur {
        Valeur::Chaine(s.to_owned())
    }

    fn set(a: &mut ArbreDonnees, c: &CheminDonnees, v: Valeur) {
        a.definir_feuille(c, v).unwrap();
    }

    fn mk(a: &mut ArbreDonnees, c: &CheminDonnees) {
        a.creer(c).unwrap();
    }

    fn vide() -> ArbreDonnees {
        ArbreDonnees::nouveau(ctx())
    }

    fn dec_tout() -> OptionsDecodageJson {
        OptionsDecodageJson {
            portee: Portee::Tout,
            ..OptionsDecodageJson::default()
        }
    }

    fn enc_tout(indentation: Option<u8>, enveloppe: bool) -> OptionsEncodageJson {
        OptionsEncodageJson {
            indentation,
            portee: Portee::Tout,
            enveloppe: if enveloppe {
                Some(EnveloppeJson::Data)
            } else {
                None
            },
            ..OptionsEncodageJson::default()
        }
    }

    // ------------------------------------------------------------ générateurs

    /// Texte libre : caractères à échapper en JSON, accents, symboles, plan supplémentaire.
    fn texte() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 \"\\\\é€😀\n\t/:<>&']{0,12}"
    }

    fn texte_ne() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 \"\\\\é€😀\n\t/:<>&']{1,8}"
    }

    /// Texte sans caractère que XML normalise ou refuse (pour la comparaison avec le codec XML).
    fn texte_xml() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9<>&\"'é][a-zA-Z0-9 <>&\"'é]{0,10}"
    }

    #[derive(Debug, Clone)]
    struct Iface {
        mtu: Option<u16>,
        etiquettes: BTreeSet<String>,
        paquets: Option<u64>,
    }

    #[derive(Debug, Clone)]
    struct Spec {
        description: Option<String>,
        actif: Option<bool>,
        mtu: Option<u16>,
        debit: Option<u64>,
        delta: Option<i64>,
        ratio: Option<i64>,
        mode: Option<bool>,
        options: Option<(bool, bool)>,
        cle: Option<Vec<u8>>,
        rafale: bool,
        media: Option<u8>,
        valeur: Option<(bool, u8, String)>,
        petit: Option<i8>,
        moyen: Option<i16>,
        signe: Option<i32>,
        octet: Option<u8>,
        compte: Option<u32>,
        cible: Option<u8>,
        bande: Option<String>,
        serveurs: Vec<String>,
        etiquettes: BTreeSet<String>,
        ifaces: BTreeMap<String, Iface>,
        regles: Vec<(u32, Option<String>)>,
        voisins: BTreeMap<(String, String), Option<u8>>,
    }

    fn iface(chaines: BoxedStrategy<String>) -> impl Strategy<Value = Iface> {
        (
            proptest::option::of(any::<u16>()),
            proptest::collection::btree_set(chaines, 0..4),
            proptest::option::of(any::<u64>()),
        )
            .prop_map(|(mtu, etiquettes, paquets)| Iface {
                mtu,
                etiquettes,
                paquets,
            })
    }

    fn spec_avec(
        libre: BoxedStrategy<String>,
        non_vide: BoxedStrategy<String>,
    ) -> impl Strategy<Value = Spec> {
        let a = (
            proptest::option::of(libre.clone()),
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
            proptest::option::of((any::<bool>(), any::<u8>(), libre.clone())),
            proptest::option::of(any::<i8>()),
            proptest::option::of(any::<i16>()),
            proptest::option::of(any::<i32>()),
            proptest::option::of(any::<u8>()),
        );
        let c = (
            proptest::option::of(any::<u32>()),
            proptest::option::of(0u8..3),
            proptest::option::of(libre.clone()),
            proptest::collection::vec(non_vide.clone(), 0..4),
            proptest::collection::btree_set(non_vide.clone(), 0..4),
            proptest::collection::btree_map(non_vide.clone(), iface(non_vide.clone()), 0..4),
            proptest::collection::vec((any::<u32>(), proptest::option::of(libre)), 0..5),
            proptest::collection::btree_map(
                (non_vide.clone(), non_vide),
                proptest::option::of(any::<u8>()),
                0..3,
            ),
        );
        (a, b, c).prop_map(|(a, b, c)| Spec {
            description: a.0,
            actif: a.1,
            mtu: a.2,
            debit: a.3,
            delta: a.4,
            ratio: a.5,
            mode: a.6,
            options: a.7,
            cle: b.0,
            rafale: b.1,
            media: b.2,
            valeur: b.3,
            petit: b.4,
            moyen: b.5,
            signe: b.6,
            octet: b.7,
            compte: c.0,
            cible: c.1,
            bande: c.2,
            serveurs: c.3,
            etiquettes: c.4,
            ifaces: c.5,
            regles: c.6,
            voisins: c.7,
        })
    }

    fn spec() -> impl Strategy<Value = Spec> {
        spec_avec(texte().boxed(), texte_ne().boxed())
    }

    fn spec_xml() -> impl Strategy<Value = Spec> {
        spec_avec(texte_xml().boxed(), texte_xml().boxed())
    }

    /// Construit l'arbre d'une spécification. `inverse` renverse l'ordre d'insertion des
    /// collections `ordered-by system` ; les collections `ordered-by user` gardent leur ordre.
    fn construire(s: &Spec, inverse: bool) -> ArbreDonnees {
        let mut a = vide();
        let r = reseau();
        if let Some(d) = &s.description {
            set(&mut a, &fils(&r, "description"), chaine(d));
        }
        if let Some(v) = s.actif {
            set(&mut a, &fils(&r, "actif"), Valeur::Booleen(v));
        }
        if let Some(v) = s.mtu {
            set(&mut a, &fils(&r, "mtu"), Valeur::Uint16(v));
        }
        if let Some(v) = s.debit {
            set(&mut a, &fils(&r, "debit"), Valeur::Uint64(v));
        }
        if let Some(v) = s.delta {
            set(&mut a, &fils(&r, "delta"), Valeur::Int64(v));
        }
        if let Some(mantisse) = s.ratio {
            let v = Valeur::Decimal64 {
                mantisse,
                chiffres: 2,
            };
            set(&mut a, &fils(&r, "ratio"), v);
        }
        if let Some(m) = s.mode {
            let nom = if m { "auto" } else { "manuel" };
            set(
                &mut a,
                &fils(&r, "mode"),
                Valeur::Enumeration(nom.to_owned()),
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
            set(&mut a, &fils(&r, "options"), Valeur::Bits(bits));
        }
        if let Some(octets) = &s.cle {
            set(
                &mut a,
                &fils(&r, "cle-publique"),
                Valeur::Binaire(octets.clone()),
            );
        }
        if s.rafale {
            mk(&mut a, &fils(&r, "rafale"));
        }
        if let Some(m) = s.media {
            let id = match m {
                0 => Identite::nouvelle(R, "fibre"),
                1 => Identite::nouvelle(R, "radio"),
                _ => Identite::nouvelle(X, "cuivre"),
            };
            set(&mut a, &fils(&r, "type"), Valeur::Identityref(id));
        }
        if let Some((nombre, n, texte)) = &s.valeur {
            let v = if *nombre {
                Valeur::Uint8(*n)
            } else {
                // une lettre en tête : jamais lue comme un nombre par le membre `uint8`
                Valeur::Chaine(format!("x{texte}"))
            };
            set(&mut a, &fils(&r, "valeur"), v);
        }
        if let Some(v) = s.petit {
            set(&mut a, &fils(&r, "petit"), Valeur::Int8(v));
        }
        if let Some(v) = s.moyen {
            set(&mut a, &fils(&r, "moyen"), Valeur::Int16(v));
        }
        if let Some(v) = s.signe {
            set(&mut a, &fils(&r, "signe"), Valeur::Int32(v));
        }
        if let Some(v) = s.octet {
            set(&mut a, &fils(&r, "octet"), Valeur::Uint8(v));
        }
        if let Some(v) = s.compte {
            set(&mut a, &fils(&r, "compte"), Valeur::Uint32(v));
        }
        if let Some(c) = s.cible {
            let texte = match c {
                0 => "/ex-reseau:reseau/mtu",
                1 => "/ex-reseau:reseau/ex-extra:bande",
                _ => "/ex-reseau:reseau/interface[nom='eth0']",
            };
            a.definir_texte(&fils(&r, "cible"), texte).unwrap();
        }
        if let Some(b) = &s.bande {
            set(&mut a, &r.joindre(e(X, "bande")), chaine(b));
        }
        let mut vus = HashSet::new();
        for v in &s.serveurs {
            if vus.insert(v.clone()) {
                set(&mut a, &r.joindre(ev(R, "serveur", v)), chaine(v));
            }
        }
        let etiquettes: Vec<&String> = if inverse {
            s.etiquettes.iter().rev().collect()
        } else {
            s.etiquettes.iter().collect()
        };
        for t in etiquettes {
            set(&mut a, &r.joindre(ev(R, "etiquette", t)), chaine(t));
        }
        let ifaces: Vec<(&String, &Iface)> = if inverse {
            s.ifaces.iter().rev().collect()
        } else {
            s.ifaces.iter().collect()
        };
        for (nom, i) in ifaces {
            let c = ifc(nom);
            mk(&mut a, &c);
            if let Some(v) = i.mtu {
                set(&mut a, &fils(&c, "mtu"), Valeur::Uint16(v));
            }
            for t in &i.etiquettes {
                set(&mut a, &c.joindre(ev(R, "etiquette", t)), chaine(t));
            }
            if let Some(p) = i.paquets {
                set(
                    &mut a,
                    &fils(&fils(&c, "stats"), "paquets"),
                    Valeur::Uint64(p),
                );
            }
        }
        let mut seqs = HashSet::new();
        for (seq, action) in &s.regles {
            if seqs.insert(*seq) {
                let c = r.joindre(ek(R, "regle", &[("seq", &seq.to_string())]));
                mk(&mut a, &c);
                if let Some(t) = action {
                    set(&mut a, &fils(&c, "action"), chaine(t));
                }
            }
        }
        let voisins: Vec<(&(String, String), &Option<u8>)> = if inverse {
            s.voisins.iter().rev().collect()
        } else {
            s.voisins.iter().collect()
        };
        for ((adresse, vrf), poids) in voisins {
            let c = r.joindre(ek(R, "voisin", &[("adresse", adresse), ("vrf", vrf)]));
            mk(&mut a, &c);
            if let Some(p) = poids {
                set(&mut a, &fils(&c, "poids"), Valeur::Uint8(*p));
            }
        }
        a
    }

    // ------------------------------------------------- vérificateur de doublons

    fn blancs(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\n' | b'\r' | b'\t') {
            *i += 1;
        }
    }

    /// Lit une chaîne JSON à partir du guillemet ouvrant et rend son texte brut (échappements
    /// non interprétés : deux orthographes d'un même nom restent distinctes, ce qui suffit ici).
    fn lire_chaine(b: &[u8], i: &mut usize) -> Option<Vec<u8>> {
        if b.get(*i) != Some(&b'"') {
            return None;
        }
        *i += 1;
        let debut = *i;
        while *i < b.len() {
            match b[*i] {
                b'\\' => *i += 2,
                b'"' => {
                    let brut = b[debut..*i].to_vec();
                    *i += 1;
                    return Some(brut);
                }
                _ => *i += 1,
            }
        }
        None
    }

    /// `Some(true)` : valeur bien formée sans membre en double ; `Some(false)` : doublon ;
    /// `None` : texte mal formé.
    fn sans_doublon_valeur(b: &[u8], i: &mut usize) -> Option<bool> {
        blancs(b, i);
        match *b.get(*i)? {
            b'{' => {
                *i += 1;
                let mut ok = true;
                let mut vus: HashSet<Vec<u8>> = HashSet::new();
                blancs(b, i);
                if b.get(*i) == Some(&b'}') {
                    *i += 1;
                    return Some(true);
                }
                loop {
                    blancs(b, i);
                    let cle = lire_chaine(b, i)?;
                    if !vus.insert(cle) {
                        ok = false;
                    }
                    blancs(b, i);
                    if b.get(*i) != Some(&b':') {
                        return None;
                    }
                    *i += 1;
                    ok &= sans_doublon_valeur(b, i)?;
                    blancs(b, i);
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
                blancs(b, i);
                if b.get(*i) == Some(&b']') {
                    *i += 1;
                    return Some(true);
                }
                loop {
                    ok &= sans_doublon_valeur(b, i)?;
                    blancs(b, i);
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
                lire_chaine(b, i)?;
                Some(true)
            }
            _ => {
                let debut = *i;
                while *i < b.len()
                    && !matches!(b[*i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
                {
                    *i += 1;
                }
                if *i == debut { None } else { Some(true) }
            }
        }
    }

    fn sans_doublon(texte: &str) -> bool {
        let b = texte.as_bytes();
        let mut i = 0;
        let r = sans_doublon_valeur(b, &mut i);
        blancs(b, &mut i);
        r == Some(true) && i == b.len()
    }

    // --------------------------------------------------- générateur d'entrées hostiles

    /// Un JSON quelconque, déjà écrit en texte, avec des noms de membres du schéma d'exemple.
    #[derive(Debug, Clone)]
    enum J {
        Lit(String),
        Tab(Vec<J>),
        Obj(Vec<(String, J)>),
    }

    fn rendre(j: &J, sortie: &mut String) {
        match j {
            J::Lit(t) => sortie.push_str(t),
            J::Tab(v) => {
                sortie.push('[');
                for (n, x) in v.iter().enumerate() {
                    if n > 0 {
                        sortie.push(',');
                    }
                    rendre(x, sortie);
                }
                sortie.push(']');
            }
            J::Obj(v) => rendre_objet(v, sortie),
        }
    }

    fn rendre_objet(v: &[(String, J)], sortie: &mut String) {
        sortie.push('{');
        for (n, (k, x)) in v.iter().enumerate() {
            if n > 0 {
                sortie.push(',');
            }
            sortie.push('"');
            sortie.push_str(k);
            sortie.push_str("\":");
            rendre(x, sortie);
        }
        sortie.push('}');
    }

    fn nom_membre() -> impl Strategy<Value = String> {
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

    fn litteral() -> impl Strategy<Value = J> {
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
        .prop_map(|t| J::Lit(t.to_owned()))
    }

    fn json_quelconque() -> impl Strategy<Value = J> {
        litteral().prop_recursive(6, 48, 4, |interieur| {
            prop_oneof![
                proptest::collection::vec(interieur.clone(), 0..4).prop_map(J::Tab),
                proptest::collection::vec((nom_membre(), interieur), 0..4).prop_map(J::Obj),
            ]
        })
    }

    fn document_quelconque() -> impl Strategy<Value = String> {
        proptest::collection::vec((nom_membre(), json_quelconque()), 0..4).prop_map(|membres| {
            let mut s = String::new();
            rendre_objet(&membres, &mut s);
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

    fn muter(base: &[u8], genre: u8, pos: usize, longueur: usize, octets: &[u8]) -> Vec<u8> {
        let mut v = base.to_vec();
        let p = pos % (v.len() + 1);
        let fin = (p + longueur).min(v.len());
        match genre % 5 {
            0 => {
                v.drain(p..fin);
            }
            1 => {
                for (n, o) in octets.iter().enumerate() {
                    v.insert(p + n, *o);
                }
            }
            2 => {
                v.splice(p..fin, octets.iter().copied());
            }
            3 => v.truncate(p),
            _ => {
                let copie = v[p..fin].to_vec();
                for (n, o) in copie.iter().enumerate() {
                    v.insert(p + n, *o);
                }
            }
        }
        v
    }

    /// Passe `octets` à tous les décodeurs : aucun ne panique, chaque erreur a une étiquette de la
    /// liste fermée du contrat, et un arbre lu se réécrit puis se relit à l'identique.
    fn essayer(octets: &[u8]) -> Result<(), TestCaseError> {
        let strict = OptionsDecodageJson {
            profondeur_max: 3,
            taille_max: 64,
            ..OptionsDecodageJson::default()
        };
        let souple = OptionsDecodageJson {
            inconnus: Inconnus::Ignorer,
            metadonnee_defaut: true,
            portee: Portee::Tout,
            ..OptionsDecodageJson::default()
        };
        for options in [OptionsDecodageJson::default(), strict, souple] {
            let contextes = [
                ContexteDecodageJson::Donnees,
                ContexteDecodageJson::Ressource(reseau()),
                ContexteDecodageJson::Enfant(reseau()),
            ];
            for contexte in &contextes {
                match decoder_json(&ctx(), octets, contexte, &options) {
                    Ok(a) => {
                        if matches!(contexte, ContexteDecodageJson::Donnees)
                            && !options.metadonnee_defaut
                            && options.portee == Portee::Config
                        {
                            let texte = encoder_json(&a, &OptionsEncodageJson::default());
                            let relu = decoder_json(&ctx(), texte.as_bytes(), contexte, &options);
                            prop_assert_eq!(relu, Ok(a));
                        }
                    }
                    Err(err) => {
                        prop_assert!(
                            ETIQUETTES_LECTURE.contains(&err.etiquette_netconf()),
                            "étiquette hors contrat : {:?}",
                            err
                        );
                    }
                }
            }
            if let Err(err) =
                decoder_json_detaille(&ctx(), octets, &ContexteDecodageJson::Donnees, &options)
            {
                prop_assert!(ETIQUETTES_LECTURE.contains(&err.etiquette_netconf()));
            }
            for contexte in [
                ContexteDecodageJson::EntreeOperation(
                    CheminDonnees::racine().joindre(e(R, "redemarrer")),
                ),
                ContexteDecodageJson::SortieOperation(ifc("eth0").joindre(e(R, "tester"))),
            ] {
                if let Err(err) = decoder_operation_json(&ctx(), octets, &contexte, &options) {
                    prop_assert!(ETIQUETTES_LECTURE.contains(&err.etiquette_netconf()));
                }
            }
        }
        Ok(())
    }

    // ---------------------------------------------- arbres pour la métadonnée default

    #[derive(Debug, Clone)]
    struct SpecDefauts {
        mtu: (bool, u16),
        ifaces: BTreeMap<String, (bool, u16)>,
        description: Option<String>,
        dns: Option<(u8, bool, bool)>,
    }

    fn spec_defauts() -> impl Strategy<Value = SpecDefauts> {
        (
            (any::<bool>(), any::<u16>()),
            proptest::collection::btree_map("[a-z]{1,4}", (any::<bool>(), any::<u16>()), 0..4),
            proptest::option::of("[a-z\"é]{0,6}"),
            proptest::option::of((1u8..16, any::<bool>(), any::<bool>())),
        )
            .prop_map(|(mtu, ifaces, description, dns)| SpecDefauts {
                mtu,
                ifaces,
                description,
                dns,
            })
    }

    /// Toutes les valeurs par défaut en usage sont présentes (marquées ou posées) : l'arbre est donc
    /// sa propre « forme complète ».
    fn construire_defauts(s: &SpecDefauts) -> ArbreDonnees {
        let mut a = vide();
        let r = reseau();
        if let Some(d) = &s.description {
            set(&mut a, &fils(&r, "description"), chaine(d));
        }
        let (marque, v) = s.mtu;
        if marque {
            a.definir_defaut(&fils(&r, "mtu"), Valeur::Uint16(1500))
                .unwrap();
        } else {
            set(&mut a, &fils(&r, "mtu"), Valeur::Uint16(v));
        }
        for (nom, (marque, v)) in &s.ifaces {
            let c = ifc(nom);
            mk(&mut a, &c);
            if *marque {
                a.definir_defaut(&fils(&c, "mtu"), Valeur::Uint16(1500))
                    .unwrap();
            } else {
                set(&mut a, &fils(&c, "mtu"), Valeur::Uint16(*v));
            }
        }
        if let Some((masque, marque_1, marque_2)) = s.dns {
            let resolveur = fils(&r, "resolveur");
            mk(&mut a, &resolveur);
            let candidats = [
                ("1.1.1.1", marque_1),
                ("9.9.9.9", marque_2),
                ("8.8.8.8", false),
                ("4.4.4.4", false),
            ];
            for (n, (valeur, marque)) in candidats.iter().enumerate() {
                if masque & (1 << n) == 0 {
                    continue;
                }
                let c = resolveur.joindre(ev(R, "dns", valeur));
                if *marque {
                    a.definir_defaut(&c, chaine(valeur)).unwrap();
                } else {
                    set(&mut a, &c, chaine(valeur));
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
            enveloppe in any::<bool>(),
        ) {
            // exigence: BRIEF-TEST-2, RFC7951-4-MUST-2
            let a = construire(&s, false);
            let options = enc_tout(indentation, enveloppe);
            let texte = encoder_json(&a, &options);
            let relu = decoder_json(
                &ctx(),
                texte.as_bytes(),
                &ContexteDecodageJson::Donnees,
                &dec_tout(),
            );
            prop_assert_eq!(relu.as_ref(), Ok(&a));
            // réencoder l'arbre relu donne les mêmes octets
            if let Ok(relu) = relu {
                prop_assert_eq!(encoder_json(&relu, &options), texte);
            }
        }

        #[test]
        fn prop_json_utf8_sans_doublon(s in spec(), indentation in proptest::option::of(1u8..5)) {
            // exigence: RFC7951-5-MUST-1
            let a = construire(&s, false);
            let options = enc_tout(indentation, false);
            let mut sortie: Vec<u8> = Vec::new();
            encoder_json_vers(&a, &options, &mut sortie).unwrap();
            let texte = String::from_utf8(sortie);
            prop_assert!(texte.is_ok(), "le JSON produit n'est pas de l'UTF-8");
            let texte = texte.unwrap_or_default();
            prop_assert_eq!(&texte, &encoder_json(&a, &options));
            prop_assert!(serde_json::from_str::<serde_json::Value>(&texte).is_ok());
            prop_assert!(sans_doublon(&texte), "membre en double dans {}", texte);
        }

        #[test]
        fn prop_json_premier_niveau_qualifie(s in spec()) {
            // exigence: RFC7951-4-MUST-2, RFC7951-4-MUST-3
            let a = construire(&s, false);
            let texte = encoder_json(&a, &enc_tout(None, false));
            let v: serde_json::Value = serde_json::from_str(&texte).unwrap();
            let racine = v.as_object().unwrap();
            for (nom, valeur) in racine {
                prop_assert!(nom.contains(':'), "membre de premier niveau non qualifié : {}", nom);
                prop_assert_eq!(nom.as_str(), "ex-reseau:reseau");
                // dessous : nom simple, sauf le membre ajouté par l'autre module
                let interieur = valeur.as_object().unwrap();
                for (cle, sous) in interieur {
                    if cle.contains(':') {
                        prop_assert_eq!(cle.as_str(), "ex-extra:bande");
                    }
                    // les objets des listes n'ont que des noms simples
                    if let Some(entrees) = sous.as_array() {
                        for entree in entrees {
                            if let Some(objet) = entree.as_object() {
                                for k in objet.keys() {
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
            let a = construire(&s, false);
            let xml = encoder_xml(&a, &nos_data::codec_xml::OptionsEncodage::default());
            let par_xml = decoder_xml(
                &ctx(),
                xml.as_bytes(),
                &OptionsDecodage { portee: Portee::Tout, ..OptionsDecodage::default() },
            );
            let json = encoder_json(&a, &enc_tout(None, false));
            let par_json = decoder_json(
                &ctx(),
                json.as_bytes(),
                &ContexteDecodageJson::Donnees,
                &dec_tout(),
            );
            prop_assert!(par_xml.is_ok());
            prop_assert_eq!(par_xml.as_ref().ok(), par_json.as_ref().ok());
            prop_assert_eq!(par_json.as_ref(), Ok(&a));
        }

        #[test]
        fn prop_json_encodage_deterministe(s in spec()) {
            // exigence: BRIEF-TEST-2
            let a = construire(&s, false);
            let b = construire(&s, true);
            prop_assert_eq!(&a, &b);
            for options in [enc_tout(None, false), enc_tout(Some(2), false), enc_tout(None, true)] {
                prop_assert_eq!(encoder_json(&a, &options), encoder_json(&b, &options));
            }
            // et deux appels sur le même arbre donnent les mêmes octets
            prop_assert_eq!(
                encoder_json(&a, &enc_tout(None, false)),
                encoder_json(&a, &enc_tout(None, false))
            );
        }

        #[test]
        fn prop_json_default_aller_retour(s in spec_defauts()) {
            // exigence: RFC8040-4.8.9-MUST-6
            let a = construire_defauts(&s);
            let options = OptionsEncodageJson {
                mode_defauts: ModeDefauts::RapporterToutMarque,
                ..OptionsEncodageJson::default()
            };
            let texte = encoder_json(&a, &options);
            let lecture = OptionsDecodageJson {
                metadonnee_defaut: true,
                ..OptionsDecodageJson::default()
            };
            let relu = decoder_json(&ctx(), texte.as_bytes(), &ContexteDecodageJson::Donnees, &lecture);
            prop_assert_eq!(relu.as_ref(), Ok(&a));
            if let Ok(relu) = relu {
                // les marques reviennent nœud par nœud (l'égalité les ignore)
                for (chemin, vue) in a.parcourir() {
                    let relue = relu.obtenir(&chemin);
                    prop_assert!(relue.is_some(), "nœud perdu : {}", chemin);
                    if let Some(relue) = relue {
                        prop_assert_eq!(relue.est_defaut(), vue.est_defaut(), "marque de {}", chemin);
                    }
                }
                prop_assert_eq!(encoder_json(&relu, &options), texte.clone());
            }
            // sans l'option, la métadonnée est refusée dès qu'un nœud est marqué
            if a.parcourir().any(|(_, v)| v.est_defaut()) {
                let sans = decoder_json(
                    &ctx(),
                    texte.as_bytes(),
                    &ContexteDecodageJson::Donnees,
                    &OptionsDecodageJson::default(),
                );
                let etiquette = sans.err().map(|e: ErreurDonnees| e.etiquette_netconf());
                prop_assert_eq!(etiquette, Some("unknown-attribute"));
            }
        }

        #[test]
        fn prop_json_decoder_sans_panique(
            brut in proptest::collection::vec(any::<u8>(), 0..200),
            document in document_quelconque(),
            genre in any::<u8>(),
            pos in any::<usize>(),
            longueur in 0usize..8,
            octets in proptest::collection::vec(any::<u8>(), 0..6),
        ) {
            // exigence: BRIEF-TEST-7
            essayer(&brut)?;
            essayer(document.as_bytes())?;
            essayer(&muter(BASE.as_bytes(), genre, pos, longueur, &octets))?;
            essayer(&muter(document.as_bytes(), genre, pos, longueur, &octets))?;
        }
    }
}
