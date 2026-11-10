//! Propriétés du codec XML de `nos-data` (WP113T) : aller-retour, stabilité des octets, éditions,
//! robustesse face à des octets hostiles. Les modules YANG viennent de
//! `tests/fixtures/codec_xml/schema/`.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use nos_data::arbre::{ArbreDonnees, Position};
    use nos_data::chemin::{CheminDonnees, Etape, Predicat};
    use nos_data::codec_xml::{
        Inconnus, OptionsDecodage, OptionsEncodage, decoder_edition_xml, decoder_xml,
        encoder_edition_xml, encoder_xml,
    };
    use nos_data::fusion::{Edition, GenreOperation, Insertion, NoeudEdition};
    use nos_data::valeur::Valeur;
    use nos_data::validation::Portee;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, Identite};
    use proptest::prelude::*;

    const TD: &str = "t-donnees";
    const TA: &str = "t-aug";

    // ------------------------------------------------------------------ aides

    fn dossier() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codec_xml")
    }

    fn texte_fichier(nom: &str) -> String {
        std::fs::read_to_string(dossier().join(nom)).unwrap()
    }

    fn ctx() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let c = ConstructeurContexte::nouveau()
                .ajouter_module_texte(&texte_fichier("schema/t-donnees.yang"), FormatSource::Yang)
                .unwrap()
                .ajouter_module_texte(&texte_fichier("schema/t-aug.yang"), FormatSource::Yang)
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

    /// Décodage avec les nœuds `config false` (I12).
    fn tout() -> OptionsDecodage {
        OptionsDecodage {
            portee: Portee::Tout,
            ..OptionsDecodage::default()
        }
    }

    fn compact() -> OptionsEncodage {
        OptionsEncodage::default()
    }

    fn indente() -> OptionsEncodage {
        OptionsEncodage {
            indentation: Some(2),
            ..OptionsEncodage::default()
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

    fn racine_ch() -> CheminDonnees {
        CheminDonnees::racine().joindre(e(TD, "racine"))
    }

    fn ifc(nom: &str) -> CheminDonnees {
        racine_ch().joindre(ek(TD, "interface", &[("nom", nom)]))
    }

    fn fils(parent: &CheminDonnees, nom: &str) -> CheminDonnees {
        parent.joindre(e(TD, nom))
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

    // ------------------------------------------------------------ générateurs

    /// Texte libre : caractères spéciaux du XML, retours chariot, tabulations, accents.
    fn texte() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 <>&\"'é\r\n\t]{0,20}"
    }

    fn texte_ne() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 <>&\"'é\r\n\t]{1,20}"
    }

    /// Texte sûr pour une valeur d'attribut (pas de `\n` ni de tabulation).
    fn texte_attribut() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9 <>&\"'é]{1,10}"
    }

    #[derive(Debug, Clone)]
    struct Iface {
        desc: Option<String>,
        mtu: Option<u16>,
        etat: Option<bool>,
        genre: Option<u8>,
        vitesse: Option<Option<u32>>,
        poids: Option<i64>,
        drapeaux: Option<(bool, bool, bool)>,
        boucle: bool,
        cle: Option<Vec<u8>>,
        groupes: Vec<String>,
        etiquettes: BTreeSet<String>,
        surveillance: Option<Option<u8>>,
        mode: (u8, u16, BTreeSet<u16>),
        cout: Option<u32>,
        compteur: Option<u64>,
    }

    fn iface() -> impl Strategy<Value = Iface> {
        let a = (
            proptest::option::of(texte()),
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
            proptest::collection::vec(texte_ne(), 0..4),
            proptest::collection::btree_set(texte_ne(), 0..4),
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
            etat: a.2,
            genre: a.3,
            vitesse: a.4,
            poids: a.5,
            drapeaux: a.6,
            boucle: b.0,
            cle: b.1,
            groupes: b.2,
            etiquettes: b.3,
            surveillance: b.4,
            mode: b.5,
            cout: b.6,
            compteur: b.7,
        })
    }

    #[derive(Debug, Clone)]
    struct Spec {
        nom_hote: Option<String>,
        note: Option<String>,
        actif: Option<bool>,
        ifaces: BTreeMap<String, Iface>,
        voisins: BTreeMap<(String, String), Option<u8>>,
        regles: Vec<(u32, bool, Option<String>)>,
        serveurs: Vec<String>,
        libres: BTreeSet<u16>,
    }

    fn spec() -> impl Strategy<Value = Spec> {
        (
            proptest::option::of(texte_ne()),
            proptest::option::of(texte()),
            proptest::option::of(any::<bool>()),
            proptest::collection::btree_map(texte_ne(), iface(), 0..5),
            proptest::collection::btree_map(
                (texte_ne(), texte_ne()),
                proptest::option::of(any::<u8>()),
                0..4,
            ),
            proptest::collection::vec(
                (any::<u32>(), any::<bool>(), proptest::option::of(texte())),
                0..6,
            ),
            proptest::collection::vec(texte_ne(), 0..4),
            proptest::collection::btree_set(any::<u16>(), 0..5),
        )
            .prop_map(
                |(nom_hote, note, actif, ifaces, voisins, regles, serveurs, libres)| Spec {
                    nom_hote: nom_hote.map(|s| s.chars().take(32).collect()),
                    note,
                    actif,
                    ifaces,
                    voisins,
                    regles,
                    serveurs,
                    libres,
                },
            )
    }

    fn ajouter_interface(a: &mut ArbreDonnees, nom: &str, i: &Iface, inverse: bool) {
        let c = ifc(nom);
        mk(a, &c);
        if let Some(d) = &i.desc {
            set(a, &fils(&c, "description"), chaine(d));
        }
        if let Some(m) = i.mtu {
            set(a, &fils(&c, "mtu"), Valeur::Uint16(m));
        }
        if let Some(actif) = i.etat {
            let nom_enum = if actif { "active" } else { "inactive" };
            set(
                a,
                &fils(&c, "etat"),
                Valeur::Enumeration(nom_enum.to_owned()),
            );
        }
        if let Some(g) = i.genre {
            let id = match g {
                0 => Identite::nouvelle(TD, "ethernet"),
                1 => Identite::nouvelle(TD, "boucle"),
                _ => Identite::nouvelle(TA, "rapide"),
            };
            set(a, &fils(&c, "genre"), Valeur::Identityref(id));
        }
        match i.vitesse {
            Some(Some(n)) => set(a, &fils(&c, "vitesse"), Valeur::Uint32(n)),
            Some(None) => set(
                a,
                &fils(&c, "vitesse"),
                Valeur::Enumeration("auto".to_owned()),
            ),
            None => {}
        }
        if let Some(mantisse) = i.poids {
            let v = Valeur::Decimal64 {
                mantisse,
                chiffres: 2,
            };
            set(a, &fils(&c, "poids"), v);
        }
        if let Some((x, y, z)) = i.drapeaux {
            let mut bits = Vec::new();
            for (present, nom_bit) in [(x, "a"), (y, "b"), (z, "c")] {
                if present {
                    bits.push(nom_bit.to_owned());
                }
            }
            set(a, &fils(&c, "drapeaux"), Valeur::Bits(bits));
        }
        if i.boucle {
            mk(a, &fils(&c, "boucle-locale"));
        }
        if let Some(octets) = &i.cle {
            set(
                a,
                &fils(&c, "cle-publique"),
                Valeur::Binaire(octets.clone()),
            );
        }
        let mut vus = HashSet::new();
        for g in &i.groupes {
            if vus.insert(g.clone()) {
                set(a, &c.joindre(ev(TD, "groupes", g)), chaine(g));
            }
        }
        let etiquettes: Vec<&String> = if inverse {
            i.etiquettes.iter().rev().collect()
        } else {
            i.etiquettes.iter().collect()
        };
        for t in etiquettes {
            set(a, &c.joindre(ev(TD, "etiquettes", t)), chaine(t));
        }
        match i.surveillance {
            Some(Some(seuil)) => set(
                a,
                &fils(&fils(&c, "surveillance"), "seuil"),
                Valeur::Uint8(seuil),
            ),
            Some(None) => mk(a, &fils(&c, "surveillance")),
            None => {}
        }
        match i.mode.0 {
            1 => set(a, &fils(&c, "vlan"), Valeur::Uint16(i.mode.1)),
            2 => {
                for v in &i.mode.2 {
                    set(
                        a,
                        &c.joindre(ev(TD, "vlans", &v.to_string())),
                        Valeur::Uint16(*v),
                    );
                }
            }
            _ => {}
        }
        if let Some(n) = i.compteur {
            let c2 = fils(&fils(&c, "compteurs"), "entrees");
            set(a, &c2, Valeur::Uint64(n));
        }
        if let Some(n) = i.cout {
            set(a, &c.joindre(e(TA, "cout")), Valeur::Uint32(n));
        }
    }

    /// Construit l'arbre de `s`. Avec `inverse`, les listes `ordered-by system` sont insérées
    /// dans l'ordre inverse (l'arbre obtenu doit être le même).
    fn construire(s: &Spec, inverse: bool) -> ArbreDonnees {
        let mut a = ArbreDonnees::nouveau(ctx());
        let r = racine_ch();
        if let Some(n) = &s.nom_hote {
            set(&mut a, &fils(&r, "nom-hote"), chaine(n));
        }
        if let Some(n) = &s.note {
            set(&mut a, &fils(&r, "note"), chaine(n));
        }
        if let Some(b) = s.actif {
            set(&mut a, &fils(&r, "actif"), Valeur::Booleen(b));
        }
        let ifaces: Vec<(&String, &Iface)> = if inverse {
            s.ifaces.iter().rev().collect()
        } else {
            s.ifaces.iter().collect()
        };
        for (nom, i) in ifaces {
            ajouter_interface(&mut a, nom, i, inverse);
        }
        let voisins: Vec<(&(String, String), &Option<u8>)> = if inverse {
            s.voisins.iter().rev().collect()
        } else {
            s.voisins.iter().collect()
        };
        for ((adresse, vrf), poids) in voisins {
            let c = r.joindre(ek(TD, "voisin", &[("adresse", adresse), ("vrf", vrf)]));
            mk(&mut a, &c);
            if let Some(p) = poids {
                set(&mut a, &fils(&c, "poids"), Valeur::Uint8(*p));
            }
        }
        let mut vus = HashSet::new();
        for (seq, accepter, commentaire) in &s.regles {
            if !vus.insert(*seq) {
                continue;
            }
            let c = r.joindre(ek(TD, "regle", &[("seq", &seq.to_string())]));
            let action = if *accepter { "accepter" } else { "refuser" };
            set(
                &mut a,
                &fils(&c, "action"),
                Valeur::Enumeration(action.to_owned()),
            );
            if let Some(t) = commentaire {
                set(&mut a, &fils(&c, "commentaire"), chaine(t));
            }
        }
        let mut vus = HashSet::new();
        for t in &s.serveurs {
            if vus.insert(t.clone()) {
                set(&mut a, &r.joindre(ev(TD, "serveurs", t)), chaine(t));
            }
        }
        let libres: Vec<&u16> = if inverse {
            s.libres.iter().rev().collect()
        } else {
            s.libres.iter().collect()
        };
        for p in libres {
            set(
                &mut a,
                &r.joindre(ev(TD, "ports-libres", &p.to_string())),
                Valeur::Uint16(*p),
            );
        }
        a
    }

    // ------------------------------------------------------- éditions tirées

    #[derive(Debug, Clone)]
    struct EdIface {
        op: u8,
        mtu: Option<u16>,
        groupes: BTreeMap<String, (u8, u8, String)>,
    }

    #[derive(Debug, Clone)]
    struct EdSpec {
        nom_hote: (u8, String, bool),
        ifaces: BTreeMap<String, EdIface>,
        regles: BTreeMap<u32, (u8, u8, u32, bool)>,
    }

    fn operation(n: u8) -> Option<GenreOperation> {
        match n % 6 {
            0 => None,
            1 => Some(GenreOperation::Fusion),
            2 => Some(GenreOperation::Remplacement),
            3 => Some(GenreOperation::Creation),
            4 => Some(GenreOperation::Effacement),
            _ => Some(GenreOperation::Retrait),
        }
    }

    fn ed_spec() -> impl Strategy<Value = EdSpec> {
        let groupe = (0u8..6, 0u8..5, texte_attribut());
        let iface_ed = (
            0u8..6,
            proptest::option::of(68u16..=9216),
            proptest::collection::btree_map(texte_ne(), groupe, 0..4),
        )
            .prop_map(|(op, mtu, groupes)| EdIface { op, mtu, groupes });
        (
            (0u8..6, texte_ne(), any::<bool>()),
            proptest::collection::btree_map(texte_ne(), iface_ed, 0..3),
            proptest::collection::btree_map(
                any::<u32>(),
                (0u8..6, 0u8..5, any::<u32>(), any::<bool>()),
                0..4,
            ),
        )
            .prop_map(|(nom_hote, ifaces, regles)| EdSpec {
                nom_hote,
                ifaces,
                regles,
            })
    }

    fn position(code: u8, reference: Predicat) -> Option<Position> {
        match code % 5 {
            0 => None,
            1 => Some(Position::Premier),
            2 => Some(Position::Dernier),
            3 => Some(Position::Avant(reference)),
            _ => Some(Position::Apres(reference)),
        }
    }

    fn noeud(
        chemin: CheminDonnees,
        valeur: Option<Valeur>,
        operation: Option<GenreOperation>,
        insertion: Option<Position>,
        enfants: Vec<NoeudEdition>,
    ) -> NoeudEdition {
        NoeudEdition {
            chemin,
            valeur,
            operation,
            insertion: insertion.map(|position| Insertion { position }),
            enfants,
        }
    }

    fn feuille(parent: &CheminDonnees, nom: &str, v: Valeur) -> NoeudEdition {
        noeud(fils(parent, nom), Some(v), None, None, Vec::new())
    }

    fn construire_edition(s: &EdSpec) -> Edition {
        let r = racine_ch();
        let mut enfants = Vec::new();
        let (op, texte_nom, sans_valeur) = &s.nom_hote;
        let op_nom = operation(*op);
        let efface = matches!(
            op_nom,
            Some(GenreOperation::Effacement | GenreOperation::Retrait)
        );
        let valeur = if efface && *sans_valeur {
            None
        } else {
            Some(chaine(texte_nom))
        };
        enfants.push(noeud(
            fils(&r, "nom-hote"),
            valeur,
            op_nom,
            None,
            Vec::new(),
        ));
        for (nom, i) in &s.ifaces {
            let c = ifc(nom);
            let mut sous = vec![feuille(&c, "nom", chaine(nom))];
            if let Some(m) = i.mtu {
                sous.push(feuille(&c, "mtu", Valeur::Uint16(m)));
            }
            for (valeur, (op, pos, reference)) in &i.groupes {
                let mut reference = if reference == valeur {
                    format!("{reference}z")
                } else {
                    reference.clone()
                };
                if reference.contains('\'') && reference.contains('"') {
                    reference = reference.replace('\'', "");
                }
                sous.push(noeud(
                    c.joindre(ev(TD, "groupes", valeur)),
                    Some(chaine(valeur)),
                    operation(*op),
                    position(*pos, Predicat::Valeur(reference)),
                    Vec::new(),
                ));
            }
            enfants.push(noeud(c, None, operation(i.op), None, sous));
        }
        for (seq, (op, pos, reference, accepter)) in &s.regles {
            let c = r.joindre(ek(TD, "regle", &[("seq", &seq.to_string())]));
            let action = if *accepter { "accepter" } else { "refuser" };
            let sous = vec![
                feuille(&c, "seq", Valeur::Uint32(*seq)),
                feuille(&c, "action", Valeur::Enumeration(action.to_owned())),
            ];
            let reference = if reference == seq {
                reference.wrapping_add(1)
            } else {
                *reference
            };
            let ref_pred = Predicat::Cles(vec![("seq".to_owned(), reference.to_string())]);
            enfants.push(noeud(
                c,
                None,
                operation(*op),
                position(*pos, ref_pred),
                sous,
            ));
        }
        Edition {
            schema: ctx(),
            racines: vec![noeud(racine_ch(), None, None, None, enfants)],
        }
    }

    // ------------------------------------------------------- octets hostiles

    fn octets_aleatoires() -> impl Strategy<Value = Vec<u8>> {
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
            .prop_map(|(quel, genre, p, q, octet)| {
                let nom = if quel == 0 {
                    "complet-compact.xml"
                } else {
                    "edition.xml"
                };
                let mut doc = std::fs::read(dossier().join(nom)).unwrap();
                let n = doc.len();
                match genre {
                    0 => doc.truncate(p % (n + 1)),
                    1 => {
                        let i = p % n;
                        doc[i] = octet;
                    }
                    _ => {
                        let debut = p % n;
                        let fin = (debut + 1 + q % 64).min(n);
                        let copie: Vec<u8> = doc[debut..fin].to_vec();
                        let _ = doc.splice(debut..debut, copie);
                    }
                }
                doc
            })
    }

    fn soupe() -> impl Strategy<Value = Vec<u8>> {
        let morceaux: Vec<&'static str> = vec![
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
        proptest::collection::vec(proptest::sample::select(morceaux), 0..40)
            .prop_map(|v| v.concat().into_bytes())
    }

    fn verifier_robuste(octets: &[u8]) -> Result<(), TestCaseError> {
        let c = ctx();
        let variantes = [
            OptionsDecodage::default(),
            OptionsDecodage {
                inconnus: Inconnus::Ignorer,
                attribut_defaut: true,
                ..OptionsDecodage::default()
            },
        ];
        let debut = Instant::now();
        for o in &variantes {
            let _ = decoder_xml(&c, octets, o);
            let _ = decoder_edition_xml(&c, octets, o);
        }
        prop_assert!(debut.elapsed() < Duration::from_secs(1));
        Ok(())
    }

    // ------------------------------------------------------------- propriétés

    proptest! {
        #![proptest_config(config())]

        #[test]
        fn x34_prop_aller_retour_arbre(s in spec()) {
            // exigence: RFC7950-9.1-MUST-2, RFC7950-7.8.5-MUST-1
            let a = construire(&s, false);
            for o in [compact(), indente()] {
                let xml = encoder_xml(&a, &o);
                let relu = decoder_xml(&ctx(), xml.as_bytes(), &tout());
                prop_assert_eq!(relu, Ok(a.clone()));
            }
        }

        #[test]
        fn x35_prop_encodage_stable(s in spec()) {
            // exigence: RFC7950-9.1-MUST-2, RFC7950-7.7.8-MUST-1
            let a = construire(&s, false);
            let xml = encoder_xml(&a, &compact());
            let relu = decoder_xml(&ctx(), xml.as_bytes(), &tout()).unwrap();
            prop_assert_eq!(encoder_xml(&relu, &compact()), xml.clone());
            let ind = encoder_xml(&a, &indente());
            let relu_ind = decoder_xml(&ctx(), ind.as_bytes(), &tout()).unwrap();
            prop_assert_eq!(encoder_xml(&relu_ind, &indente()), ind);
            let autre_ordre = construire(&s, true);
            prop_assert_eq!(encoder_xml(&autre_ordre, &compact()), xml);
        }

        #[test]
        fn x36_prop_aller_retour_edition(s in ed_spec()) {
            // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2, RFC7950-7.7.9-MUST-1, RFC7950-7.8.6-MUST-1
            let edition = construire_edition(&s);
            for o in [compact(), indente()] {
                let xml = encoder_edition_xml(&edition, &o).unwrap();
                let relue = decoder_edition_xml(&ctx(), xml.as_bytes(), &OptionsDecodage::default());
                match relue {
                    Ok(r) => prop_assert_eq!(r.racines, edition.racines.clone()),
                    Err(err) => prop_assert!(false, "décodage refusé : {err} pour {xml}"),
                }
            }
        }

        #[test]
        fn x37_prop_jamais_de_panique_aleatoire(octets in octets_aleatoires()) {
            // exigence: BRIEF-TEST-3
            verifier_robuste(&octets)?;
        }

        #[test]
        fn x37_prop_jamais_de_panique_mutations(octets in mutations()) {
            // exigence: BRIEF-TEST-3
            verifier_robuste(&octets)?;
        }

        #[test]
        fn x37_prop_jamais_de_panique_soupe(octets in soupe()) {
            // exigence: BRIEF-TEST-3
            verifier_robuste(&octets)?;
        }
    }
}
