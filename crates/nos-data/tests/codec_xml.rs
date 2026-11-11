//! Tests d'acceptation du codec XML de `nos-data` (WP113T).
//!
//! Les fixtures (modules YANG inventés et documents XML écrits à la main) sont dans
//! `tests/fixtures/codec_xml/`. Les propriétés sont dans `tests/prop_codec_xml.rs`.
//!
//! Choix de lecture du contrat par ces tests :
//! - `CheminInconnu` pour un élément inconnu porte le chemin jusqu'au pas inconnu compris ;
//! - `ClesManquantes` porte le chemin de la liste (sans prédicat) ;
//! - `CasMultiples` porte le chemin de l'entrée ou du conteneur qui contient le choix ;
//! - dans `AttributInconnu`, `AttributInvalide` et `AttributManquant`, `attribut` est le nom local
//!   (`operation`, `insert`, `key`, `value`, `default`) et `chemin` celui de l'élément.

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant};

    use nos_data::arbre::{ArbreDonnees, Position};
    use nos_data::chemin::{CheminDonnees, Etape, Predicat};
    use nos_data::codec_xml::{
        ElementIgnore, Enveloppe, Inconnus, OptionsDecodage, OptionsEncodage, decoder_edition_xml,
        decoder_edition_xml_detaille, decoder_xml, decoder_xml_detaille, encoder_edition_xml,
        encoder_xml,
    };
    use nos_data::erreurs::ErreurDonnees;
    use nos_data::fusion::{Edition, GenreOperation, Insertion, NoeudEdition};
    use nos_data::valeur::Valeur;
    use nos_data::validation::Portee;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, Identite};

    const TD: &str = "t-donnees";
    const TA: &str = "t-aug";
    const NS_TD: &str = "urn:nos:test:donnees";
    const NS_NC: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";

    // ------------------------------------------------------------------ aides

    fn dossier() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/codec_xml")
    }

    fn octets(nom: &str) -> Vec<u8> {
        std::fs::read(dossier().join(nom)).unwrap()
    }

    fn texte(nom: &str) -> String {
        String::from_utf8(octets(nom)).unwrap()
    }

    fn ctx() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let c = ConstructeurContexte::nouveau()
                .ajouter_module_texte(&texte("schema/t-donnees.yang"), FormatSource::Yang)
                .unwrap()
                .ajouter_module_texte(&texte("schema/t-aug.yang"), FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap();
            Arc::new(c)
        }))
    }

    fn opts() -> OptionsDecodage {
        OptionsDecodage::default()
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

    fn dec_octets(o: &[u8]) -> Result<ArbreDonnees, ErreurDonnees> {
        decoder_xml(&ctx(), o, &opts())
    }

    fn dec(nom: &str) -> Result<ArbreDonnees, ErreurDonnees> {
        dec_octets(&octets(nom))
    }

    fn dec_str(s: &str) -> Result<ArbreDonnees, ErreurDonnees> {
        dec_octets(s.as_bytes())
    }

    fn ed_str(s: &str) -> Result<Edition, ErreurDonnees> {
        decoder_edition_xml(&ctx(), s.as_bytes(), &opts())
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

    fn vide() -> ArbreDonnees {
        ArbreDonnees::nouveau(ctx())
    }

    fn txt(a: &mut ArbreDonnees, c: &CheminDonnees, t: &str) {
        a.definir_texte(c, t).unwrap();
    }

    fn set(a: &mut ArbreDonnees, c: &CheminDonnees, v: Valeur) {
        a.definir_feuille(c, v).unwrap();
    }

    fn mk(a: &mut ArbreDonnees, c: &CheminDonnees) {
        a.creer(c).unwrap();
    }

    fn chaine(s: &str) -> Valeur {
        Valeur::Chaine(s.to_owned())
    }

    /// L'arbre de `complet-compact.xml`, construit par l'API.
    fn arbre_complet() -> ArbreDonnees {
        let mut a = vide();
        let r = racine_ch();
        txt(&mut a, &fils(&r, "nom-hote"), "routeur1");
        txt(&mut a, &fils(&r, "note"), "coeur de reseau");
        txt(&mut a, &fils(&r, "actif"), "true");
        let g0 = ifc("ge0");
        txt(&mut a, &fils(&g0, "description"), "lien amont");
        txt(&mut a, &fils(&g0, "mtu"), "9000");
        txt(&mut a, &fils(&g0, "etat"), "inactive");
        txt(&mut a, &fils(&g0, "genre"), "t-aug:rapide");
        txt(&mut a, &fils(&g0, "vitesse"), "1000");
        txt(&mut a, &fils(&g0, "poids"), "1.5");
        txt(&mut a, &fils(&g0, "drapeaux"), "a c");
        mk(&mut a, &fils(&g0, "boucle-locale"));
        txt(&mut a, &fils(&g0, "cle-publique"), "AAEC");
        set(&mut a, &g0.joindre(ev(TD, "groupes", "g2")), chaine("g2"));
        set(&mut a, &g0.joindre(ev(TD, "groupes", "g1")), chaine("g1"));
        set(&mut a, &g0.joindre(ev(TD, "etiquettes", "z")), chaine("z"));
        set(&mut a, &g0.joindre(ev(TD, "etiquettes", "y")), chaine("y"));
        mk(&mut a, &fils(&g0, "surveillance"));
        txt(&mut a, &fils(&g0, "vlan"), "10");
        txt(&mut a, &g0.joindre(e(TA, "cout")), "7");
        let g1 = ifc("ge1");
        txt(&mut a, &fils(&g1, "vitesse"), "auto");
        set(
            &mut a,
            &g1.joindre(ev(TD, "vlans", "100")),
            Valeur::Uint16(100),
        );
        set(&mut a, &g1.joindre(ev(TD, "vlans", "9")), Valeur::Uint16(9));
        let v1 = r.joindre(ek(
            TD,
            "voisin",
            &[("adresse", "10.0.0.1"), ("vrf", "rouge")],
        ));
        txt(&mut a, &fils(&v1, "poids"), "5");
        mk(
            &mut a,
            &r.joindre(ek(
                TD,
                "voisin",
                &[("adresse", "10.0.0.9"), ("vrf", "bleu")],
            )),
        );
        for (seq, action, commentaire) in [
            ("30", "accepter", Some("a & b")),
            ("10", "refuser", None),
            ("20", "accepter", None),
        ] {
            let c = r.joindre(ek(TD, "regle", &[("seq", seq)]));
            txt(&mut a, &fils(&c, "action"), action);
            if let Some(t) = commentaire {
                txt(&mut a, &fils(&c, "commentaire"), t);
            }
        }
        mk(&mut a, &r.joindre(ek(TD, "port", &[("id", "100")])));
        mk(&mut a, &r.joindre(ek(TD, "port", &[("id", "9")])));
        let p10 = r.joindre(ek(TD, "port", &[("id", "10")]));
        txt(&mut a, &fils(&p10, "principal"), "ge0");
        txt(
            &mut a,
            &fils(&p10, "cible"),
            "/t-donnees:racine/interface[nom='ge0']/t-aug:cout",
        );
        set(
            &mut a,
            &r.joindre(ev(TD, "serveurs", "ntp2")),
            chaine("ntp2"),
        );
        set(
            &mut a,
            &r.joindre(ev(TD, "serveurs", "ntp1")),
            chaine("ntp1"),
        );
        for p in [8080u16, 80, 443] {
            let c = r.joindre(ev(TD, "ports-libres", &p.to_string()));
            set(&mut a, &c, Valeur::Uint16(p));
        }
        a
    }

    /// Arbre avec `nom-hote` = `r1` et `actif` = `false` (sans l'élément inconnu).
    fn arbre_r1() -> ArbreDonnees {
        let mut a = vide();
        txt(&mut a, &fils(&racine_ch(), "nom-hote"), "r1");
        txt(&mut a, &fils(&racine_ch(), "actif"), "false");
        a
    }

    fn racine_xml(corps: &str) -> String {
        format!("<racine xmlns=\"{NS_TD}\">{corps}</racine>")
    }

    fn racine_xml_yang(corps: &str) -> String {
        format!("<racine xmlns=\"{NS_TD}\" xmlns:yang=\"{NS_YANG}\">{corps}</racine>")
    }

    fn erreur(r: Result<ArbreDonnees, ErreurDonnees>, etiquette: &str) -> ErreurDonnees {
        let err = r.unwrap_err();
        assert_eq!(err.etiquette_netconf(), etiquette);
        err
    }

    fn erreur_ed(r: Result<Edition, ErreurDonnees>, etiquette: &str) -> ErreurDonnees {
        let err = r.unwrap_err();
        assert_eq!(err.etiquette_netconf(), etiquette);
        err
    }

    /// Le contrat promet le chemin de l'instance quand il est connu ; on accepte aussi la forme
    /// sans prédicat (chemin du nœud de schéma).
    fn meme_feuille(obtenu: &CheminDonnees, attendu: &CheminDonnees) -> bool {
        let sans_predicat = CheminDonnees::depuis_etapes(
            attendu
                .etapes()
                .iter()
                .map(|p| Etape::simple(p.module.as_deref(), &p.nom))
                .collect(),
        );
        obtenu == attendu || *obtenu == sans_predicat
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

    fn entree_groupes(
        parent: &CheminDonnees,
        valeur: &str,
        operation: Option<GenreOperation>,
        insertion: Option<Position>,
    ) -> NoeudEdition {
        noeud(
            parent.joindre(ev(TD, "groupes", valeur)),
            Some(chaine(valeur)),
            operation,
            insertion,
            Vec::new(),
        )
    }

    fn entree_interface(
        nom: &str,
        operation: Option<GenreOperation>,
        suite: Vec<NoeudEdition>,
    ) -> NoeudEdition {
        let c = ifc(nom);
        let mut enfants = vec![feuille(&c, "nom", chaine(nom))];
        enfants.extend(suite);
        noeud(c, None, operation, None, enfants)
    }

    fn entree_regle(
        seq: u32,
        action: &str,
        operation: Option<GenreOperation>,
        insertion: Option<Position>,
    ) -> NoeudEdition {
        let c = racine_ch().joindre(ek(TD, "regle", &[("seq", &seq.to_string())]));
        let enfants = vec![
            feuille(&c, "seq", Valeur::Uint32(seq)),
            feuille(&c, "action", Valeur::Enumeration(action.to_owned())),
        ];
        noeud(c, None, operation, insertion, enfants)
    }

    fn edition_racine(enfants: Vec<NoeudEdition>) -> Edition {
        Edition {
            schema: ctx(),
            racines: vec![noeud(racine_ch(), None, None, None, enfants)],
        }
    }

    /// L'édition de `edition.xml`, écrite par littéraux.
    fn edition_attendue() -> Edition {
        use GenreOperation::{Creation, Effacement, Fusion, Remplacement, Retrait};
        let r = racine_ch();
        let ge0 = ifc("ge0");
        let voisin = r.joindre(ek(
            TD,
            "voisin",
            &[("adresse", "10.0.0.1"), ("vrf", "rouge")],
        ));
        edition_racine(vec![
            noeud(
                fils(&r, "nom-hote"),
                Some(chaine("r2")),
                Some(Remplacement),
                None,
                Vec::new(),
            ),
            noeud(fils(&r, "note"), None, Some(Effacement), None, Vec::new()),
            noeud(
                fils(&r, "actif"),
                Some(Valeur::Booleen(true)),
                Some(Retrait),
                None,
                Vec::new(),
            ),
            entree_interface(
                "ge0",
                Some(Fusion),
                vec![
                    feuille(&ge0, "mtu", Valeur::Uint16(9000)),
                    noeud(
                        fils(&ge0, "surveillance"),
                        None,
                        Some(Creation),
                        None,
                        Vec::new(),
                    ),
                    entree_groupes(&ge0, "g0", None, Some(Position::Premier)),
                    entree_groupes(
                        &ge0,
                        "g3",
                        None,
                        Some(Position::Apres(Predicat::Valeur("g1".to_owned()))),
                    ),
                    entree_groupes(&ge0, "g9", Some(Effacement), None),
                    entree_groupes(&ge0, "g8", Some(Retrait), None),
                    entree_groupes(&ge0, "g5", Some(Creation), Some(Position::Dernier)),
                ],
            ),
            entree_interface("ge1", Some(Effacement), Vec::new()),
            entree_interface(
                "lo9",
                Some(Remplacement),
                vec![feuille(&ifc("lo9"), "mtu", Valeur::Uint16(1500))],
            ),
            noeud(
                voisin.clone(),
                None,
                Some(Retrait),
                None,
                vec![
                    feuille(&voisin, "adresse", chaine("10.0.0.1")),
                    feuille(&voisin, "vrf", chaine("rouge")),
                ],
            ),
            entree_regle(5, "accepter", None, Some(Position::Premier)),
            entree_regle(
                7,
                "refuser",
                None,
                Some(Position::Avant(Predicat::Cles(vec![(
                    "seq".to_owned(),
                    "10".to_owned(),
                )]))),
            ),
            entree_regle(50, "accepter", Some(Creation), Some(Position::Dernier)),
        ])
    }

    fn enveloppe_xml(nom: &str, contenu: &str) -> String {
        format!("<{nom} xmlns=\"{NS_NC}\">{contenu}</{nom}>")
    }

    /// `n` éléments `<x>` imbriqués dans `<racine>` (élément inconnu du schéma).
    fn imbrique(n: usize, enveloppe: Option<&str>) -> Vec<u8> {
        let coeur = format!(
            "<racine xmlns=\"{NS_TD}\">{}{}</racine>",
            "<x>".repeat(n),
            "</x>".repeat(n)
        );
        match enveloppe {
            Some(nom) => enveloppe_xml(nom, &coeur).into_bytes(),
            None => coeur.into_bytes(),
        }
    }

    fn ignorer() -> OptionsDecodage {
        OptionsDecodage {
            inconnus: Inconnus::Ignorer,
            ..OptionsDecodage::default()
        }
    }

    // ------------------------------------------------------------------ X01 à X10

    #[test]
    fn x01_decoder_complet() {
        // exigence: RFC7950-7.7.8-MUST-1, RFC7950-7.8.5-MUST-1
        let lu = dec("complet-compact.xml").unwrap();
        assert_eq!(lu, arbre_complet());
        assert_eq!(lu.taille(), arbre_complet().taille());
    }

    #[test]
    fn x02_encoder_compact_octet_pres() {
        // exigence: RFC7950-9.1-MUST-2, RFC7950-7.8.5-MUST-1
        let sortie = encoder_xml(&arbre_complet(), &compact());
        assert_eq!(sortie, texte("complet-compact.xml"));
    }

    #[test]
    fn x03_encoder_indente_octet_pres() {
        // exigence: RFC7950-9.1-MUST-2
        let sortie = encoder_xml(&arbre_complet(), &indente());
        assert_eq!(sortie, texte("complet-indente.xml"));
        assert!(!sortie.ends_with('\n'));
    }

    #[test]
    fn x04_decoder_desordonne() {
        // exigence: RFC7950-7.8.5-MUST-1, RFC7950-9.1-MUST-2
        let lu = dec("desordonne.xml").unwrap();
        assert_eq!(lu, arbre_complet());
        assert_eq!(
            encoder_xml(&lu, &compact()),
            texte("complet-compact.xml"),
            "l'ordre de sortie ne dépend pas de l'ordre d'entrée"
        );
        let indente_lu = dec("complet-indente.xml").unwrap();
        assert_eq!(indente_lu, arbre_complet());
    }

    #[test]
    fn x05_ordre_utilisateur_conserve() {
        // exigence: RFC7950-7.7.8-MUST-1, RFC7950-7.8.5-MUST-1
        let lu = dec("complet-compact.xml").unwrap();
        let regles: Vec<String> = lu
            .obtenir(&racine_ch())
            .unwrap()
            .enfants()
            .iter()
            .filter(|n| n.nom() == "regle")
            .map(|n| n.chemin().to_string())
            .collect();
        assert_eq!(
            regles,
            vec![
                "/t-donnees:racine/regle[seq='30']",
                "/t-donnees:racine/regle[seq='10']",
                "/t-donnees:racine/regle[seq='20']",
            ]
        );
        let sortie = encoder_xml(&lu, &compact());
        let p30 = sortie.find("<seq>30</seq>").unwrap();
        let p10 = sortie.find("<seq>10</seq>").unwrap();
        let p20 = sortie.find("<seq>20</seq>").unwrap();
        assert!(p30 < p10 && p10 < p20);
        let g2 = sortie.find("<groupes>g2</groupes>").unwrap();
        let g1 = sortie.find("<groupes>g1</groupes>").unwrap();
        assert!(g2 < g1);
        let s2 = sortie.find("<serveurs>ntp2</serveurs>").unwrap();
        let s1 = sortie.find("<serveurs>ntp1</serveurs>").unwrap();
        assert!(s2 < s1);
        // une liste `ordered-by system` est triée, quel que soit l'ordre du document
        let inverse = racine_xml(
            "<interface><nom>ge1</nom></interface><interface><nom>ge0</nom></interface>",
        );
        let sortie2 = encoder_xml(&dec_str(&inverse).unwrap(), &compact());
        assert_eq!(
            sortie2,
            racine_xml(
                "<interface><nom>ge0</nom></interface><interface><nom>ge1</nom></interface>"
            )
        );
    }

    #[test]
    fn x06_augment_espace_de_noms() {
        // exigence: BRIEF-TEST-3
        let sortie = encoder_xml(&arbre_complet(), &compact());
        assert!(sortie.contains("<cout xmlns=\"urn:nos:test:aug\">7</cout>"));
        assert!(!sortie.contains("<vlan xmlns="));
        let sans_espace = racine_xml("<interface><nom>ge0</nom><cout>7</cout></interface>");
        let err = erreur(dec_str(&sans_espace), "unknown-element");
        assert_eq!(
            err,
            ErreurDonnees::CheminInconnu {
                chemin: fils(&ifc("ge0"), "cout")
            }
        );
        let avec = format!(
            "<racine xmlns=\"{NS_TD}\"><interface><nom>ge0</nom><cout xmlns=\"urn:nos:test:aug\">7</cout></interface></racine>"
        );
        let mut attendu = vide();
        txt(&mut attendu, &ifc("ge0").joindre(e(TA, "cout")), "7");
        assert_eq!(dec_str(&avec).unwrap(), attendu);
    }

    #[test]
    fn x07_identityref_prefixes() {
        // exigence: RFC7950-9.10.3-MUST-1
        let xml = racine_xml(
            "<interface><nom>ge0</nom><genre xmlns:p=\"urn:nos:test:aug\">p:rapide</genre></interface>",
        );
        let a = dec_str(&xml).unwrap();
        let genre = ifc("ge0").joindre(e(TD, "genre"));
        assert_eq!(
            a.obtenir(&genre).unwrap().valeur(),
            Some(&Valeur::Identityref(Identite::nouvelle(TA, "rapide")))
        );
        assert_eq!(
            encoder_xml(&a, &compact()),
            racine_xml(
                "<interface><nom>ge0</nom><genre xmlns:ta=\"urn:nos:test:aug\">ta:rapide</genre></interface>"
            )
        );
        // sans préfixe : l'espace de noms par défaut en portée désigne le module
        let sans = format!(
            "<racine xmlns=\"{NS_TD}\"><interface><nom>ge0</nom><genre>ethernet</genre></interface></racine>"
        );
        let b = dec_str(&sans).unwrap();
        assert_eq!(
            b.obtenir(&genre).unwrap().valeur(),
            Some(&Valeur::Identityref(Identite::nouvelle(TD, "ethernet")))
        );
        assert_eq!(
            encoder_xml(&b, &compact()),
            racine_xml(
                "<interface><nom>ge0</nom><genre xmlns:td=\"urn:nos:test:donnees\">td:ethernet</genre></interface>"
            )
        );
    }

    #[test]
    fn x08_instance_identifier_prefixes() {
        // exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2
        let xml = racine_xml(
            "<port><id>1</id><cible xmlns:a=\"urn:nos:test:donnees\" xmlns:b=\"urn:nos:test:aug\">/a:racine/a:interface[a:nom='ge0']/b:cout</cible></port>",
        );
        let a = dec_str(&xml).unwrap();
        let cible = racine_ch()
            .joindre(ek(TD, "port", &[("id", "1")]))
            .joindre(e(TD, "cible"));
        let attendu_chemin = CheminDonnees::depuis_etapes(vec![
            e(TD, "racine"),
            ek(TD, "interface", &[("nom", "ge0")]),
            e(TA, "cout"),
        ]);
        assert_eq!(
            a.obtenir(&cible).unwrap().valeur(),
            Some(&Valeur::InstanceIdentifier(attendu_chemin))
        );
        assert_eq!(
            encoder_xml(&a, &compact()),
            racine_xml(
                "<port><id>1</id><cible xmlns:ta=\"urn:nos:test:aug\" xmlns:td=\"urn:nos:test:donnees\">/td:racine/td:interface[td:nom='ge0']/ta:cout</cible></port>"
            )
        );
    }

    #[test]
    fn x09_prefixe_non_declare() {
        // exigence: BRIEF-TEST-3
        let err = erreur(dec("err-prefixe-non-declare.xml"), "invalid-value");
        match err {
            ErreurDonnees::ValeurInvalide { chemin, .. } => {
                assert!(meme_feuille(&chemin, &ifc("ge0").joindre(e(TD, "genre"))));
            }
            autre => panic!("variante inattendue : {autre:?}"),
        }
    }

    #[test]
    fn x10_enveloppes() {
        // exigence: BRIEF-TEST-3
        let reference = dec("complet-compact.xml").unwrap();
        assert_eq!(dec("enveloppe-config.xml").unwrap(), reference);
        assert_eq!(dec("enveloppe-data.xml").unwrap(), reference);
        assert_eq!(reference, arbre_complet());
        let err = erreur(dec("enveloppe-autre.xml"), "unknown-element");
        assert_eq!(
            err,
            ErreurDonnees::CheminInconnu {
                chemin: CheminDonnees::racine().joindre(e(TD, "autre"))
            }
        );
        let config = OptionsEncodage {
            enveloppe: Some(Enveloppe::Config),
            ..compact()
        };
        assert_eq!(
            encoder_xml(&arbre_complet(), &config),
            texte("enveloppe-config.xml")
        );
        let data = OptionsEncodage {
            enveloppe: Some(Enveloppe::Data),
            ..compact()
        };
        assert_eq!(
            encoder_xml(&arbre_complet(), &data),
            texte("enveloppe-data.xml")
        );
        assert_eq!(encoder_xml(&vide(), &compact()), "");
        assert_eq!(
            encoder_xml(&vide(), &data),
            format!("<data xmlns=\"{NS_NC}\"/>")
        );
        // enveloppe vide ou document vide : arbre vide
        assert_eq!(
            dec_str(&format!("<data xmlns=\"{NS_NC}\"/>")).unwrap(),
            vide()
        );
        assert_eq!(dec_str("  \n ").unwrap(), vide());
    }

    // ------------------------------------------------------------------ X11 à X18

    #[test]
    fn x11_declaration_xml() {
        // exigence: RFC6241-3-MUST-1
        let avec = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}",
            texte("complet-compact.xml")
        );
        assert_eq!(dec_str(&avec).unwrap(), arbre_complet());
        let latin = format!(
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>{}",
            texte("complet-compact.xml")
        );
        erreur(dec_str(&latin), "malformed-message");
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend(octets("complet-compact.xml"));
        assert_eq!(dec_octets(&bom).unwrap(), arbre_complet());
    }

    #[test]
    fn x12_element_inconnu_rejete() {
        // exigence: RFC7950-8.3.1-MUST-1
        let err = erreur(dec("err-element-inconnu.xml"), "unknown-element");
        assert_eq!(
            err,
            ErreurDonnees::CheminInconnu {
                chemin: fils(&racine_ch(), "inconnu")
            }
        );
        let attr = racine_xml("<nom-hote bidule=\"1\">r</nom-hote>");
        let err2 = erreur(dec_str(&attr), "unknown-attribute");
        assert_eq!(
            err2,
            ErreurDonnees::AttributInconnu {
                chemin: fils(&racine_ch(), "nom-hote"),
                attribut: "bidule".to_owned(),
            }
        );
    }

    #[test]
    fn x13_element_inconnu_ignore() {
        // exigence: RFC7950-8.3.1-MUST-1
        let lu = decoder_xml(&ctx(), &octets("err-element-inconnu.xml"), &ignorer()).unwrap();
        assert_eq!(lu, arbre_r1());
        let attr = racine_xml("<nom-hote bidule=\"1\">r1</nom-hote><actif>false</actif>");
        let lu2 = decoder_xml(&ctx(), attr.as_bytes(), &ignorer()).unwrap();
        assert_eq!(lu2, arbre_r1());
        // la version détaillée liste ce qui a été ignoré, dans l'ordre du document
        let (lu3, ignores) =
            decoder_xml_detaille(&ctx(), &octets("err-element-inconnu.xml"), &ignorer()).unwrap();
        assert_eq!(lu3, arbre_r1());
        assert_eq!(
            ignores,
            vec![ElementIgnore {
                parent: racine_ch(),
                espace: NS_TD.to_owned(),
                nom: "inconnu".to_owned(),
                est_attribut: false,
            }]
        );
        let (_, ignores2) = decoder_xml_detaille(&ctx(), attr.as_bytes(), &ignorer()).unwrap();
        assert_eq!(
            ignores2,
            vec![ElementIgnore {
                parent: fils(&racine_ch(), "nom-hote"),
                espace: String::new(),
                nom: "bidule".to_owned(),
                est_attribut: true,
            }]
        );
        let (_, rien) = decoder_xml_detaille(
            &ctx(),
            attr.replace(" bidule=\"1\"", "").as_bytes(),
            &opts(),
        )
        .unwrap();
        assert!(rien.is_empty());
        let (ed, ignores3) =
            decoder_edition_xml_detaille(&ctx(), &octets("err-espace-inconnu.xml"), &ignorer())
                .unwrap();
        assert_eq!(ed.racines[0].enfants.len(), 2);
        assert_eq!(
            ignores3,
            vec![ElementIgnore {
                parent: racine_ch(),
                espace: "urn:nos:test:inconnu".to_owned(),
                nom: "etranger".to_owned(),
                est_attribut: false,
            }]
        );
    }

    #[test]
    fn x14_espace_inconnu() {
        // exigence: RFC7950-8.3.1-MUST-1
        let err = erreur(dec("err-espace-inconnu.xml"), "unknown-namespace");
        assert_eq!(
            err,
            ErreurDonnees::EspaceDeNomsInconnu {
                espace: "urn:nos:test:inconnu".to_owned()
            }
        );
        let lu = decoder_xml(&ctx(), &octets("err-espace-inconnu.xml"), &ignorer()).unwrap();
        assert_eq!(lu, arbre_r1());
    }

    #[test]
    fn x15_cle_manquante() {
        // exigence: RFC7950-8.3.1-MUST-3, RFC7950-7.8.2-MUST-4
        let err = erreur(dec("err-cle-manquante.xml"), "missing-element");
        assert_eq!(
            err,
            ErreurDonnees::ClesManquantes {
                chemin: fils(&racine_ch(), "voisin"),
                cles: vec!["adresse".to_owned(), "vrf".to_owned()],
            }
        );
    }

    #[test]
    fn x16_valeur_invalide() {
        // exigence: RFC7950-8.3.1-MUST-2
        let err = erreur(dec("err-valeur.xml"), "invalid-value");
        match err {
            ErreurDonnees::ValeurInvalide { chemin, valeur, .. } => {
                assert!(meme_feuille(&chemin, &fils(&ifc("ge0"), "mtu")));
                assert_eq!(valeur, "70000");
            }
            autre => panic!("variante inattendue : {autre:?}"),
        }
    }

    #[test]
    fn x17_deux_cas() {
        // exigence: RFC7950-8.3.1-MUST-4
        let err = erreur(dec("err-deux-cas.xml"), "bad-element");
        assert_eq!(err, ErreurDonnees::CasMultiples { chemin: ifc("ge0") });
    }

    #[test]
    fn x18_doublons() {
        // exigence: RFC7950-8.3.1-MUST-4
        let err = erreur(dec("err-feuille-double.xml"), "bad-element");
        assert_eq!(
            err,
            ErreurDonnees::ElementDuplique {
                chemin: fils(&ifc("ge0"), "mtu")
            }
        );
        let err2 = erreur(dec("err-entree-double.xml"), "bad-element");
        assert_eq!(err2, ErreurDonnees::ElementDuplique { chemin: ifc("ge0") });
        let liste = racine_xml("<ports-libres>5</ports-libres><ports-libres>5</ports-libres>");
        let err3 = erreur(dec_str(&liste), "bad-element");
        assert_eq!(
            err3,
            ErreurDonnees::ElementDuplique {
                chemin: racine_ch().joindre(ev(TD, "ports-libres", "5"))
            }
        );
    }

    // ------------------------------------------------------------------ X19 à X26

    #[test]
    fn x19_doctype_refuse() {
        // exigence: RFC6241-3.2-MUST-1
        let debut = Instant::now();
        let err = erreur(dec("err-doctype.xml"), "malformed-message");
        assert_eq!(err, ErreurDonnees::DoctypeInterdit);
        assert!(debut.elapsed() < Duration::from_secs(1));
        let ed = decoder_edition_xml(&ctx(), &octets("err-doctype.xml"), &opts());
        assert_eq!(
            erreur_ed(ed, "malformed-message"),
            ErreurDonnees::DoctypeInterdit
        );
        // une entité autre que les cinq prédéfinies, sans DOCTYPE, est mal formée
        let entite = racine_xml("<note>&inconnue;</note>");
        let err2 = erreur(dec_str(&entite), "malformed-message");
        assert!(matches!(err2, ErreurDonnees::XmlMalForme { .. }));
    }

    #[test]
    fn x20_mal_forme() {
        // exigence: RFC6241-3-MUST-1, RFC6241-3-SHOULD-1
        // `0` signifie « position inconnue » dans le contrat : ligne et colonne ne sont pas figées.
        let err = erreur(dec("err-mal-forme.xml"), "malformed-message");
        match err {
            ErreurDonnees::XmlMalForme { raison, .. } => {
                assert!(!raison.is_empty());
            }
            autre => panic!("variante inattendue : {autre:?}"),
        }
    }

    #[test]
    fn x21_non_utf8() {
        // exigence: RFC6241-3-MUST-1, RFC6241-3-SHOULD-1
        // Un seul octet 0xFF, jamais valide en UTF-8. Écrit ici plutôt que dans un fichier
        // `.bin` : la règle juridique du dépôt interdit tout fichier `.bin` (BRIEF-JUR-1).
        let non_utf8: &[u8] = &[0xFF];
        let err = erreur(dec_octets(non_utf8), "malformed-message");
        assert!(matches!(err, ErreurDonnees::XmlMalForme { .. }));
        let ed = decoder_edition_xml(&ctx(), non_utf8, &opts());
        assert!(matches!(
            erreur_ed(ed, "malformed-message"),
            ErreurDonnees::XmlMalForme { .. }
        ));
    }

    #[test]
    fn x22_etat_en_portee_config() {
        // exigence: BRIEF-TEST-3
        let err = erreur(dec("err-etat-en-config.xml"), "bad-element");
        assert_eq!(
            err,
            ErreurDonnees::NoeudNonConfig {
                chemin: fils(&ifc("ge0"), "compteurs")
            }
        );
        let tout = OptionsDecodage {
            portee: Portee::Tout,
            ..OptionsDecodage::default()
        };
        let lu = decoder_xml(&ctx(), &octets("err-etat-en-config.xml"), &tout).unwrap();
        let mut attendu = vide();
        let entrees = fils(&fils(&ifc("ge0"), "compteurs"), "entrees");
        set(&mut attendu, &entrees, Valeur::Uint64(3));
        assert_eq!(lu, attendu);
    }

    #[test]
    fn x23_profondeur_limitee() {
        // exigence: BRIEF-TEST-3
        let limite = ErreurDonnees::ProfondeurExcessive { limite: 256 };
        // 100 000 éléments inconnus imbriqués, ignorés : refus sans débordement de pile
        let enorme = imbrique(100_000, None);
        let r = decoder_xml(&ctx(), &enorme, &ignorer());
        assert_eq!(erreur(r, "malformed-message"), limite);
        let r = decoder_edition_xml(&ctx(), &enorme, &ignorer());
        assert_eq!(erreur_ed(r, "malformed-message"), limite);
        // sans `Ignorer`, le premier inconnu est refusé
        let r = decoder_xml(&ctx(), &enorme, &opts());
        assert_eq!(
            erreur(r, "unknown-element"),
            ErreurDonnees::CheminInconnu {
                chemin: fils(&racine_ch(), "x")
            }
        );
        // 300 niveaux
        let r = decoder_xml(&ctx(), &imbrique(300, None), &ignorer());
        assert_eq!(erreur(r, "malformed-message"), limite);
        // limite exacte : `racine` + 255 `x` = 256 niveaux acceptés, 257 refusés
        let ok = decoder_xml(&ctx(), &imbrique(255, None), &ignorer()).unwrap();
        assert_eq!(ok, vide());
        let r = decoder_xml(&ctx(), &imbrique(256, None), &ignorer());
        assert_eq!(erreur(r, "malformed-message"), limite);
        // l'enveloppe ne compte pas
        let ok = decoder_xml(&ctx(), &imbrique(255, Some("config")), &ignorer()).unwrap();
        assert_eq!(ok, vide());
        let r = decoder_xml(&ctx(), &imbrique(256, Some("data")), &ignorer());
        assert_eq!(erreur(r, "malformed-message"), limite);
        // limite personnalisée
        let petite = OptionsDecodage {
            profondeur_max: 10,
            ..ignorer()
        };
        assert!(decoder_xml(&ctx(), &imbrique(9, None), &petite).is_ok());
        let r = decoder_xml(&ctx(), &imbrique(10, None), &petite);
        assert_eq!(
            erreur(r, "malformed-message"),
            ErreurDonnees::ProfondeurExcessive { limite: 10 }
        );
    }

    #[test]
    fn x24_echappement() {
        // exigence: RFC7950-9.1-MUST-2
        let brut = "a<b>&\"c'\x5d\x5d>\r\n";
        let mut a = vide();
        set(&mut a, &fils(&racine_ch(), "note"), chaine(brut));
        let attendu = format!(
            "<racine xmlns=\"{NS_TD}\"><note>a&lt;b&gt;&amp;\"c']]&gt;&#13;\n</note></racine>"
        );
        let sortie = encoder_xml(&a, &compact());
        assert_eq!(sortie, attendu);
        assert_eq!(dec_str(&sortie).unwrap(), a);
        let ind = encoder_xml(&a, &indente());
        assert_eq!(
            ind,
            format!(
                "<racine xmlns=\"{NS_TD}\">\n  <note>a&lt;b&gt;&amp;\"c']]&gt;&#13;\n</note>\n</racine>"
            )
        );
        assert_eq!(dec_str(&ind).unwrap(), a);
        // les valeurs d'attribut yang:value : `"` devient `&quot;`, `'` reste tel quel
        let ge0 = ifc("ge0");
        let edition = edition_racine(vec![entree_interface(
            "ge0",
            None,
            vec![
                entree_groupes(
                    &ge0,
                    "g2",
                    None,
                    Some(Position::Apres(Predicat::Valeur("g\"1".to_owned()))),
                ),
                entree_groupes(
                    &ge0,
                    "g3",
                    None,
                    Some(Position::Avant(Predicat::Valeur("g'1".to_owned()))),
                ),
            ],
        )]);
        let xml = encoder_edition_xml(&edition, &compact()).unwrap();
        assert!(xml.contains("yang:insert=\"after\""));
        assert!(xml.contains("yang:insert=\"before\""));
        assert!(!xml.contains("yang:value=\"g\"1"));
        assert_eq!(ed_str(&xml).unwrap(), edition);
        // `yang:value` est une valeur brute : une valeur qui mêle `'` et `"` est représentable
        let melange = edition_racine(vec![entree_interface(
            "ge0",
            None,
            vec![entree_groupes(
                &ge0,
                "g2",
                None,
                Some(Position::Avant(Predicat::Valeur("a'b\"c".to_owned()))),
            )],
        )]);
        let xml2 = encoder_edition_xml(&melange, &compact()).unwrap();
        assert!(xml2.contains("&quot;"));
        assert_eq!(ed_str(&xml2).unwrap(), melange);
    }

    #[test]
    fn x25_presence_et_conteneur_vide() {
        // exigence: BRIEF-TEST-3
        let xml = racine_xml("<interface><nom>a</nom><surveillance/></interface>");
        let mut attendu = vide();
        mk(&mut attendu, &fils(&ifc("a"), "surveillance"));
        let lu = dec_str(&xml).unwrap();
        assert_eq!(lu, attendu);
        assert!(lu.obtenir(&fils(&ifc("a"), "surveillance")).is_some());
        let seul = dec_str(&format!("<racine xmlns=\"{NS_TD}\"/>")).unwrap();
        assert!(seul.est_vide());
        assert_eq!(seul.taille(), 0);
        assert_eq!(seul, vide());
        assert_eq!(encoder_xml(&seul, &compact()), "");
    }

    #[test]
    fn x26_type_vide() {
        // exigence: BRIEF-TEST-3
        let xml = racine_xml("<interface><nom>ge0</nom><boucle-locale/></interface>");
        let lu = dec_str(&xml).unwrap();
        let c = fils(&ifc("ge0"), "boucle-locale");
        assert_eq!(lu.obtenir(&c).unwrap().valeur(), Some(&Valeur::Vide));
        assert_eq!(encoder_xml(&lu, &compact()), xml);
        let err = erreur(dec("err-vide-avec-texte.xml"), "invalid-value");
        match err {
            ErreurDonnees::ValeurInvalide { chemin, .. } => assert!(meme_feuille(&chemin, &c)),
            autre => panic!("variante inattendue : {autre:?}"),
        }
    }

    // ------------------------------------------------------------------ X27 à X33

    fn xml_defaut(valeur_attribut: &str) -> String {
        format!(
            "<racine xmlns=\"{NS_TD}\" xmlns:wd=\"{NS_WD}\"><interface><nom>ge0</nom><mtu wd:default=\"{valeur_attribut}\">1500</mtu></interface></racine>"
        )
    }

    fn avec_defauts() -> OptionsDecodage {
        OptionsDecodage {
            attribut_defaut: true,
            ..OptionsDecodage::default()
        }
    }

    #[test]
    fn x27_attribut_defaut_accepte() {
        // exigence: RFC6243-6-MUST-1
        // exigence-na: RFC6243-3.4-MUST-2 serveurs seulement, aucune édition avec wd:default en J1
        let mtu = fils(&ifc("ge0"), "mtu");
        let lu = decoder_xml(&ctx(), xml_defaut("true").as_bytes(), &avec_defauts()).unwrap();
        let noeud_mtu = lu.obtenir(&mtu).unwrap();
        assert!(noeud_mtu.est_defaut());
        assert_eq!(noeud_mtu.valeur(), Some(&Valeur::Uint16(1500)));
        let un = decoder_xml(&ctx(), xml_defaut("1").as_bytes(), &avec_defauts()).unwrap();
        assert!(un.obtenir(&mtu).unwrap().est_defaut());
        let faux = decoder_xml(&ctx(), xml_defaut("false").as_bytes(), &avec_defauts()).unwrap();
        assert!(!faux.obtenir(&mtu).unwrap().est_defaut());
        let err = erreur(dec_str(&xml_defaut("true")), "unknown-attribute");
        assert_eq!(
            err,
            ErreurDonnees::AttributInconnu {
                chemin: mtu.clone(),
                attribut: "default".to_owned()
            }
        );
        // dans une édition, `wd:default` est toujours refusé (même avec l'option)
        let r = decoder_edition_xml(&ctx(), xml_defaut("true").as_bytes(), &avec_defauts());
        assert_eq!(
            erreur_ed(r, "unknown-attribute"),
            ErreurDonnees::AttributInconnu {
                chemin: mtu.clone(),
                attribut: "default".to_owned()
            }
        );
        let r = decoder_xml(&ctx(), xml_defaut("peut-etre").as_bytes(), &avec_defauts());
        assert_eq!(
            erreur(r, "bad-attribute"),
            ErreurDonnees::AttributInvalide {
                chemin: mtu,
                attribut: "default".to_owned(),
                valeur: "peut-etre".to_owned(),
            }
        );
    }

    #[test]
    fn x28_marquer_defauts() {
        // exigence: RFC6243-3.4-MUST-1
        let lu = decoder_xml(&ctx(), xml_defaut("true").as_bytes(), &avec_defauts()).unwrap();
        let marque = OptionsEncodage {
            marquer_defauts: true,
            ..compact()
        };
        assert_eq!(encoder_xml(&lu, &marque), xml_defaut("true"));
        assert_eq!(
            encoder_xml(&lu, &compact()),
            racine_xml("<interface><nom>ge0</nom><mtu>1500</mtu></interface>")
        );
        // une valeur explicite n'est jamais marquée
        let explicite = dec_str(&racine_xml(
            "<interface><nom>ge0</nom><mtu>1500</mtu></interface>",
        ))
        .unwrap();
        assert_eq!(
            encoder_xml(&explicite, &marque),
            racine_xml("<interface><nom>ge0</nom><mtu>1500</mtu></interface>")
        );
    }

    #[test]
    fn x29_decoder_edition() {
        // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2, RFC7950-7.7.9-MUST-1, RFC7950-7.8.6-MUST-1
        let lue = decoder_edition_xml(&ctx(), &octets("edition.xml"), &opts()).unwrap();
        let attendue = edition_attendue();
        assert_eq!(lue.racines.len(), 1);
        let a = &lue.racines[0].enfants;
        let b = &attendue.racines[0].enfants;
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x, y);
        }
        assert_eq!(lue, attendue);
        assert_eq!(lue.empreinte_schema(), ctx().empreinte());
    }

    #[test]
    fn x30_encoder_edition_octet_pres() {
        // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
        let sortie = encoder_edition_xml(&edition_attendue(), &compact()).unwrap();
        assert_eq!(sortie, texte("edition-attendue.xml"));
        let relue = ed_str(&sortie).unwrap();
        assert_eq!(relue, edition_attendue());
    }

    #[test]
    fn x31_operation_invalide() {
        // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
        let r = decoder_edition_xml(&ctx(), &octets("err-operation.xml"), &opts());
        assert_eq!(
            erreur_ed(r, "bad-attribute"),
            ErreurDonnees::AttributInvalide {
                chemin: fils(&racine_ch(), "nom-hote"),
                attribut: "operation".to_owned(),
                valeur: "frobnicate".to_owned(),
            }
        );
        let majuscule = format!(
            "<racine xmlns=\"{NS_TD}\" xmlns:nc=\"{NS_NC}\"><actif nc:operation=\"MERGE\">true</actif></racine>"
        );
        assert!(matches!(
            erreur_ed(ed_str(&majuscule), "bad-attribute"),
            ErreurDonnees::AttributInvalide { .. }
        ));
        // `operation` sans espace de noms : attribut inconnu
        let sans = racine_xml("<actif operation=\"merge\">true</actif>");
        assert_eq!(
            erreur_ed(ed_str(&sans), "unknown-attribute"),
            ErreurDonnees::AttributInconnu {
                chemin: fils(&racine_ch(), "actif"),
                attribut: "operation".to_owned(),
            }
        );
        // chaque valeur permise est acceptée
        for op in ["merge", "replace", "create", "delete", "remove"] {
            let xml = format!(
                "<racine xmlns=\"{NS_TD}\" xmlns:nc=\"{NS_NC}\"><actif nc:operation=\"{op}\">true</actif></racine>"
            );
            let lue = ed_str(&xml).unwrap();
            let genre = GenreOperation::depuis_xml(op);
            assert_eq!(lue.racines[0].enfants[0].operation, genre);
        }
    }

    #[test]
    fn x32_insert_sur_liste_systeme() {
        // exigence: RFC7950-8.3.1-MUST-8
        let r = decoder_edition_xml(&ctx(), &octets("err-insert-systeme.xml"), &opts());
        assert_eq!(
            erreur_ed(r, "unknown-attribute"),
            ErreurDonnees::AttributInconnu {
                chemin: ifc("ge0"),
                attribut: "insert".to_owned(),
            }
        );
        // `insert` sur une feuille ordinaire
        let feuille_xml = racine_xml_yang("<actif yang:insert=\"first\">true</actif>");
        assert!(matches!(
            erreur_ed(ed_str(&feuille_xml), "unknown-attribute"),
            ErreurDonnees::AttributInconnu { .. }
        ));
        // `insert` sur une liste de feuilles `ordered-by system`
        let systeme = racine_xml_yang("<ports-libres yang:insert=\"first\">5</ports-libres>");
        assert!(matches!(
            erreur_ed(ed_str(&systeme), "unknown-attribute"),
            ErreurDonnees::AttributInconnu { .. }
        ));
    }

    #[test]
    fn x33_insert_sans_cle() {
        // exigence: RFC7950-8.3.1-MUST-7, RFC7950-7.8.6-MUST-1
        let regle5 = racine_ch().joindre(ek(TD, "regle", &[("seq", "5")]));
        let r = decoder_edition_xml(&ctx(), &octets("err-insert-sans-cle.xml"), &opts());
        assert_eq!(
            erreur_ed(r, "missing-attribute"),
            ErreurDonnees::AttributManquant {
                chemin: regle5.clone(),
                attribut: "key".to_owned(),
            }
        );
        for (cle, attendu) in [
            ("nimporte", "nimporte"),
            ("[id='3']", "[id='3']"),
            ("[seq='abc']", "[seq='abc']"),
            ("[seq='1'][seq='2']", "[seq='1'][seq='2']"),
        ] {
            let xml = racine_xml_yang(&format!(
                "<regle yang:insert=\"before\" yang:key=\"{cle}\"><seq>5</seq><action>accepter</action></regle>"
            ));
            assert_eq!(
                erreur_ed(ed_str(&xml), "bad-attribute"),
                ErreurDonnees::AttributInvalide {
                    chemin: regle5.clone(),
                    attribut: "key".to_owned(),
                    valeur: attendu.to_owned(),
                }
            );
        }
        // liste de feuilles : `before` / `after` exigent `value`
        let sans_valeur = racine_xml_yang(
            "<interface><nom>ge0</nom><groupes yang:insert=\"after\">g</groupes></interface>",
        );
        assert_eq!(
            erreur_ed(ed_str(&sans_valeur), "missing-attribute"),
            ErreurDonnees::AttributManquant {
                chemin: ifc("ge0").joindre(ev(TD, "groupes", "g")),
                attribut: "value".to_owned(),
            }
        );
        // `key` sans `before` / `after` : attribut inconnu
        let key_seul = racine_xml_yang(
            "<regle yang:insert=\"first\" yang:key=\"[seq='1']\"><seq>5</seq><action>accepter</action></regle>",
        );
        assert!(matches!(
            erreur_ed(ed_str(&key_seul), "unknown-attribute"),
            ErreurDonnees::AttributInconnu { .. }
        ));
    }

    // ------------------------------------------------------------------ X38

    #[test]
    fn x38_grand_document() {
        // exigence: BRIEF-TEST-3
        let mut a = vide();
        for i in 0..5000u32 {
            let c = ifc(&format!("if{i:05}"));
            set(
                &mut a,
                &fils(&c, "description"),
                chaine(&format!("interface numero {i}")),
            );
            set(
                &mut a,
                &fils(&c, "mtu"),
                Valeur::Uint16(68 + (i % 9000) as u16),
            );
            set(
                &mut a,
                &fils(&c, "etat"),
                Valeur::Enumeration("active".to_owned()),
            );
            set(&mut a, &fils(&c, "vitesse"), Valeur::Uint32(i));
            set(
                &mut a,
                &fils(&c, "poids"),
                Valeur::Decimal64 {
                    mantisse: i64::from(i),
                    chiffres: 2,
                },
            );
            set(
                &mut a,
                &fils(&c, "drapeaux"),
                Valeur::Bits(vec!["a".to_owned(), "c".to_owned()]),
            );
            set(
                &mut a,
                &fils(&c, "cle-publique"),
                Valeur::Binaire(vec![1, 2, 3]),
            );
            set(&mut a, &fils(&c, "vlan"), Valeur::Uint16((i % 4000) as u16));
            set(&mut a, &c.joindre(e(TA, "cout")), Valeur::Uint32(i));
        }
        // racine + 5 000 entrées + 5 000 x 10 feuilles (clé comprise)
        assert_eq!(a.taille(), 55_001);
        let debut = Instant::now();
        let xml = encoder_xml(&a, &compact());
        let relu = dec_str(&xml).unwrap();
        assert_eq!(relu, a);
        assert!(debut.elapsed() < Duration::from_secs(10));
    }
    #[test]
    fn x24b_yang_key_litteraux() {
        // exigence: RFC7950-7.8.6-MUST-1, RFC7950-8.3.1-MUST-7
        let entree = |nom: &str, reference: &str| {
            let c = racine_ch().joindre(ek(TD, "alias", &[("nom", nom)]));
            let ref_pred = Predicat::Cles(vec![("nom".to_owned(), reference.to_owned())]);
            noeud(
                c.clone(),
                None,
                None,
                Some(Position::Avant(ref_pred)),
                vec![feuille(&c, "nom", chaine(nom))],
            )
        };
        for (reference, attribut) in [
            ("ab", "[nom='ab']"),
            ("o'k", "[nom=&quot;o'k&quot;]"),
            ("a\"b", "[nom='a&quot;b']"),
        ] {
            let edition = edition_racine(vec![entree("n1", reference)]);
            let xml = encoder_edition_xml(&edition, &compact()).unwrap();
            assert_eq!(
                xml,
                format!(
                    "<racine xmlns=\"{NS_TD}\" xmlns:yang=\"{NS_YANG}\"><alias yang:insert=\"before\" yang:key=\"{attribut}\"><nom>n1</nom></alias></racine>"
                )
            );
            assert_eq!(ed_str(&xml).unwrap(), edition);
        }
        let melange = edition_racine(vec![entree("n1", "a'b\"c")]);
        let err = encoder_edition_xml(&melange, &compact()).unwrap_err();
        assert_eq!(err.etiquette_netconf(), "bad-attribute");
        assert!(matches!(
            err,
            ErreurDonnees::AttributInvalide { ref attribut, .. } if attribut == "key"
        ));
        // l'ordre utilisateur de `alias` est conservé au décodage
        let deux = racine_xml("<alias><nom>z</nom></alias><alias><nom>a</nom></alias>");
        let lu = dec_str(&deux).unwrap();
        assert_eq!(encoder_xml(&lu, &compact()), deux);
    }

    fn ctx_reserve() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        Arc::clone(CTX.get_or_init(|| {
            let mut c = ConstructeurContexte::nouveau();
            for f in [
                "schema/t-donnees.yang",
                "schema/t-aug.yang",
                "schema/t-res-prefixe-n.yang",
                "schema/t-res-prefixe-y.yang",
            ] {
                c = c
                    .ajouter_module_texte(&texte(f), FormatSource::Yang)
                    .unwrap();
            }
            Arc::new(c.compiler().unwrap())
        }))
    }

    #[test]
    fn x39_prefixes_reserves() {
        // exigence: RFC7950-9.10.3-MUST-1
        let genre = fils(&ifc("ge0"), "genre");
        for (module, espace, prefixe) in [
            ("t-res-pn", "urn:nos:test:reserve-nc", "nc2"),
            ("t-res-py", "urn:nos:test:reserve-yang", "yang2"),
        ] {
            let mut a = ArbreDonnees::nouveau(ctx_reserve());
            let v = Valeur::Identityref(Identite::nouvelle(module, "special"));
            set(&mut a, &genre, v);
            let attendu = racine_xml(&format!(
                "<interface><nom>ge0</nom><genre xmlns:{prefixe}=\"{espace}\">{prefixe}:special</genre></interface>"
            ));
            let sortie = encoder_xml(&a, &compact());
            assert_eq!(sortie, attendu);
            let relu = decoder_xml(&ctx_reserve(), sortie.as_bytes(), &opts()).unwrap();
            assert_eq!(relu, a);
            // un document qui lie lui-même `nc` ou `yang` à ce module est aussi accepté
            let libre = racine_xml(&format!(
                "<interface><nom>ge0</nom><genre xmlns:nc=\"{espace}\">nc:special</genre></interface>"
            ));
            let relu2 = decoder_xml(&ctx_reserve(), libre.as_bytes(), &opts()).unwrap();
            assert_eq!(relu2, a);
        }
    }

    #[test]
    fn x40_config_false_avec_portee_tout() {
        // exigence: RFC7950-9.1-MUST-2
        let mut a = arbre_complet();
        let entrees = fils(&fils(&ifc("ge1"), "compteurs"), "entrees");
        set(&mut a, &entrees, Valeur::Uint64(18_446_744_073_709_551_615));
        let xml = encoder_xml(&a, &compact());
        assert!(xml.contains("<compteurs><entrees>18446744073709551615</entrees></compteurs>"));
        let err = erreur(dec_str(&xml), "bad-element");
        assert_eq!(
            err,
            ErreurDonnees::NoeudNonConfig {
                chemin: fils(&ifc("ge1"), "compteurs")
            }
        );
        let tout = OptionsDecodage {
            portee: Portee::Tout,
            ..OptionsDecodage::default()
        };
        let relu = decoder_xml(&ctx(), xml.as_bytes(), &tout).unwrap();
        assert_eq!(relu, a);
        assert_eq!(encoder_xml(&relu, &compact()), xml);
    }

    #[test]
    fn x41_exception_i13_effacement_valeur_vide() {
        // exigence: RFC6241-7.2-MUST-1
        for op in [GenreOperation::Effacement, GenreOperation::Retrait] {
            let note = fils(&racine_ch(), "note");
            let edition = edition_racine(vec![noeud(
                note,
                Some(chaine("")),
                Some(op),
                None,
                Vec::new(),
            )]);
            let xml = encoder_edition_xml(&edition, &compact()).unwrap();
            assert!(xml.contains(&format!("<note nc:operation=\"{}\"/>", op.nom_xml())));
            let relue = ed_str(&xml).unwrap();
            let n = &relue.racines[0].enfants[0];
            assert_eq!(n.valeur, None);
            assert_eq!(n.operation, Some(op));
        }
        // hors effacement, la chaîne vide fait l'aller-retour
        let vide_ok = edition_racine(vec![feuille(&racine_ch(), "note", chaine(""))]);
        let xml = encoder_edition_xml(&vide_ok, &compact()).unwrap();
        assert_eq!(ed_str(&xml).unwrap(), vide_ok);
    }
}
