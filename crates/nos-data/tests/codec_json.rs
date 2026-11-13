//! Tests d'acceptation du codec JSON de `nos-data` (WP410T), écrits d'après la proposition de
//! contrat WP401 (`agentwork/propositions/contrats/WP401-contrat-j4-json.md`) et la RFC 7951.
//! Les propriétés sont dans `tests/prop_codec_json.rs`.
//!
//! Les modules YANG d'exemple (`ex-reseau`, `ex-extra`) sont écrits par le projet, dans ce fichier.
//!
//! Choix de lecture du contrat par ces tests :
//! - `CheminInconnu` pour un membre inconnu porte le chemin jusqu'au pas inconnu compris (comme le
//!   codec XML) ;
//! - dans `Ressource` et `Enfant`, un membre qui n'est pas celui attendu donne `CheminInconnu`
//!   (`unknown-element`), comme le fixe le tableau du contrat (la spécification de WP410T parlait
//!   d'`invalid-value` pour `Ressource` : le contrat, plus récent, fait foi) ;
//! - pour `ArbreOperation`, seules les formes fixées par le contrat sont comparées ; la présence des
//!   feuilles clés dans `enfants` d'un `NoeudOperation::Liste` n'est pas exigée ;
//! - une `union` dont un membre `string` précède ou suit un membre numérique est testée sur des
//!   formes que `ArbreDonnees` sait représenter : `ArbreDonnees` refuse `Chaine("42")` pour une
//!   union `int32 | string` (la forme canonique est `Int32(42)`), donc le cas « la chaîne `"42"`
//!   devient une chaîne » est testé avec une union `string{pattern} | uint8`.

#[cfg(test)]
mod tests {
    use std::sync::{Arc, OnceLock};

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::{CheminDonnees, Etape, Predicat};
    use nos_data::codec_json::{
        ArbreOperation, ContexteDecodageJson, EnveloppeJson, NoeudOperation, OptionsDecodageJson,
        OptionsEncodageJson, SensOperation, decoder_json, decoder_json_detaille,
        decoder_operation_json, encoder_json, encoder_json_cible, encoder_json_vers,
        encoder_operation_json,
    };
    use nos_data::codec_xml::{ElementIgnore, Inconnus};
    use nos_data::defauts::ModeDefauts;
    use nos_data::erreurs::ErreurDonnees;
    use nos_data::valeur::Valeur;
    use nos_data::validation::Portee;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource, Identite};

    const R: &str = "ex-reseau";
    const X: &str = "ex-extra";
    const DEFAUT: &str = r#"{"ietf-netconf-with-defaults:default":true}"#;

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

    fn regle(seq: &str) -> CheminDonnees {
        reseau().joindre(ek(R, "regle", &[("seq", seq)]))
    }

    fn bande() -> CheminDonnees {
        reseau().joindre(e(X, "bande"))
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

    /// Arbre avec la seule feuille `chemin` (valeur texte).
    fn arbre_texte(chemin: &CheminDonnees, texte: &str) -> ArbreDonnees {
        let mut a = vide();
        txt(&mut a, chemin, texte);
        a
    }

    /// Arbre avec la seule feuille `chemin` (valeur typée).
    fn arbre_valeur(chemin: &CheminDonnees, valeur: Valeur) -> ArbreDonnees {
        let mut a = vide();
        set(&mut a, chemin, valeur);
        a
    }

    fn opts() -> OptionsDecodageJson {
        OptionsDecodageJson::default()
    }

    fn opts_defaut() -> OptionsDecodageJson {
        OptionsDecodageJson {
            metadonnee_defaut: true,
            ..OptionsDecodageJson::default()
        }
    }

    fn opts_ignorer() -> OptionsDecodageJson {
        OptionsDecodageJson {
            inconnus: Inconnus::Ignorer,
            ..OptionsDecodageJson::default()
        }
    }

    fn opts_tout() -> OptionsDecodageJson {
        OptionsDecodageJson {
            portee: Portee::Tout,
            ..OptionsDecodageJson::default()
        }
    }

    fn compact() -> OptionsEncodageJson {
        OptionsEncodageJson::default()
    }

    fn indente() -> OptionsEncodageJson {
        OptionsEncodageJson {
            indentation: Some(2),
            ..OptionsEncodageJson::default()
        }
    }

    fn mode(m: ModeDefauts) -> OptionsEncodageJson {
        OptionsEncodageJson {
            mode_defauts: m,
            ..OptionsEncodageJson::default()
        }
    }

    fn dec_avec(texte: &str, options: &OptionsDecodageJson) -> Result<ArbreDonnees, ErreurDonnees> {
        decoder_json(
            &ctx(),
            texte.as_bytes(),
            &ContexteDecodageJson::Donnees,
            options,
        )
    }

    fn dec(texte: &str) -> Result<ArbreDonnees, ErreurDonnees> {
        dec_avec(texte, &opts())
    }

    fn dec_ctx(
        texte: &str,
        contexte: &ContexteDecodageJson,
    ) -> Result<ArbreDonnees, ErreurDonnees> {
        decoder_json(&ctx(), texte.as_bytes(), contexte, &opts())
    }

    fn enc(a: &ArbreDonnees) -> String {
        encoder_json(a, &compact())
    }

    /// `{"ex-reseau:reseau":{<membres>}}`.
    fn corps(membres: &str) -> String {
        format!("{{\"ex-reseau:reseau\":{{{membres}}}}}")
    }

    fn dec_corps(membres: &str) -> Result<ArbreDonnees, ErreurDonnees> {
        dec(&corps(membres))
    }

    fn erreur<T: std::fmt::Debug>(r: Result<T, ErreurDonnees>, etiquette: &str) -> ErreurDonnees {
        let err = r.unwrap_err();
        assert_eq!(err.etiquette_netconf(), etiquette);
        err
    }

    fn valeur_invalide<T: std::fmt::Debug>(r: Result<T, ErreurDonnees>) {
        let err = erreur(r, "invalid-value");
        assert!(
            matches!(err, ErreurDonnees::ValeurInvalide { .. }),
            "ValeurInvalide attendue, obtenu {err:?}"
        );
    }

    fn genre_incompatible<T: std::fmt::Debug>(r: Result<T, ErreurDonnees>) {
        let err = erreur(r, "bad-element");
        assert!(
            matches!(err, ErreurDonnees::GenreIncompatible { .. }),
            "GenreIncompatible attendue, obtenu {err:?}"
        );
    }

    fn valeur_de(a: &ArbreDonnees, chemin: &CheminDonnees) -> Option<Valeur> {
        a.obtenir(chemin).and_then(|v| v.valeur().cloned())
    }

    fn id_noeud(chemin_schema: &str) -> nos_yang::contexte::IdNoeudSchema {
        ctx().noeud(chemin_schema).unwrap().id()
    }

    fn operation_redemarrer() -> CheminDonnees {
        CheminDonnees::racine().joindre(e(R, "redemarrer"))
    }

    fn operation_tester() -> CheminDonnees {
        ifc("eth0").joindre(e(R, "tester"))
    }

    fn dec_op(
        texte: &str,
        contexte: &ContexteDecodageJson,
    ) -> Result<ArbreOperation, ErreurDonnees> {
        decoder_operation_json(&ctx(), texte.as_bytes(), contexte, &opts())
    }

    // ------------------------------------------------- noms et espaces de noms (§4)

    #[test]
    fn json_noeud_premier_niveau_qualifie() {
        // exigence: RFC7951-4-MUST-2
        let a = arbre_texte(&fils(&reseau(), "description"), "coeur");
        assert_eq!(enc(&a), r#"{"ex-reseau:reseau":{"description":"coeur"}}"#);
        // chaque module porte son propre membre de premier niveau, tous qualifiés
        let mut deux = a.clone();
        txt(
            &mut deux,
            &CheminDonnees::racine()
                .joindre(e(X, "supplement"))
                .joindre(e(X, "note")),
            "n",
        );
        let texte = enc(&deux);
        let v: serde_json::Value = serde_json::from_str(&texte).unwrap();
        let cles: std::collections::BTreeSet<&str> =
            v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            cles,
            ["ex-extra:supplement", "ex-reseau:reseau"]
                .into_iter()
                .collect::<std::collections::BTreeSet<&str>>()
        );
        assert_eq!(v["ex-extra:supplement"], serde_json::json!({"note": "n"}));
        // et ce texte se relit tel quel
        assert_eq!(dec(&texte).unwrap(), deux);
    }

    #[test]
    fn json_enfant_meme_module_nom_simple() {
        // exigence: RFC7951-4-MUST-3
        let mut a = vide();
        set(&mut a, &fils(&ifc("eth0"), "mtu"), Valeur::Uint16(9000));
        let texte = enc(&a);
        assert_eq!(
            texte,
            r#"{"ex-reseau:reseau":{"interface":[{"nom":"eth0","mtu":9000}]}}"#
        );
        assert_eq!(texte.matches("ex-reseau:").count(), 1);
        assert_eq!(dec(&texte).unwrap(), a);
    }

    #[test]
    fn json_enfant_augmente_nom_qualifie() {
        // exigence: RFC7951-4-MUST-2
        // Exemple chiffré de la proposition de contrat (section 3), octet pour octet.
        let mut a = vide();
        txt(&mut a, &fils(&reseau(), "description"), "coeur");
        set(&mut a, &fils(&reseau(), "mtu"), Valeur::Uint16(1500));
        set(
            &mut a,
            &ifc("eth0").joindre(ev(R, "etiquette", "a")),
            chaine("a"),
        );
        set(
            &mut a,
            &ifc("eth0").joindre(ev(R, "etiquette", "b")),
            chaine("b"),
        );
        txt(&mut a, &bande(), "5g");
        let compact_attendu = concat!(
            r#"{"ex-reseau:reseau":{"description":"coeur","mtu":1500,"#,
            r#""interface":[{"nom":"eth0","etiquette":["a","b"]}],"ex-extra:bande":"5g"}}"#
        );
        assert_eq!(enc(&a), compact_attendu);
        let indente_attendu = r#"{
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
        assert_eq!(encoder_json(&a, &indente()), indente_attendu);
        // les deux textes se relisent
        assert_eq!(dec(compact_attendu).unwrap(), a);
        assert_eq!(dec(indente_attendu).unwrap(), a);
        // un membre augmenté écrit sans préfixe n'est pas du module du parent
        let err = erreur(dec_corps(r#""bande":"5g""#), "unknown-element");
        assert_eq!(
            err,
            ErreurDonnees::CheminInconnu {
                chemin: fils(&reseau(), "bande")
            }
        );
    }

    #[test]
    fn json_decoder_premier_niveau_sans_prefixe() {
        // exigence: RFC7951-4-MUST-2, RFC7951-4-MUST-1
        let err = erreur(
            dec(r#"{"reseau":{"description":"x"}}"#),
            "unknown-namespace",
        );
        assert_eq!(
            err,
            ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new()
            }
        );
        // même pour un nœud d'un module que le schéma connaît
        let err = erreur(dec(r#"{"supplement":{"note":"x"}}"#), "unknown-namespace");
        assert_eq!(
            err,
            ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new()
            }
        );
    }

    #[test]
    fn json_decoder_module_inconnu() {
        // exigence: RFC7951-4-MUST-1
        let err = erreur(
            dec(r#"{"module-inconnu:reseau":{"description":"x"}}"#),
            "unknown-namespace",
        );
        assert_eq!(
            err,
            ErreurDonnees::EspaceDeNomsInconnu {
                espace: "module-inconnu".to_owned()
            }
        );
        // sous un parent connu, un module inconnu est refusé de même
        let err = erreur(dec_corps(r#""autre-module:truc":1"#), "unknown-namespace");
        assert_eq!(
            err,
            ErreurDonnees::EspaceDeNomsInconnu {
                espace: "autre-module".to_owned()
            }
        );
        // avec `Ignorer`, le membre est rendu dans la liste des ignorés
        let (arbre, ignores) = decoder_json_detaille(
            &ctx(),
            br#"{"module-inconnu:reseau":{"a":1},"ex-reseau:reseau":{"description":"x"}}"#,
            &ContexteDecodageJson::Donnees,
            &opts_ignorer(),
        )
        .unwrap();
        assert_eq!(arbre, arbre_texte(&fils(&reseau(), "description"), "x"));
        assert_eq!(
            ignores,
            vec![ElementIgnore {
                parent: CheminDonnees::racine(),
                espace: "module-inconnu".to_owned(),
                nom: "reseau".to_owned(),
                est_attribut: false,
            }]
        );
    }

    #[test]
    fn json_decoder_membre_inconnu() {
        // exigence: RFC7951-8-SHOULD-1
        let err = erreur(dec_corps(r#""inconnu":"x""#), "unknown-element");
        assert_eq!(
            err,
            ErreurDonnees::CheminInconnu {
                chemin: fils(&reseau(), "inconnu")
            }
        );
        // plus bas dans l'arbre, le chemin va jusqu'au pas inconnu
        let err = erreur(dec_corps(r#""resolveur":{"zzz":1}"#), "unknown-element");
        assert_eq!(
            err,
            ErreurDonnees::CheminInconnu {
                chemin: fils(&fils(&reseau(), "resolveur"), "zzz")
            }
        );
        // avec `Ignorer` : le membre et tout son contenu sont ignorés et listés
        let (arbre, ignores) = decoder_json_detaille(
            &ctx(),
            corps(r#""description":"x","inconnu":{"a":[1,2,{"b":null}]}"#).as_bytes(),
            &ContexteDecodageJson::Donnees,
            &opts_ignorer(),
        )
        .unwrap();
        assert_eq!(arbre, arbre_texte(&fils(&reseau(), "description"), "x"));
        assert_eq!(
            ignores,
            vec![ElementIgnore {
                parent: reseau(),
                espace: R.to_owned(),
                nom: "inconnu".to_owned(),
                est_attribut: false,
            }]
        );
        // avec `Rejeter`, la liste détaillée n'existe pas : l'appel échoue de la même façon
        let r = decoder_json_detaille(
            &ctx(),
            corps(r#""inconnu":1"#).as_bytes(),
            &ContexteDecodageJson::Donnees,
            &opts(),
        );
        assert_eq!(r.unwrap_err().etiquette_netconf(), "unknown-element");
    }

    #[test]
    fn json_decoder_qualification_inutile() {
        // exigence: RFC7951-4-MUST-3
        let attendu = arbre_texte(&fils(&reseau(), "description"), "x");
        let lu = dec(r#"{"ex-reseau:reseau":{"ex-reseau:description":"x"}}"#).unwrap();
        assert_eq!(lu, attendu);
        // réécrit sous la forme simple
        assert_eq!(enc(&lu), r#"{"ex-reseau:reseau":{"description":"x"}}"#);
    }

    // ------------------------------------------------------------- nœuds (§5)

    #[test]
    fn json_decoder_non_utf8() {
        // exigence: RFC7951-5-MUST-1
        let mut octets = br#"{"ex-reseau:reseau":{"description":""#.to_vec();
        octets.extend_from_slice(&[0xff, 0xfe]);
        octets.extend_from_slice(br#""}}"#);
        let r = decoder_json(&ctx(), &octets, &ContexteDecodageJson::Donnees, &opts());
        let err = erreur(r, "malformed-message");
        assert!(
            matches!(err, ErreurDonnees::JsonMalForme { .. }),
            "JsonMalForme attendue, obtenu {err:?}"
        );
        let r = decoder_json(&ctx(), &[0xff], &ContexteDecodageJson::Donnees, &opts());
        assert!(matches!(r.unwrap_err(), ErreurDonnees::JsonMalForme { .. }));
        // un BOM UTF-8 est toléré
        let mut avec_bom = vec![0xef, 0xbb, 0xbf];
        avec_bom.extend_from_slice(corps(r#""description":"é""#).as_bytes());
        let lu = decoder_json(&ctx(), &avec_bom, &ContexteDecodageJson::Donnees, &opts()).unwrap();
        assert_eq!(lu, arbre_texte(&fils(&reseau(), "description"), "é"));
    }

    #[test]
    fn json_leaf_list_ordre_utilisateur() {
        // exigence: RFC7951-5.3-MUST-1
        let mut a = vide();
        for v in ["z", "a", "m"] {
            set(&mut a, &reseau().joindre(ev(R, "serveur", v)), chaine(v));
        }
        let texte = r#"{"ex-reseau:reseau":{"serveur":["z","a","m"]}}"#;
        assert_eq!(enc(&a), texte);
        let lu = dec(texte).unwrap();
        assert_eq!(lu, a);
        assert_eq!(enc(&lu), texte);
        // un autre ordre est un autre arbre (I6) : le décodeur ne trie pas
        let autre = dec(r#"{"ex-reseau:reseau":{"serveur":["a","m","z"]}}"#).unwrap();
        assert_ne!(autre, a);
        assert_eq!(
            enc(&autre),
            r#"{"ex-reseau:reseau":{"serveur":["a","m","z"]}}"#
        );
    }

    #[test]
    fn json_liste_ordre_utilisateur() {
        // exigence: RFC7951-5.4-MUST-1
        let mut a = vide();
        for (seq, action) in [("30", Some("a")), ("10", Some("b")), ("20", None)] {
            let c = regle(seq);
            mk(&mut a, &c);
            if let Some(t) = action {
                txt(&mut a, &fils(&c, "action"), t);
            }
        }
        let texte = concat!(
            r#"{"ex-reseau:reseau":{"regle":["#,
            r#"{"seq":30,"action":"a"},{"seq":10,"action":"b"},{"seq":20}]}}"#
        );
        assert_eq!(enc(&a), texte);
        let lu = dec(texte).unwrap();
        assert_eq!(lu, a);
        assert_eq!(enc(&lu), texte);
        let trie = dec(&corps(
            r#""regle":[{"seq":10,"action":"b"},{"seq":20},{"seq":30,"action":"a"}]"#,
        ))
        .unwrap();
        assert_ne!(trie, a);
    }

    #[test]
    fn json_liste_ordre_systeme_stable() {
        // exigence: RFC7951-5.4-MUST-1
        let mut a = vide();
        mk(&mut a, &ifc("eth1"));
        mk(&mut a, &ifc("eth0"));
        let attendu = r#"{"ex-reseau:reseau":{"interface":[{"nom":"eth0"},{"nom":"eth1"}]}}"#;
        assert_eq!(enc(&a), attendu);
        // même arbre construit dans l'autre ordre : mêmes octets
        let mut b = vide();
        mk(&mut b, &ifc("eth0"));
        mk(&mut b, &ifc("eth1"));
        assert_eq!(enc(&b), attendu);
        // un document dans le désordre se relit en arbre trié et se réécrit trié
        let desordre = dec(&corps(r#""interface":[{"nom":"eth1"},{"nom":"eth0"}]"#)).unwrap();
        assert_eq!(desordre, a);
        assert_eq!(enc(&desordre), attendu);
        // liste de feuilles `ordered-by system` : triée
        let mut c = vide();
        for v in ["b", "a"] {
            set(&mut c, &reseau().joindre(ev(R, "etiquette", v)), chaine(v));
        }
        assert_eq!(enc(&c), r#"{"ex-reseau:reseau":{"etiquette":["a","b"]}}"#);
    }

    #[test]
    fn json_decoder_entree_sans_cle() {
        // exigence: RFC7950-8.1-MUST-7
        let err = erreur(
            dec_corps(r#""interface":[{"mtu":1500}]"#),
            "missing-element",
        );
        match err {
            ErreurDonnees::ClesManquantes { chemin, cles } => {
                assert_eq!(cles, vec!["nom".to_owned()]);
                assert_eq!(
                    chemin.derniere_etape().map(|p| p.nom.as_str()),
                    Some("interface")
                );
            }
            autre => panic!("ClesManquantes attendue, obtenu {autre:?}"),
        }
        // liste à deux clés : seule la clé absente est nommée, dans l'ordre de `key`
        let err = erreur(
            dec_corps(r#""voisin":[{"adresse":"10.0.0.1","poids":3}]"#),
            "missing-element",
        );
        match err {
            ErreurDonnees::ClesManquantes { cles, .. } => {
                assert_eq!(cles, vec!["vrf".to_owned()]);
            }
            autre => panic!("ClesManquantes attendue, obtenu {autre:?}"),
        }
        // les clés peuvent être n'importe où dans l'objet
        let mut attendu = vide();
        set(
            &mut attendu,
            &fils(&ifc("eth0"), "mtu"),
            Valeur::Uint16(1500),
        );
        let lu = dec_corps(r#""interface":[{"mtu":1500,"nom":"eth0"}]"#).unwrap();
        assert_eq!(lu, attendu);
    }

    #[test]
    fn json_conteneur_vide_et_presence() {
        // exigence: BRIEF-TEST-1
        let mut a = vide();
        mk(&mut a, &fils(&reseau(), "secours"));
        assert_eq!(enc(&a), r#"{"ex-reseau:reseau":{"secours":{}}}"#);
        let lu = dec(r#"{"ex-reseau:reseau":{"secours":{}}}"#).unwrap();
        assert_eq!(lu, a);
        assert!(lu.obtenir(&fils(&reseau(), "secours")).is_some());
        // arbre vide : `{}`, aller et retour
        assert_eq!(enc(&vide()), "{}");
        assert_eq!(dec("{}").unwrap(), vide());
        assert_eq!(dec(" \n{ } \n").unwrap(), vide());
        // un objet là où le nœud est une feuille, un tableau là où il n'y a pas de liste
        genre_incompatible(dec_corps(r#""description":{}"#));
        genre_incompatible(dec_corps(r#""secours":[]"#));
        genre_incompatible(dec_corps(r#""secours":"x""#));
    }

    #[test]
    fn json_decoder_anyxml_refuse() {
        // exigence: RFC7951-8-SHOULD-1
        // exigence-na: RFC7951-5.6-MUST-1 anyxml non représentable dans ArbreDonnees
        genre_incompatible(dec_corps(r#""libre-d":{"a":1}"#));
        genre_incompatible(dec_corps(r#""libre-x":{"a":1}"#));
        genre_incompatible(dec_corps(r#""libre-x":"texte""#));
        // le refus ne dépend pas de la place du membre
        genre_incompatible(dec_corps(r#""description":"x","libre-d":{}"#));
        // assertion directe pour le portail (les aides ci-dessus vérifient le genre d'erreur)
        assert!(dec_corps(r#""libre-x":{"a":1}"#).is_err());
    }

    #[test]
    fn json_decoder_membre_en_double() {
        // exigence: RFC7951-8-SHOULD-1
        let err = erreur(
            dec_corps(r#""description":"a","description":"b""#),
            "malformed-message",
        );
        assert_eq!(
            err,
            ErreurDonnees::MembreJsonEnDouble {
                chemin: reseau(),
                nom: "description".to_owned()
            }
        );
        // au premier niveau : chemin racine, nom tel qu'écrit
        let err = erreur(
            dec(r#"{"ex-reseau:reseau":{"mtu":1},"ex-reseau:reseau":{"mtu":2}}"#),
            "malformed-message",
        );
        assert_eq!(
            err,
            ErreurDonnees::MembreJsonEnDouble {
                chemin: CheminDonnees::racine(),
                nom: "ex-reseau:reseau".to_owned()
            }
        );
        // le même nœud sous deux orthographes n'est pas le même nom de membre
        let err = erreur(dec_corps(r#""mtu":1,"ex-reseau:mtu":2"#), "bad-element");
        assert!(
            matches!(err, ErreurDonnees::ElementDuplique { .. }),
            "ElementDuplique attendue, obtenu {err:?}"
        );
        // même valeur deux fois dans une liste de feuilles, même entrée deux fois dans une liste
        let err = erreur(dec_corps(r#""etiquette":["a","a"]"#), "bad-element");
        assert!(matches!(err, ErreurDonnees::ElementDuplique { .. }));
        let err = erreur(
            dec_corps(r#""interface":[{"nom":"eth0"},{"nom":"eth0"}]"#),
            "bad-element",
        );
        assert!(matches!(err, ErreurDonnees::ElementDuplique { .. }));
    }

    #[test]
    fn json_metadonnees_arobase() {
        // exigence: RFC8040-4.8.9-MUST-6
        let mtu = fils(&reseau(), "mtu");
        // feuille marquée
        let lu = dec_avec(
            &corps(&format!(r#""@mtu":{DEFAUT},"mtu":1500"#)),
            &opts_defaut(),
        )
        .unwrap();
        assert!(lu.obtenir(&mtu).unwrap().est_defaut());
        assert_eq!(valeur_de(&lu, &mtu), Some(Valeur::Uint16(1500)));
        // `default: false` : accepté, le nœud n'est pas marqué
        let faux = dec_avec(
            &corps(r#""@mtu":{"ietf-netconf-with-defaults:default":false},"mtu":1500"#),
            &opts_defaut(),
        )
        .unwrap();
        assert!(!faux.obtenir(&mtu).unwrap().est_defaut());
        // le membre « @mtu » peut suivre « mtu »
        let apres = dec_avec(
            &corps(&format!(r#""mtu":1500,"@mtu":{DEFAUT}"#)),
            &opts_defaut(),
        )
        .unwrap();
        assert!(apres.obtenir(&mtu).unwrap().est_defaut());

        // liste de feuilles : tableau parallèle, `null` pour un élément non marqué
        let dns = fils(&fils(&reseau(), "resolveur"), "dns");
        let texte_dns = corps(&format!(
            r#""mtu":9000,"resolveur":{{"@dns":[{DEFAUT},null],"dns":["1.1.1.1","8.8.8.8"]}}"#
        ));
        let lu = dec_avec(&texte_dns, &opts_defaut()).unwrap();
        assert!(
            lu.obtenir(&dns.parent().unwrap().joindre(ev(R, "dns", "1.1.1.1")))
                .unwrap()
                .est_defaut()
        );
        assert!(
            !lu.obtenir(&dns.parent().unwrap().joindre(ev(R, "dns", "8.8.8.8")))
                .unwrap()
                .est_defaut()
        );
        // écrit en mode `report-all-tagged`, le tableau parallèle revient identique
        let marque = mode(ModeDefauts::RapporterToutMarque);
        let reecrit = encoder_json(&lu, &marque);
        assert_eq!(
            reecrit,
            corps(&format!(
                r#""mtu":9000,"resolveur":{{"@dns":[{DEFAUT},null],"dns":["1.1.1.1","8.8.8.8"]}}"#
            ))
        );
        // aucun élément marqué : pas de membre « @dns »
        let aucun = dec_avec(
            &corps(r#""mtu":9000,"resolveur":{"dns":["8.8.8.8"]}"#),
            &opts_defaut(),
        )
        .unwrap();
        assert_eq!(
            encoder_json(&aucun, &marque),
            corps(r#""mtu":9000,"resolveur":{"dns":["8.8.8.8"]}"#)
        );

        // refus
        let invalide = |membres: &str| dec_avec(&corps(membres), &opts_defaut());
        // tableau de longueur différente
        genre_incompatible(invalide(&format!(
            r#""resolveur":{{"@dns":[{DEFAUT}],"dns":["1.1.1.1","9.9.9.9"]}}"#
        )));
        // élément qui n'est ni null ni un objet ; tableau sur une feuille ; objet sur une liste
        genre_incompatible(invalide(r#""resolveur":{"@dns":[1],"dns":["1.1.1.1"]}"#));
        genre_incompatible(invalide(&format!(r#""@mtu":[{DEFAUT}],"mtu":1500"#)));
        genre_incompatible(invalide(&format!(
            r#""resolveur":{{"@dns":{DEFAUT},"dns":["1.1.1.1"]}}"#
        )));
        // « @nom » sans « nom »
        let err = erreur(invalide(&format!(r#""@mtu":{DEFAUT}"#)), "unknown-element");
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        // `default` qui n'est pas un booléen
        valeur_invalide(invalide(
            r#""@mtu":{"ietf-netconf-with-defaults:default":"oui"},"mtu":1500"#,
        ));
        // `default: true` sur une valeur qui n'est pas un défaut effectif
        valeur_invalide(invalide(&format!(r#""@mtu":{DEFAUT},"mtu":9000"#)));

        // sans `metadonnee_defaut`, `default` est une métadonnée inconnue
        let texte = corps(&format!(r#""@mtu":{DEFAUT},"mtu":1500"#));
        let err = erreur(dec(&texte), "unknown-attribute");
        assert!(
            matches!(err, ErreurDonnees::AttributInconnu { .. }),
            "AttributInconnu attendue, obtenu {err:?}"
        );
        if let ErreurDonnees::AttributInconnu { chemin, .. } = err {
            assert_eq!(chemin, mtu);
        }
        let ignore = OptionsDecodageJson {
            inconnus: Inconnus::Ignorer,
            metadonnee_defaut: false,
            ..OptionsDecodageJson::default()
        };
        let (arbre, ignores) = decoder_json_detaille(
            &ctx(),
            texte.as_bytes(),
            &ContexteDecodageJson::Donnees,
            &ignore,
        )
        .unwrap();
        assert!(!arbre.obtenir(&mtu).unwrap().est_defaut());
        assert_eq!(ignores.len(), 1);
        assert!(ignores[0].est_attribut);

        // toute autre métadonnée : rejetée, ou rendue ignorée
        let autre = corps(r#""@mtu":{"autre-module:truc":1},"mtu":1500"#);
        let err = erreur(dec_avec(&autre, &opts_defaut()), "unknown-attribute");
        assert!(matches!(err, ErreurDonnees::AttributInconnu { .. }));
        let (arbre, ignores) = decoder_json_detaille(
            &ctx(),
            autre.as_bytes(),
            &ContexteDecodageJson::Donnees,
            &OptionsDecodageJson {
                inconnus: Inconnus::Ignorer,
                metadonnee_defaut: true,
                ..OptionsDecodageJson::default()
            },
        )
        .unwrap();
        assert_eq!(valeur_de(&arbre, &mtu), Some(Valeur::Uint16(1500)));
        assert_eq!(
            ignores,
            vec![ElementIgnore {
                parent: mtu.clone(),
                espace: "autre-module".to_owned(),
                nom: "truc".to_owned(),
                est_attribut: true,
            }]
        );
        // le membre « @ » (métadonnées de l'objet parent) est une métadonnée inconnue
        let err = erreur(
            dec_avec(&corps(r#""@":{"autre-module:truc":1}"#), &opts_defaut()),
            "unknown-attribute",
        );
        assert!(matches!(err, ErreurDonnees::AttributInconnu { .. }));
    }

    // -------------------------------------------------------------- types (§6)

    #[test]
    fn json_nombres_et_chaines_64_bits() {
        // exigence: BRIEF-TEST-1
        let mut a = vide();
        let r = reseau();
        set(&mut a, &fils(&r, "mtu"), Valeur::Uint16(9000));
        set(&mut a, &fils(&r, "debit"), Valeur::Uint64(9_000_000_000));
        set(&mut a, &fils(&r, "delta"), Valeur::Int64(-9_000_000_000));
        set(
            &mut a,
            &fils(&r, "ratio"),
            Valeur::Decimal64 {
                mantisse: 350,
                chiffres: 2,
            },
        );
        set(&mut a, &fils(&r, "petit"), Valeur::Int8(-5));
        set(&mut a, &fils(&r, "moyen"), Valeur::Int16(-300));
        set(&mut a, &fils(&r, "signe"), Valeur::Int32(-70_000));
        set(&mut a, &fils(&r, "octet"), Valeur::Uint8(200));
        set(&mut a, &fils(&r, "compte"), Valeur::Uint32(4_000_000_000));
        let texte = concat!(
            r#"{"ex-reseau:reseau":{"mtu":9000,"debit":"9000000000","delta":"-9000000000","#,
            r#""ratio":"3.5","petit":-5,"moyen":-300,"signe":-70000,"octet":200,"#,
            r#""compte":4000000000}}"#
        );
        assert_eq!(enc(&a), texte);
        assert_eq!(dec(texte).unwrap(), a);
        // bornes des types
        let bornes = arbre_valeur(&fils(&r, "debit"), Valeur::Uint64(u64::MAX));
        assert_eq!(
            enc(&bornes),
            r#"{"ex-reseau:reseau":{"debit":"18446744073709551615"}}"#
        );
        assert_eq!(dec(&enc(&bornes)).unwrap(), bornes);
        let mini = arbre_valeur(&fils(&r, "delta"), Valeur::Int64(i64::MIN));
        assert_eq!(
            enc(&mini),
            r#"{"ex-reseau:reseau":{"delta":"-9223372036854775808"}}"#
        );
        assert_eq!(dec(&enc(&mini)).unwrap(), mini);
        let petit = dec_corps(r#""petit":-128,"octet":255,"mtu":65535"#).unwrap();
        assert_eq!(
            valeur_de(&petit, &fils(&r, "petit")),
            Some(Valeur::Int8(-128))
        );
        assert_eq!(
            valeur_de(&petit, &fils(&r, "octet")),
            Some(Valeur::Uint8(255))
        );
        assert_eq!(
            valeur_de(&petit, &fils(&r, "mtu")),
            Some(Valeur::Uint16(65535))
        );
    }

    #[test]
    fn json_decoder_int64_en_nombre_refuse() {
        // exigence: RFC7950-8.1-MUST-6
        valeur_invalide(dec_corps(r#""debit":5"#));
        valeur_invalide(dec_corps(r#""delta":-5"#));
        valeur_invalide(dec_corps(r#""ratio":3.5"#));
        // la chaîne est la forme attendue
        let lu = dec_corps(r#""debit":"5","delta":"-5""#).unwrap();
        assert_eq!(
            valeur_de(&lu, &fils(&reseau(), "debit")),
            Some(Valeur::Uint64(5))
        );
        assert_eq!(
            valeur_de(&lu, &fils(&reseau(), "delta")),
            Some(Valeur::Int64(-5))
        );
        // et un entier de 32 bits ou moins, écrit en chaîne, est refusé
        valeur_invalide(dec_corps(r#""mtu":"1500""#));
        valeur_invalide(dec_corps(r#""petit":"5""#));
    }

    #[test]
    fn json_decoder_hors_plage() {
        // exigence: RFC7950-8.1-MUST-6
        valeur_invalide(dec_corps(r#""octet":256"#));
        valeur_invalide(dec_corps(r#""octet":-1"#));
        valeur_invalide(dec_corps(r#""petit":128"#));
        valeur_invalide(dec_corps(r#""petit":-129"#));
        valeur_invalide(dec_corps(r#""mtu":70000"#));
        valeur_invalide(dec_corps(r#""compte":4294967296"#));
        valeur_invalide(dec_corps(r#""debit":"18446744073709551616""#));
        valeur_invalide(dec_corps(r#""delta":"-9223372036854775809""#));
        // un nombre non entier pour un type entier
        valeur_invalide(dec_corps(r#""mtu":1.5"#));
        // booléen, chaîne ou null pour un entier
        valeur_invalide(dec_corps(r#""mtu":true"#));
        valeur_invalide(dec_corps(r#""mtu":null"#));
        // l'erreur désigne la feuille fautive
        let err = dec_corps(r#""octet":256"#).unwrap_err();
        if let ErreurDonnees::ValeurInvalide { chemin, .. } = err {
            assert_eq!(
                chemin.derniere_etape().map(|p| p.nom.as_str()),
                Some("octet")
            );
        } else {
            panic!("ValeurInvalide attendue, obtenu {err:?}");
        }
    }

    #[test]
    fn json_decoder_decimal64_trop_de_chiffres() {
        // exigence: RFC7950-8.1-MUST-6, RFC7950-9.3.2-MUST-1
        let ratio = fils(&reseau(), "ratio");
        valeur_invalide(dec_corps(r#""ratio":"3.567""#));
        valeur_invalide(dec_corps(r#""ratio":"abc""#));
        valeur_invalide(dec_corps(r#""ratio":"""#));
        // des zéros de fin sont acceptés et la forme écrite est canonique
        let lu = dec_corps(r#""ratio":"3.50""#).unwrap();
        assert_eq!(
            valeur_de(&lu, &ratio),
            Some(Valeur::Decimal64 {
                mantisse: 350,
                chiffres: 2
            })
        );
        assert_eq!(enc(&lu), r#"{"ex-reseau:reseau":{"ratio":"3.5"}}"#);
        // au moins un chiffre de chaque côté de la virgule, sans zéro final superflu
        let entier = arbre_valeur(
            &ratio,
            Valeur::Decimal64 {
                mantisse: 300,
                chiffres: 2,
            },
        );
        assert_eq!(enc(&entier), r#"{"ex-reseau:reseau":{"ratio":"3.0"}}"#);
        let petit = arbre_valeur(
            &ratio,
            Valeur::Decimal64 {
                mantisse: 50,
                chiffres: 2,
            },
        );
        assert_eq!(enc(&petit), r#"{"ex-reseau:reseau":{"ratio":"0.5"}}"#);
        let negatif = arbre_valeur(
            &ratio,
            Valeur::Decimal64 {
                mantisse: -5,
                chiffres: 2,
            },
        );
        assert_eq!(enc(&negatif), r#"{"ex-reseau:reseau":{"ratio":"-0.05"}}"#);
        assert_eq!(dec(&enc(&negatif)).unwrap(), negatif);
    }

    #[test]
    fn json_boolean_strict() {
        // exigence: RFC7950-8.1-MUST-6
        let actif = fils(&reseau(), "actif");
        let vrai = dec_corps(r#""actif":true"#).unwrap();
        assert_eq!(valeur_de(&vrai, &actif), Some(Valeur::Booleen(true)));
        assert_eq!(enc(&vrai), r#"{"ex-reseau:reseau":{"actif":true}}"#);
        let faux = dec_corps(r#""actif":false"#).unwrap();
        assert_eq!(valeur_de(&faux, &actif), Some(Valeur::Booleen(false)));
        assert_eq!(enc(&faux), r#"{"ex-reseau:reseau":{"actif":false}}"#);
        valeur_invalide(dec_corps(r#""actif":"true""#));
        valeur_invalide(dec_corps(r#""actif":"false""#));
        valeur_invalide(dec_corps(r#""actif":1"#));
        valeur_invalide(dec_corps(r#""actif":0"#));
        valeur_invalide(dec_corps(r#""actif":null"#));
    }

    #[test]
    fn json_enumeration_nom() {
        // exigence: RFC7950-8.1-MUST-6
        let mode_ch = fils(&reseau(), "mode");
        let lu = dec_corps(r#""mode":"manuel""#).unwrap();
        assert_eq!(
            valeur_de(&lu, &mode_ch),
            Some(Valeur::Enumeration("manuel".to_owned()))
        );
        assert_eq!(enc(&lu), r#"{"ex-reseau:reseau":{"mode":"manuel"}}"#);
        valeur_invalide(dec_corps(r#""mode":"inconnu""#));
        valeur_invalide(dec_corps(r#""mode":1"#));
        valeur_invalide(dec_corps(r#""mode":true"#));
    }

    #[test]
    fn json_bits_noms_separes() {
        // exigence: RFC7950-8.1-MUST-6
        let options = fils(&reseau(), "options");
        let attendu = Valeur::Bits(vec!["rapide".to_owned(), "chiffre".to_owned()]);
        let lu = dec_corps(r#""options":"rapide chiffre""#).unwrap();
        assert_eq!(valeur_de(&lu, &options), Some(attendu.clone()));
        assert_eq!(
            enc(&lu),
            r#"{"ex-reseau:reseau":{"options":"rapide chiffre"}}"#
        );
        // relus triés par position
        let inverse = dec_corps(r#""options":"chiffre rapide""#).unwrap();
        assert_eq!(valeur_de(&inverse, &options), Some(attendu));
        assert_eq!(
            valeur_de(&dec_corps(r#""options":"chiffre""#).unwrap(), &options),
            Some(Valeur::Bits(vec!["chiffre".to_owned()]))
        );
        valeur_invalide(dec_corps(r#""options":"rapide zzz""#));
        valeur_invalide(dec_corps(r#""options":["rapide"]"#));
        valeur_invalide(dec_corps(r#""options":1"#));
    }

    #[test]
    fn json_binary_base64() {
        // exigence: RFC7950-8.1-MUST-6
        let cle = fils(&reseau(), "cle-publique");
        let lu = dec_corps(r#""cle-publique":"AQID""#).unwrap();
        assert_eq!(valeur_de(&lu, &cle), Some(Valeur::Binaire(vec![1, 2, 3])));
        assert_eq!(enc(&lu), r#"{"ex-reseau:reseau":{"cle-publique":"AQID"}}"#);
        let a = arbre_valeur(&cle, Valeur::Binaire(vec![0, 255, 16, 32]));
        assert_eq!(dec(&enc(&a)).unwrap(), a);
        valeur_invalide(dec_corps(r#""cle-publique":"!!!!""#));
        valeur_invalide(dec_corps(r#""cle-publique":"A Q""#));
        valeur_invalide(dec_corps(r#""cle-publique":12"#));
    }

    #[test]
    fn json_empty_tableau_null() {
        // exigence: RFC7950-8.1-MUST-6
        let rafale = fils(&reseau(), "rafale");
        let mut a = vide();
        mk(&mut a, &rafale);
        assert_eq!(enc(&a), r#"{"ex-reseau:reseau":{"rafale":[null]}}"#);
        let lu = dec_corps(r#""rafale":[null]"#).unwrap();
        assert_eq!(lu, a);
        assert_eq!(valeur_de(&lu, &rafale), Some(Valeur::Vide));
        valeur_invalide(dec_corps(r#""rafale":null"#));
        valeur_invalide(dec_corps(r#""rafale":[]"#));
        valeur_invalide(dec_corps(r#""rafale":[null,null]"#));
        valeur_invalide(dec_corps(r#""rafale":true"#));
    }

    #[test]
    fn json_identityref_autre_module_qualifie() {
        // exigence: RFC7951-6.8-MUST-1
        let type_ch = fils(&reseau(), "type");
        let cuivre = arbre_valeur(
            &type_ch,
            Valeur::Identityref(Identite::nouvelle(X, "cuivre")),
        );
        assert_eq!(
            enc(&cuivre),
            r#"{"ex-reseau:reseau":{"type":"ex-extra:cuivre"}}"#
        );
        assert_eq!(dec(&enc(&cuivre)).unwrap(), cuivre);
        // une identité du module de la feuille est aussi écrite qualifiée
        let fibre = arbre_valeur(
            &type_ch,
            Valeur::Identityref(Identite::nouvelle(R, "fibre")),
        );
        assert_eq!(
            enc(&fibre),
            r#"{"ex-reseau:reseau":{"type":"ex-reseau:fibre"}}"#
        );
        // forme simple d'une identité d'un autre module : refusée
        valeur_invalide(dec_corps(r#""type":"cuivre""#));
        // identité inconnue, module inconnu, préfixe de module au lieu du nom
        valeur_invalide(dec_corps(r#""type":"ex-reseau:zzz""#));
        valeur_invalide(dec_corps(r#""type":"nope:fibre""#));
        valeur_invalide(dec_corps(r#""type":"exe:cuivre""#));
        // une identité qui n'est pas dérivée de la base
        valeur_invalide(dec_corps(r#""type":"ex-reseau:media2""#));
        valeur_invalide(dec_corps(r#""type":5"#));
    }

    #[test]
    fn json_identityref_meme_module_accepte() {
        // exigence: RFC7951-6.8-MUST-1
        let type_ch = fils(&reseau(), "type");
        let attendu = arbre_valeur(
            &type_ch,
            Valeur::Identityref(Identite::nouvelle(R, "fibre")),
        );
        let simple = dec_corps(r#""type":"fibre""#).unwrap();
        assert_eq!(simple, attendu);
        let qualifie = dec_corps(r#""type":"ex-reseau:fibre""#).unwrap();
        assert_eq!(qualifie, attendu);
        // réécrit toujours qualifié
        assert_eq!(
            enc(&simple),
            r#"{"ex-reseau:reseau":{"type":"ex-reseau:fibre"}}"#
        );
    }

    #[test]
    fn json_instance_identifier_modules() {
        // exigence: BRIEF-TEST-1
        let cible = fils(&reseau(), "cible");
        // clés dans un prédicat
        let a = arbre_texte(&cible, "/ex-reseau:reseau/interface[nom='eth0']");
        let texte = r#"{"ex-reseau:reseau":{"cible":"/ex-reseau:reseau/interface[nom='eth0']"}}"#;
        assert_eq!(enc(&a), texte);
        assert_eq!(dec(texte).unwrap(), a);
        // pas simple dans le même module, nom de module au changement de module
        let b = arbre_texte(&cible, "/ex-reseau:reseau/interface[nom='eth0']/mtu");
        assert_eq!(
            enc(&b),
            r#"{"ex-reseau:reseau":{"cible":"/ex-reseau:reseau/interface[nom='eth0']/mtu"}}"#
        );
        let c = arbre_texte(&cible, "/ex-reseau:reseau/ex-extra:bande");
        assert_eq!(
            enc(&c),
            r#"{"ex-reseau:reseau":{"cible":"/ex-reseau:reseau/ex-extra:bande"}}"#
        );
        assert_eq!(dec(&enc(&c)).unwrap(), c);
        // le décodeur accepte la forme qualifiée à chaque pas, et la réécrit minimale
        let verbeux = corps(
            r#""cible":"/ex-reseau:reseau/ex-reseau:interface[ex-reseau:nom='eth0']/ex-reseau:mtu""#,
        );
        let lu = dec(&verbeux).unwrap();
        assert_eq!(lu, b);
        assert_eq!(enc(&lu), enc(&b));
        // préfixe de schéma (exr) au lieu du nom de module : refusé
        valeur_invalide(dec_corps(r#""cible":"/exr:reseau/interface[nom='eth0']""#));
        // chemin qui ne désigne rien dans le schéma
        valeur_invalide(dec_corps(r#""cible":"/ex-reseau:reseau/zzz""#));
        valeur_invalide(dec_corps(r#""cible":12"#));
    }

    #[test]
    fn json_union_selon_type_json() {
        // exigence: RFC7951-6.10-MUST-1
        let valeur_ch = fils(&reseau(), "valeur");
        // union `uint8 | string`
        let nombre = dec_corps(r#""valeur":7"#).unwrap();
        assert_eq!(valeur_de(&nombre, &valeur_ch), Some(Valeur::Uint8(7)));
        assert_eq!(enc(&nombre), r#"{"ex-reseau:reseau":{"valeur":7}}"#);
        let texte = dec_corps(r#""valeur":"haut""#).unwrap();
        assert_eq!(valeur_de(&texte, &valeur_ch), Some(chaine("haut")));
        assert_eq!(enc(&texte), r#"{"ex-reseau:reseau":{"valeur":"haut"}}"#);
        // un nombre ne convient pas au membre `string`, un booléen à aucun
        valeur_invalide(dec_corps(r#""valeur":300"#));
        valeur_invalide(dec_corps(r#""valeur":true"#));
        valeur_invalide(dec_corps(r#""valeur":1.5"#));
        valeur_invalide(dec_corps(r#""valeur":null"#));

        // union `string{pattern} | uint8` : le type JSON reçu compte, pas seulement le texte
        let selon = fils(&reseau(), "selon");
        let nombre = dec_corps(r#""selon":7"#).unwrap();
        assert_eq!(valeur_de(&nombre, &selon), Some(Valeur::Uint8(7)));
        assert_eq!(enc(&nombre), r#"{"ex-reseau:reseau":{"selon":7}}"#);
        let texte = dec_corps(r#""selon":"abc""#).unwrap();
        assert_eq!(valeur_de(&texte, &selon), Some(chaine("abc")));
        // la chaîne "7" ne convient ni au motif du membre `string`, ni au membre `uint8`
        // (qui veut un nombre JSON) : refusée
        valeur_invalide(dec_corps(r#""selon":"7""#));
        valeur_invalide(dec_corps(r#""selon":"ABC""#));
        valeur_invalide(dec_corps(r#""selon":256"#));
    }

    #[test]
    fn json_leafref_comme_la_cible() {
        // exigence: BRIEF-TEST-1
        let lien = fils(&reseau(), "lien");
        // `../mtu` est un uint16 : nombre JSON
        let a = arbre_valeur(&lien, Valeur::Uint16(1500));
        assert_eq!(enc(&a), r#"{"ex-reseau:reseau":{"lien":1500}}"#);
        assert_eq!(dec(&enc(&a)).unwrap(), a);
        valeur_invalide(dec_corps(r#""lien":"1500""#));
        valeur_invalide(dec_corps(r#""lien":70000"#));
        // `../description` est une chaîne
        let lien_texte = fils(&reseau(), "lien-texte");
        let b = arbre_valeur(&lien_texte, chaine("coeur"));
        assert_eq!(enc(&b), r#"{"ex-reseau:reseau":{"lien-texte":"coeur"}}"#);
        assert_eq!(dec(&enc(&b)).unwrap(), b);
        valeur_invalide(dec_corps(r#""lien-texte":5"#));
    }

    #[test]
    fn json_chaine_echappements_unicode() {
        // exigence: BRIEF-TEST-1
        let description = fils(&reseau(), "description");
        let valeur = "a\"b\\c\n\t\r/é€😀";
        let a = arbre_valeur(&description, chaine(valeur));
        let texte = enc(&a);
        // seuls `"`, `\` et les caractères de contrôle sont échappés ; le reste est écrit en UTF-8
        assert_eq!(
            texte,
            "{\"ex-reseau:reseau\":{\"description\":\"a\\\"b\\\\c\\n\\t\\r/é€😀\"}}"
        );
        assert_eq!(dec(&texte).unwrap(), a);
        // le décodeur accepte aussi les échappements \u et les paires de substitution
        let echappe = corps(r#""description":"aé😀\/A""#);
        assert_eq!(
            valeur_de(&dec(&echappe).unwrap(), &description),
            Some(chaine("aé😀/A"))
        );
        // chaîne vide
        let vide_ch = arbre_valeur(&description, chaine(""));
        assert_eq!(enc(&vide_ch), r#"{"ex-reseau:reseau":{"description":""}}"#);
        assert_eq!(dec(&enc(&vide_ch)).unwrap(), vide_ch);
        valeur_invalide(dec_corps(r#""description":5"#));
        valeur_invalide(dec_corps(r#""description":true"#));
        valeur_invalide(dec_corps(r#""description":null"#));
    }

    // ----------------------------------------------- contextes et valeurs par défaut

    #[test]
    fn json_contexte_ressource() {
        // exigence: RFC7951-4-MUST-2, RFC8040-4.4.1-MUST-1
        // nœud conteneur
        let cible = ContexteDecodageJson::Ressource(reseau());
        let lu = dec_ctx(r#"{"ex-reseau:reseau":{"description":"x"}}"#, &cible).unwrap();
        assert_eq!(lu, arbre_texte(&fils(&reseau(), "description"), "x"));

        // entrée de liste : l'arbre rendu est complet depuis la racine, ancêtres compris
        let entree = ContexteDecodageJson::Ressource(ifc("eth0"));
        let lu = dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"eth0","mtu":9000}]}"#,
            &entree,
        )
        .unwrap();
        assert_eq!(
            lu,
            arbre_valeur(&fils(&ifc("eth0"), "mtu"), Valeur::Uint16(9000))
        );
        assert!(lu.obtenir(&reseau()).is_some());
        // clés du corps différentes de celles du chemin
        valeur_invalide(dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"eth1","mtu":9000}]}"#,
            &entree,
        ));
        // tableau de liste qui n'a pas exactement un élément
        genre_incompatible(dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"eth0"},{"nom":"eth0"}]}"#,
            &entree,
        ));
        genre_incompatible(dec_ctx(r#"{"ex-reseau:interface":[]}"#, &entree));

        // feuille
        let feuille = ContexteDecodageJson::Ressource(fils(&reseau(), "mtu"));
        let lu = dec_ctx(r#"{"ex-reseau:mtu":9000}"#, &feuille).unwrap();
        assert_eq!(
            lu,
            arbre_valeur(&fils(&reseau(), "mtu"), Valeur::Uint16(9000))
        );
        // entrée de liste de feuilles : la valeur du corps est celle du chemin
        let entree_f = ContexteDecodageJson::Ressource(reseau().joindre(ev(R, "serveur", "a")));
        let lu = dec_ctx(r#"{"ex-reseau:serveur":["a"]}"#, &entree_f).unwrap();
        assert_eq!(
            lu,
            arbre_valeur(&reseau().joindre(ev(R, "serveur", "a")), chaine("a"))
        );
        valeur_invalide(dec_ctx(r#"{"ex-reseau:serveur":["b"]}"#, &entree_f));
        genre_incompatible(dec_ctx(r#"{"ex-reseau:serveur":["a","a"]}"#, &entree_f));

        // un seul membre de premier niveau
        genre_incompatible(dec_ctx(
            r#"{"ex-reseau:reseau":{"description":"x"},"ex-extra:supplement":{"note":"n"}}"#,
            &cible,
        ));
        // mauvais nœud : `unknown-element`
        let err = erreur(
            dec_ctx(r#"{"ex-extra:supplement":{"note":"n"}}"#, &cible),
            "unknown-element",
        );
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        // premier niveau sans préfixe : même règle que pour `Donnees`
        let err = erreur(
            dec_ctx(r#"{"reseau":{"description":"x"}}"#, &cible),
            "unknown-namespace",
        );
        assert_eq!(
            err,
            ErreurDonnees::EspaceDeNomsInconnu {
                espace: String::new()
            }
        );
        // corps vide d'objet : zéro membre
        genre_incompatible(dec_ctx("{}", &cible));
    }

    #[test]
    fn json_contexte_enfant() {
        // exigence: RFC8040-4.4.1-MUST-1, RFC7951-4-MUST-2
        // POST : le chemin est celui du parent, le corps contient un enfant direct
        let parent = ContexteDecodageJson::Enfant(reseau());
        let lu = dec_ctx(r#"{"ex-reseau:interface":[{"nom":"eth0"}]}"#, &parent).unwrap();
        let mut attendu = vide();
        mk(&mut attendu, &ifc("eth0"));
        assert_eq!(lu, attendu);
        let lu = dec_ctx(r#"{"ex-reseau:description":"x"}"#, &parent).unwrap();
        assert_eq!(lu, arbre_texte(&fils(&reseau(), "description"), "x"));
        // enfant d'un autre module (augment)
        let lu = dec_ctx(r#"{"ex-extra:bande":"5g"}"#, &parent).unwrap();
        assert_eq!(lu, arbre_texte(&bande(), "5g"));
        // enfant d'une entrée de liste : l'arbre rendu porte la clé tirée du chemin
        let sous_entree = ContexteDecodageJson::Enfant(ifc("eth0"));
        let lu = dec_ctx(r#"{"ex-reseau:mtu":9000}"#, &sous_entree).unwrap();
        assert_eq!(
            lu,
            arbre_valeur(&fils(&ifc("eth0"), "mtu"), Valeur::Uint16(9000))
        );
        // liste ou liste de feuilles : un tableau d'une seule entrée
        genre_incompatible(dec_ctx(
            r#"{"ex-reseau:interface":[{"nom":"a"},{"nom":"b"}]}"#,
            &parent,
        ));
        genre_incompatible(dec_ctx(r#"{"ex-reseau:interface":[]}"#, &parent));
        genre_incompatible(dec_ctx(r#"{"ex-reseau:etiquette":["a","b"]}"#, &parent));
        // plus d'un membre
        genre_incompatible(dec_ctx(
            r#"{"ex-reseau:description":"x","ex-reseau:actif":true}"#,
            &parent,
        ));
        // le membre n'est pas un enfant direct du parent
        let err = erreur(
            dec_ctx(r#"{"ex-reseau:reseau":{"description":"x"}}"#, &parent),
            "unknown-element",
        );
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        let err = erreur(
            dec_ctx(r#"{"ex-reseau:stats":{"paquets":"1"}}"#, &parent),
            "unknown-element",
        );
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        // les contextes d'opération sont refusés par `decoder_json`
        genre_incompatible(dec_ctx(
            r#"{"ex-reseau:input":{}}"#,
            &ContexteDecodageJson::EntreeOperation(operation_redemarrer()),
        ));
        genre_incompatible(dec_ctx(
            r#"{"ex-reseau:output":{}}"#,
            &ContexteDecodageJson::SortieOperation(operation_redemarrer()),
        ));
    }

    #[test]
    fn json_contexte_entree_sortie_operation() {
        // exigence: RFC8040-3.6.1-MUST-1, RFC8040-3.6.2-MUST-1
        let entree = ContexteDecodageJson::EntreeOperation(operation_redemarrer());
        let lue = dec_op(r#"{"ex-reseau:input":{"delai":5}}"#, &entree).unwrap();
        let attendue = ArbreOperation {
            schema: ctx(),
            operation: operation_redemarrer(),
            sens: SensOperation::Entree,
            noeuds: vec![NoeudOperation::Feuille {
                noeud: id_noeud("/ex-reseau:redemarrer/input/delai"),
                valeur: Valeur::Uint8(5),
            }],
        };
        assert_eq!(lue, attendue);
        assert_eq!(
            encoder_operation_json(&attendue, &compact()).unwrap(),
            r#"{"ex-reseau:input":{"delai":5}}"#
        );
        // une opération sans paramètre
        let sans = dec_op(r#"{"ex-reseau:input":{}}"#, &entree).unwrap();
        assert!(sans.noeuds.is_empty());
        assert_eq!(sans.sens, SensOperation::Entree);
        assert_eq!(
            encoder_operation_json(&sans, &compact()).unwrap(),
            r#"{"ex-reseau:input":{}}"#
        );

        let sortie = ContexteDecodageJson::SortieOperation(operation_redemarrer());
        let lue = dec_op(r#"{"ex-reseau:output":{"etat":"ok"}}"#, &sortie).unwrap();
        let attendue = ArbreOperation {
            schema: ctx(),
            operation: operation_redemarrer(),
            sens: SensOperation::Sortie,
            noeuds: vec![NoeudOperation::Feuille {
                noeud: id_noeud("/ex-reseau:redemarrer/output/etat"),
                valeur: chaine("ok"),
            }],
        };
        assert_eq!(lue, attendue);
        assert_eq!(
            encoder_operation_json(&attendue, &compact()).unwrap(),
            r#"{"ex-reseau:output":{"etat":"ok"}}"#
        );
        // entrée et sortie ne sont pas interchangeables
        assert_ne!(
            dec_op(r#"{"ex-reseau:input":{}}"#, &entree).unwrap(),
            ArbreOperation {
                sens: SensOperation::Sortie,
                ..dec_op(r#"{"ex-reseau:input":{}}"#, &entree).unwrap()
            }
        );

        // valeur fausse, membre inconnu
        valeur_invalide(dec_op(r#"{"ex-reseau:input":{"delai":300}}"#, &entree));
        let err = erreur(
            dec_op(r#"{"ex-reseau:input":{"zzz":1}}"#, &entree),
            "unknown-element",
        );
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        // corps vide : ce n'est pas du JSON
        let err = erreur(dec_op("", &entree), "malformed-message");
        assert!(matches!(err, ErreurDonnees::JsonMalForme { .. }));
        // les contextes de données sont refusés par `decoder_operation_json`
        for contexte in [
            ContexteDecodageJson::Donnees,
            ContexteDecodageJson::Ressource(reseau()),
            ContexteDecodageJson::Enfant(reseau()),
        ] {
            genre_incompatible(dec_op(r#"{"ex-reseau:input":{}}"#, &contexte));
        }
    }

    #[test]
    fn json_report_all_tagged_default() {
        // exigence: RFC8040-4.8.9-MUST-6, RFC8040-4.8.9-MUST-7, RFC6243-4.1-MUST-3
        let mtu = fils(&reseau(), "mtu");
        let mut a = vide();
        txt(&mut a, &fils(&reseau(), "description"), "x");
        a.definir_defaut(&mtu, Valeur::Uint16(1500)).unwrap();
        let marque = mode(ModeDefauts::RapporterToutMarque);
        let attendu =
            format!(r#"{{"ex-reseau:reseau":{{"description":"x","@mtu":{DEFAUT},"mtu":1500}}}}"#);
        assert_eq!(encoder_json(&a, &marque), attendu);
        // le nom de module de la métadonnée est celui du module « with-defaults »
        let v: serde_json::Value = serde_json::from_str(&attendu).unwrap();
        assert_eq!(
            v["ex-reseau:reseau"]["@mtu"]["ietf-netconf-with-defaults:default"],
            serde_json::Value::Bool(true)
        );
        // relu avec l'option, le nœud est de nouveau marqué
        let lu = dec_avec(&attendu, &opts_defaut()).unwrap();
        assert_eq!(lu, a);
        assert!(lu.obtenir(&mtu).unwrap().est_defaut());
        assert_eq!(encoder_json(&lu, &marque), attendu);
        // une valeur posée par un client, même égale au défaut, n'est jamais marquée
        let mut client = vide();
        txt(&mut client, &fils(&reseau(), "description"), "x");
        set(&mut client, &mtu, Valeur::Uint16(1500));
        assert_eq!(
            encoder_json(&client, &marque),
            r#"{"ex-reseau:reseau":{"description":"x","mtu":1500}}"#
        );
        // les autres modes n'écrivent jamais de métadonnée
        for m in [
            ModeDefauts::RapporterTout,
            ModeDefauts::Reduire,
            ModeDefauts::Explicite,
        ] {
            assert!(!encoder_json(&a, &mode(m)).contains('@'));
        }
        // entrée de liste : la marque est écrite dans l'objet de l'entrée, avant la feuille
        let mut b = vide();
        mk(&mut b, &ifc("eth0"));
        b.definir_defaut(&fils(&ifc("eth0"), "mtu"), Valeur::Uint16(1500))
            .unwrap();
        set(&mut b, &mtu, Valeur::Uint16(9000));
        assert_eq!(
            encoder_json(&b, &marque),
            format!(
                r#"{{"ex-reseau:reseau":{{"mtu":9000,"interface":[{{"nom":"eth0","@mtu":{DEFAUT},"mtu":1500}}]}}}}"#
            )
        );
    }

    #[test]
    fn json_modes_trim_explicit_report_all() {
        // exigence: RFC6243-3.1-MUST-1, RFC6243-3.2-MUST-1, RFC6243-3.3-MUST-1
        let mtu = fils(&reseau(), "mtu");
        let description = fils(&reseau(), "description");
        // A : mtu absent ; B : mtu posé par un client à sa valeur par défaut ;
        // C : mtu posé par le serveur (marqué) ; D : mtu posé à autre chose que le défaut
        let mut a = vide();
        txt(&mut a, &description, "x");
        let mut b = a.clone();
        set(&mut b, &mtu, Valeur::Uint16(1500));
        let mut c = a.clone();
        c.definir_defaut(&mtu, Valeur::Uint16(1500)).unwrap();
        let mut d = a.clone();
        set(&mut d, &mtu, Valeur::Uint16(9000));

        let sans = r#"{"ex-reseau:reseau":{"description":"x"}}"#;
        let avec_defaut = r#"{"ex-reseau:reseau":{"description":"x","mtu":1500}}"#;
        let avec_9000 = r#"{"ex-reseau:reseau":{"description":"x","mtu":9000}}"#;
        let tout = mode(ModeDefauts::RapporterTout);
        let reduit = mode(ModeDefauts::Reduire);
        let explicite = mode(ModeDefauts::Explicite);

        // report-all : tous les nœuds, défauts compris (même celui que personne n'a écrit)
        assert_eq!(encoder_json(&a, &tout), avec_defaut);
        assert_eq!(encoder_json(&b, &tout), avec_defaut);
        assert_eq!(encoder_json(&c, &tout), avec_defaut);
        assert_eq!(encoder_json(&d, &tout), avec_9000);
        // trim : aucun nœud égal à son défaut
        assert_eq!(encoder_json(&a, &reduit), sans);
        assert_eq!(encoder_json(&b, &reduit), sans);
        assert_eq!(encoder_json(&c, &reduit), sans);
        assert_eq!(encoder_json(&d, &reduit), avec_9000);
        // explicit : ce qu'un client a écrit, même égal au défaut ; pas ce que le serveur a posé
        assert_eq!(encoder_json(&a, &explicite), sans);
        assert_eq!(encoder_json(&b, &explicite), avec_defaut);
        assert_eq!(encoder_json(&c, &explicite), sans);
        assert_eq!(encoder_json(&d, &explicite), avec_9000);
        // le mode par défaut des options est `explicit`
        assert_eq!(
            OptionsEncodageJson::default().mode_defauts,
            ModeDefauts::Explicite
        );
        assert_eq!(enc(&c), sans);
        // un conteneur sans `presence` devenu vide disparaît
        let seul = arbre_valeur(&mtu, Valeur::Uint16(1500));
        assert_eq!(encoder_json(&seul, &reduit), "{}");
    }

    #[test]
    fn json_operation_entree_sortie_aller_retour() {
        // exigence: RFC8040-3.6.1-MUST-1, RFC8040-3.6.2-MUST-1
        let entree = ContexteDecodageJson::EntreeOperation(operation_tester());
        let texte = concat!(
            r#"{"ex-reseau:input":{"delai":5,"cible":[{"id":"a","poids":3},{"id":"b"}],"#,
            r#""tag":["x","y"]}}"#
        );
        let lue = dec_op(texte, &entree).unwrap();
        assert_eq!(lue.operation, operation_tester());
        assert_eq!(lue.sens, SensOperation::Entree);
        assert_eq!(lue.noeuds.len(), 5);
        assert_eq!(
            lue.noeuds[0],
            NoeudOperation::Feuille {
                noeud: id_noeud("/ex-reseau:reseau/interface/tester/input/delai"),
                valeur: Valeur::Uint8(5),
            }
        );
        let id_cible = id_noeud("/ex-reseau:reseau/interface/tester/input/cible");
        let id_id = id_noeud("/ex-reseau:reseau/interface/tester/input/cible/id");
        let id_poids = id_noeud("/ex-reseau:reseau/interface/tester/input/cible/poids");
        match &lue.noeuds[1] {
            NoeudOperation::Liste {
                noeud,
                cles,
                enfants,
            } => {
                assert_eq!(*noeud, id_cible);
                assert_eq!(cles, &vec![(id_id, chaine("a"))]);
                assert!(enfants.contains(&NoeudOperation::Feuille {
                    noeud: id_poids,
                    valeur: Valeur::Uint8(3),
                }));
            }
            autre => panic!("Liste attendue, obtenu {autre:?}"),
        }
        match &lue.noeuds[2] {
            NoeudOperation::Liste { noeud, cles, .. } => {
                assert_eq!(*noeud, id_cible);
                assert_eq!(cles, &vec![(id_id, chaine("b"))]);
            }
            autre => panic!("Liste attendue, obtenu {autre:?}"),
        }
        let id_tag = id_noeud("/ex-reseau:reseau/interface/tester/input/tag");
        assert_eq!(
            lue.noeuds[3],
            NoeudOperation::FeuilleListe {
                noeud: id_tag,
                valeur: chaine("x"),
            }
        );
        assert_eq!(
            lue.noeuds[4],
            NoeudOperation::FeuilleListe {
                noeud: id_tag,
                valeur: chaine("y"),
            }
        );
        // réencodé à l'identique
        assert_eq!(encoder_operation_json(&lue, &compact()).unwrap(), texte);
        // et indenté, le texte se relit en la même opération
        let indent = encoder_operation_json(&lue, &indente()).unwrap();
        assert_eq!(dec_op(&indent, &entree).unwrap(), lue);

        // sortie avec un conteneur
        let sortie = ContexteDecodageJson::SortieOperation(operation_tester());
        let texte_sortie = r#"{"ex-reseau:output":{"resultat":{"code":0,"message":"ok"}}}"#;
        let lue = dec_op(texte_sortie, &sortie).unwrap();
        assert_eq!(
            lue.noeuds,
            vec![NoeudOperation::Conteneur {
                noeud: id_noeud("/ex-reseau:reseau/interface/tester/output/resultat"),
                enfants: vec![
                    NoeudOperation::Feuille {
                        noeud: id_noeud("/ex-reseau:reseau/interface/tester/output/resultat/code"),
                        valeur: Valeur::Uint8(0),
                    },
                    NoeudOperation::Feuille {
                        noeud: id_noeud(
                            "/ex-reseau:reseau/interface/tester/output/resultat/message"
                        ),
                        valeur: chaine("ok"),
                    },
                ],
            }]
        );
        assert_eq!(lue.sens, SensOperation::Sortie);
        assert_eq!(
            encoder_operation_json(&lue, &compact()).unwrap(),
            texte_sortie
        );

        // membre inconnu dans `input`, clé manquante, valeur fausse
        let err = erreur(
            dec_op(r#"{"ex-reseau:input":{"zzz":1}}"#, &entree),
            "unknown-element",
        );
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        let err = erreur(
            dec_op(r#"{"ex-reseau:input":{"cible":[{"poids":1}]}}"#, &entree),
            "missing-element",
        );
        assert!(matches!(err, ErreurDonnees::ClesManquantes { .. }));
        valeur_invalide(dec_op(r#"{"ex-reseau:input":{"delai":"5"}}"#, &entree));
    }

    // ----------------------------------------------------- limites et entrées hostiles

    #[test]
    fn json_profondeur_excessive() {
        // exigence: BRIEF-TEST-7
        // 10 000 niveaux construits en mémoire, sous un membre inconnu que `Ignorer` saute :
        // seule la limite de profondeur peut refuser ce document, et sans débordement de pile
        let profond = 10_000;
        let texte = format!(
            r#"{{"ex-reseau:reseau":{{"inconnu":{}{}}}}}"#,
            "[".repeat(profond),
            "]".repeat(profond)
        );
        let err = decoder_json(
            &ctx(),
            texte.as_bytes(),
            &ContexteDecodageJson::Donnees,
            &opts_ignorer(),
        )
        .unwrap_err();
        assert_eq!(err, ErreurDonnees::ProfondeurExcessive { limite: 256 });
        assert_eq!(err.etiquette_netconf(), "malformed-message");
        // avec `Rejeter`, le document est refusé par une erreur typée, jamais par un plantage
        let err = decoder_json(
            &ctx(),
            texte.as_bytes(),
            &ContexteDecodageJson::Donnees,
            &opts(),
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                ErreurDonnees::ProfondeurExcessive { .. } | ErreurDonnees::CheminInconnu { .. }
            ),
            "erreur typée attendue, obtenu {err:?}"
        );
        // la profondeur compte les objets et les tableaux ; la valeur de premier niveau est au niveau 1
        let texte = corps(r#""interface":[{"nom":"a"}]"#);
        let au_niveau_4 = OptionsDecodageJson {
            profondeur_max: 4,
            ..OptionsDecodageJson::default()
        };
        assert!(dec_avec(&texte, &au_niveau_4).is_ok());
        let au_niveau_3 = OptionsDecodageJson {
            profondeur_max: 3,
            ..OptionsDecodageJson::default()
        };
        let err = dec_avec(&texte, &au_niveau_3).unwrap_err();
        assert_eq!(err, ErreurDonnees::ProfondeurExcessive { limite: 3 });
        let au_niveau_1 = OptionsDecodageJson {
            profondeur_max: 1,
            ..OptionsDecodageJson::default()
        };
        assert!(dec_avec("{}", &au_niveau_1).is_ok());
        assert_eq!(
            dec_avec(&corps(r#""description":"x""#), &au_niveau_1).unwrap_err(),
            ErreurDonnees::ProfondeurExcessive { limite: 1 }
        );
    }

    #[test]
    fn json_taille_excessive() {
        // exigence: BRIEF-TEST-7
        let petit = OptionsDecodageJson {
            taille_max: 10,
            ..OptionsDecodageJson::default()
        };
        let texte = corps(r#""description":"x""#);
        let err = erreur(dec_avec(&texte, &petit), "too-big");
        assert_eq!(err, ErreurDonnees::TailleExcessive { limite: 10 });
        // la taille est comparée avant toute lecture : un texte non JSON trop long est « trop gros »
        let err = erreur(dec_avec(&"x".repeat(1000), &petit), "too-big");
        assert_eq!(err, ErreurDonnees::TailleExcessive { limite: 10 });
        // exactement à la limite : accepté
        let juste = OptionsDecodageJson {
            taille_max: 2,
            ..OptionsDecodageJson::default()
        };
        assert_eq!(dec_avec("{}", &juste).unwrap(), vide());
        let err = erreur(dec_avec("{ }", &juste), "too-big");
        assert_eq!(err, ErreurDonnees::TailleExcessive { limite: 2 });
        // limite par défaut : 16 Mio
        assert_eq!(OptionsDecodageJson::default().taille_max, 16 * 1024 * 1024);
        let mut enorme = vec![b' '; 16 * 1024 * 1024 + 1];
        enorme[0] = b'{';
        let r = decoder_json(&ctx(), &enorme, &ContexteDecodageJson::Donnees, &opts());
        assert_eq!(
            erreur(r, "too-big"),
            ErreurDonnees::TailleExcessive {
                limite: 16 * 1024 * 1024
            }
        );
    }

    #[test]
    fn json_texte_malforme() {
        // exigence: BRIEF-TEST-7
        let malformes: [&str; 17] = [
            // tronqué
            r#"{"ex-reseau:reseau":{"description":"a""#,
            r#"{"ex-reseau:reseau":"#,
            "{",
            // virgule finale
            r#"{"ex-reseau:reseau":{"description":"a",}}"#,
            r#"{"ex-reseau:reseau":{"etiquette":["a",]}}"#,
            // commentaires
            "// c\n{}",
            "{} // c",
            "/* c */ {}",
            // texte vide ou blancs seuls
            "",
            "   \n ",
            // le premier niveau doit être un objet
            "[]",
            r#""x""#,
            "42",
            "null",
            // deux valeurs, ou du texte après la valeur
            "{}{}",
            "{} x",
            // apostrophes et littéraux non JSON
            "{'a':1}",
        ];
        for texte in malformes {
            let err = dec(texte).unwrap_err();
            assert!(
                matches!(err, ErreurDonnees::JsonMalForme { .. }),
                "JsonMalForme attendue pour {texte:?}, obtenu {err:?}"
            );
            assert_eq!(err.etiquette_netconf(), "malformed-message");
        }
        assert!(matches!(
            dec(r#"{"ex-reseau:reseau":{"mtu":NaN}}"#).unwrap_err(),
            ErreurDonnees::JsonMalForme { .. }
        ));
        // ligne et colonne : à partir de 1
        let err = dec("{\n  \"ex-reseau:reseau\": x\n}").unwrap_err();
        match err {
            ErreurDonnees::JsonMalForme {
                ligne,
                colonne,
                raison,
            } => {
                assert_eq!(ligne, 2);
                assert!(colonne >= 1);
                assert!(!raison.is_empty());
            }
            autre => panic!("JsonMalForme attendue, obtenu {autre:?}"),
        }
        match dec("{\"a\" 1}").unwrap_err() {
            ErreurDonnees::JsonMalForme { ligne, colonne, .. } => {
                assert_eq!(ligne, 1);
                assert!(colonne >= 1);
            }
            autre => panic!("JsonMalForme attendue, obtenu {autre:?}"),
        }
        // des blancs autour d'un document valide sont permis
        assert_eq!(dec("\n\t {} \r\n").unwrap(), vide());
    }

    #[test]
    fn json_nombre_geant() {
        // exigence: BRIEF-TEST-7
        valeur_invalide(dec_corps(r#""mtu":1e999999"#));
        valeur_invalide(dec_corps(r#""mtu":-1e999999"#));
        valeur_invalide(dec_corps(r#""petit":1e5"#));
        valeur_invalide(dec_corps(r#""compte":99999999999999999999999999999"#));
        valeur_invalide(dec_corps(r#""signe":-99999999999999999999999999999"#));
        valeur_invalide(dec_corps(&format!(r#""moyen":{}"#, "9".repeat(5000))));
        // hors du type même quand le nombre tient en 64 bits
        valeur_invalide(dec_corps(r#""octet":18446744073709551615"#));
        // un nombre pour une feuille qui n'en veut pas
        valeur_invalide(dec_corps(r#""description":1e999999"#));
        valeur_invalide(dec_corps(r#""actif":1e999999"#));
        // assertion directe pour le portail (les aides ci-dessus vérifient le genre d'erreur)
        assert!(dec_corps(r#""mtu":1e999999"#).is_err());
    }

    // ------------------------------------------------ erreurs de lecture et JSON-RPC

    #[test]
    fn json_erreurs_de_lecture_typees() {
        // exigence: NSO-NB-JSONRPC-02
        // une erreur d'analyse est `JsonMalForme` (que JSON-RPC range dans -32700)
        for texte in ["", "{", "[]", "{\"a\":}"] {
            let err = dec(texte).unwrap_err();
            assert!(
                matches!(err, ErreurDonnees::JsonMalForme { .. }),
                "JsonMalForme attendue pour {texte:?}, obtenu {err:?}"
            );
        }
        assert!(matches!(
            decoder_json(
                &ctx(),
                &[0xc3, 0x28],
                &ContexteDecodageJson::Donnees,
                &opts()
            )
            .unwrap_err(),
            ErreurDonnees::JsonMalForme { .. }
        ));
        // une donnée bien formée mais fausse n'est pas `JsonMalForme` (paramètres invalides, -32602)
        let fausses = [
            dec_corps(r#""mtu":"x""#),
            dec_corps(r#""inconnu":1"#),
            dec(r#"{"reseau":{}}"#),
            dec_corps(r#""interface":[{"mtu":1}]"#),
        ];
        for r in fausses {
            let err = r.unwrap_err();
            assert!(
                !matches!(err, ErreurDonnees::JsonMalForme { .. }),
                "{err:?} ne doit pas être JsonMalForme"
            );
        }
        // les opérations aussi
        let entree = ContexteDecodageJson::EntreeOperation(operation_redemarrer());
        assert!(matches!(
            dec_op("{", &entree).unwrap_err(),
            ErreurDonnees::JsonMalForme { .. }
        ));
    }

    // --------------------------------------------- enveloppe, cible, flux, portée

    #[test]
    fn json_enveloppe_data() {
        // exigence: RFC7951-4-MUST-2
        let a = arbre_texte(&fils(&reseau(), "description"), "x");
        let avec = OptionsEncodageJson {
            enveloppe: Some(EnveloppeJson::Data),
            ..OptionsEncodageJson::default()
        };
        let enveloppe = r#"{"ietf-restconf:data":{"ex-reseau:reseau":{"description":"x"}}}"#;
        assert_eq!(encoder_json(&a, &avec), enveloppe);
        assert_eq!(encoder_json(&vide(), &avec), r#"{"ietf-restconf:data":{}}"#);
        // `Donnees` accepte le document nu et le document enveloppé
        assert_eq!(dec(enveloppe).unwrap(), a);
        assert_eq!(dec(&enc(&a)).unwrap(), a);
        assert_eq!(dec(r#"{"ietf-restconf:data":{}}"#).unwrap(), vide());
        // indenté
        let indente_env = OptionsEncodageJson {
            indentation: Some(2),
            enveloppe: Some(EnveloppeJson::Data),
            ..OptionsEncodageJson::default()
        };
        assert_eq!(
            encoder_json(&a, &indente_env),
            r#"{
  "ietf-restconf:data": {
    "ex-reseau:reseau": {
      "description": "x"
    }
  }
}"#
        );
        // l'enveloppe ne doit pas être mêlée à d'autres membres
        let err = dec(r#"{"ietf-restconf:data":{},"ex-reseau:reseau":{"mtu":1}}"#).unwrap_err();
        assert_eq!(err.etiquette_netconf(), "bad-element");
    }

    #[test]
    fn json_encoder_cible() {
        // exigence: RFC7951-4-MUST-2
        let mut a = vide();
        txt(&mut a, &fils(&reseau(), "description"), "x");
        set(&mut a, &fils(&ifc("eth0"), "mtu"), Valeur::Uint16(9000));
        mk(&mut a, &ifc("eth1"));
        set(
            &mut a,
            &reseau().joindre(ev(R, "serveur", "s1")),
            chaine("s1"),
        );
        txt(&mut a, &bande(), "5g");
        txt(&mut a, &fils(&fils(&ifc("eth0"), "stats"), "paquets"), "12");

        // un seul membre de premier niveau, qualifié, le nœud désigné
        let avec_enveloppe = OptionsEncodageJson {
            enveloppe: Some(EnveloppeJson::Data),
            portee: Portee::Tout,
            ..OptionsEncodageJson::default()
        };
        assert_eq!(
            encoder_json_cible(&a, &reseau().joindre(e(R, "description")), &compact()).unwrap(),
            r#"{"ex-reseau:description":"x"}"#
        );
        assert_eq!(
            encoder_json_cible(&a, &ifc("eth0"), &compact()).unwrap(),
            r#"{"ex-reseau:interface":[{"nom":"eth0","mtu":9000}]}"#
        );
        assert_eq!(
            encoder_json_cible(&a, &reseau().joindre(ev(R, "serveur", "s1")), &compact()).unwrap(),
            r#"{"ex-reseau:serveur":["s1"]}"#
        );
        assert_eq!(
            encoder_json_cible(&a, &bande(), &compact()).unwrap(),
            r#"{"ex-extra:bande":"5g"}"#
        );
        // jamais d'enveloppe, même demandée
        assert_eq!(
            encoder_json_cible(&a, &ifc("eth1"), &avec_enveloppe).unwrap(),
            r#"{"ex-reseau:interface":[{"nom":"eth1"}]}"#
        );
        // chemin absent de l'arbre
        let err = encoder_json_cible(&a, &ifc("eth9"), &compact()).unwrap_err();
        assert_eq!(err.etiquette_netconf(), "unknown-element");
        assert!(matches!(err, ErreurDonnees::CheminInconnu { .. }));
        // nœud `config false` avec `Portee::Config`
        let stats = fils(&ifc("eth0"), "stats");
        let err = encoder_json_cible(&a, &stats, &compact()).unwrap_err();
        assert_eq!(err.etiquette_netconf(), "bad-element");
        assert!(matches!(err, ErreurDonnees::NoeudNonConfig { .. }));
        let tout = OptionsEncodageJson {
            portee: Portee::Tout,
            ..OptionsEncodageJson::default()
        };
        assert_eq!(
            encoder_json_cible(&a, &stats, &tout).unwrap(),
            r#"{"ex-reseau:stats":{"paquets":"12"}}"#
        );
    }

    #[test]
    fn json_encoder_vers_identique() {
        // exigence: BRIEF-TEST-1
        let mut a = vide();
        txt(&mut a, &fils(&reseau(), "description"), "é\n");
        set(&mut a, &fils(&ifc("eth0"), "mtu"), Valeur::Uint16(9000));
        txt(&mut a, &bande(), "5g");
        let variantes = [
            compact(),
            indente(),
            OptionsEncodageJson {
                indentation: Some(4),
                enveloppe: Some(EnveloppeJson::Data),
                ..OptionsEncodageJson::default()
            },
            mode(ModeDefauts::RapporterTout),
        ];
        for options in variantes {
            let mut sortie: Vec<u8> = Vec::new();
            encoder_json_vers(&a, &options, &mut sortie).unwrap();
            assert_eq!(
                String::from_utf8(sortie).unwrap(),
                encoder_json(&a, &options)
            );
        }
        // indentation de 4 espaces par niveau, sans `\n` final
        let quatre = OptionsEncodageJson {
            indentation: Some(4),
            ..OptionsEncodageJson::default()
        };
        let texte = encoder_json(&arbre_texte(&fils(&reseau(), "description"), "x"), &quatre);
        assert_eq!(
            texte,
            "{\n    \"ex-reseau:reseau\": {\n        \"description\": \"x\"\n    }\n}"
        );
        assert!(!texte.ends_with('\n'));
        // une erreur d'écriture est rendue telle quelle
        struct Casse;
        impl std::io::Write for Casse {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("sortie fermée"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(encoder_json_vers(&a, &compact(), &mut Casse).is_err());
    }

    #[test]
    fn json_portee_config_false() {
        // exigence: BRIEF-TEST-1
        let paquets = fils(&fils(&ifc("eth0"), "stats"), "paquets");
        let texte = corps(r#""interface":[{"nom":"eth0","stats":{"paquets":"12"}}]"#);
        // `Portee::Config` (défaut) : un nœud d'état est refusé
        let err = erreur(dec(&texte), "bad-element");
        assert!(matches!(err, ErreurDonnees::NoeudNonConfig { .. }));
        // `Portee::Tout` : accepté, et écrit seulement avec la même portée
        let lu = dec_avec(&texte, &opts_tout()).unwrap();
        assert_eq!(valeur_de(&lu, &paquets), Some(Valeur::Uint64(12)));
        let tout = OptionsEncodageJson {
            portee: Portee::Tout,
            ..OptionsEncodageJson::default()
        };
        assert_eq!(encoder_json(&lu, &tout), texte);
        assert_eq!(
            enc(&lu),
            r#"{"ex-reseau:reseau":{"interface":[{"nom":"eth0"}]}}"#
        );
        // aller-retour avec la portée qui le garantit
        assert_eq!(
            dec_avec(&encoder_json(&lu, &tout), &opts_tout()).unwrap(),
            lu
        );
    }
}
