//! Tests d'acceptation verrouillés (WP119T) : découverte et téléchargement des modèles YANG d'un
//! équipement (`/yang-library`, `/modules-state`, `/netconf-state/schemas`, `<hello>`,
//! `get-schema`) et cache local hors du dépôt.
//!
//! Écrits contre `contrats/nos-connect/connect.md` (§2.4) et le simulateur `nos-testkit`, joint
//! par SSH. Seuls les modules écrits ici (chaînes) sont servis : aucun modèle constructeur.
//!
//! Deux cas dépassent le simulateur : une YANG library RFC 8525 complète (avec `datastore`,
//! fonctionnalités et déviations ; le simulateur n'en met ni l'un ni l'autre) et une réponse
//! `get-schema` sans `<data>`. Ils parlent à un pair scripté minimal sur un flux mémoire
//! (fin de message, `base:1.0`), qui envoie exactement les octets écrits dans le test.
//!
//! Choix de lecture : le contrat ne dit pas que l'erreur d'un module inconnu nomme le module
//! (le simulateur ne le met pas dans sa `<rpc-error>`) ; le test exige donc `invalid-value`
//! seulement.

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::erreurs::{ErreurConnexion, EtiquetteRpc};
    use nos_connect::netconf_client::{
        CAP_BASE_1_0, CAP_MONITORING, ClientNetconf, Connecteur, ConnecteurNetconf, ESPACE_NETCONF,
    };
    use nos_connect::netconf_transport::{
        Authentification, CibleSsh, DelaisTransport, Secret, TransportNetconf, VerificationHote,
    };
    use nos_connect::schemas::{
        CacheSchemas, SchemaDistant, lire_bibliotheque, lister_schemas, telecharger_schema,
    };
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur,
        Sens, Simulateur,
    };
    use nos_testkit::sim_store::NoeudXml;
    use nos_yang::bibliotheque::{Conformite, FormatBibliotheque, JeuDeModules, SourceModules};
    use nos_yang::contexte::FormatSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    const NS_NC: &str = ESPACE_NETCONF;
    const FIN: &[u8] = b"]]>]]>";

    // ------------------------------------------------------------------ aides

    fn aleatoire() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    /// Module YANG minimal valide, avec un texte qui contient `<` et `&` (échappés en XML).
    fn module_yang(nom: &str, ns: &str, revision: &str, liens: &str) -> String {
        format!(
            "module {nom} {{\n  yang-version 1.1;\n  namespace \"{ns}\";\n  prefix p;\n{liens}  description \"a < b & c\";\n  revision {revision};\n}}\n"
        )
    }

    fn module_sim(nom: &str, ns: &str, revision: &str, liens: &str) -> ModuleYang {
        ModuleYang {
            nom: nom.to_owned(),
            revision: revision.to_owned(),
            espace_noms: ns.to_owned(),
            texte: module_yang(nom, ns, revision, liens),
        }
    }

    struct Banc {
        sim: PoigneeSimulateur,
        utilisateur: String,
        mot_de_passe: String,
    }

    impl Banc {
        async fn demarrer(modules: Vec<ModuleYang>, caps: Vec<String>) -> Banc {
            let utilisateur = format!("u{}", aleatoire());
            let mot_de_passe = format!("p{}{}", aleatoire(), aleatoire());
            let mut config = ConfigSimulateur::nouvelle(
                "sim-wp119-schemas",
                AuthentificationSim::MotDePasse {
                    utilisateur: utilisateur.clone(),
                    mot_de_passe: mot_de_passe.clone(),
                },
            );
            config.modules = modules;
            config.capacites_supplementaires = caps;
            let sim = Simulateur::demarrer(config).await.expect("simulateur");
            Banc {
                sim,
                utilisateur,
                mot_de_passe,
            }
        }

        async fn ouvrir(&self) -> ClientNetconf {
            let mut cible = CibleSsh::nouvelle(
                "127.0.0.1",
                &self.utilisateur,
                Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
                VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
            );
            cible.port = self.sim.adresse().port();
            let connecteur = ConnecteurNetconf::nouveau().avec_delais(DelaisTransport {
                connexion: Duration::from_secs(10),
                reponse: Duration::from_secs(10),
            });
            match connecteur.ouvrir(&cible, None).await {
                Ok(c) => c,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }
    }

    fn rpcs_recus(sim: &PoigneeSimulateur) -> Vec<NoeudXml> {
        sim.journal()
            .into_iter()
            .filter(|m| m.sens == Sens::Recu)
            .filter_map(|m| NoeudXml::analyser(&m.xml).ok())
            .filter(|n| n.nom == "rpc")
            .collect()
    }

    /// `(identifiant, version)` de chaque `get-schema` reçu par le simulateur.
    fn get_schema_recus(sim: &PoigneeSimulateur) -> Vec<(String, Option<String>)> {
        let ns = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
        rpcs_recus(sim)
            .iter()
            .filter_map(|r| r.enfants.first())
            .filter(|o| o.nom == "get-schema")
            .map(|o| {
                let texte = |nom: &str| o.enfant(Some(ns), nom).and_then(|n| n.texte.clone());
                (texte("identifier").unwrap_or_default(), texte("version"))
            })
            .collect()
    }

    fn erreur<T>(resultat: Result<T, ErreurConnexion>) -> ErreurConnexion {
        match resultat {
            Err(e) => e,
            Ok(_) => panic!("une erreur était attendue"),
        }
    }

    fn jeu(capacites: &[&str]) -> JeuDeModules {
        let caps: Vec<String> = capacites.iter().map(|c| (*c).to_owned()).collect();
        JeuDeModules::depuis_capacites(&caps).expect("jeu de modules du <hello>")
    }

    struct Dossier(PathBuf);

    impl Dossier {
        fn nouveau() -> Dossier {
            Dossier(std::env::temp_dir().join(format!("wp119t-cache-{}", aleatoire())))
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn fichiers(dossier: &Path) -> Vec<String> {
        let mut noms: Vec<String> = std::fs::read_dir(dossier)
            .map(|it| {
                it.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        noms.sort();
        noms
    }

    // ------------------------------------------------------------------ pair scripté

    async fn lire_message(flux: &mut DuplexStream, tampon: &mut Vec<u8>) -> Option<String> {
        loop {
            if let Some(p) = tampon.windows(FIN.len()).position(|w| w == FIN) {
                let m = String::from_utf8_lossy(&tampon[..p]).into_owned();
                tampon.drain(..p + FIN.len());
                return Some(m);
            }
            let mut bloc = [0_u8; 4096];
            match tokio::time::timeout(Duration::from_secs(10), flux.read(&mut bloc)).await {
                Ok(Ok(n)) if n > 0 => tampon.extend_from_slice(&bloc[..n]),
                _ => return None,
            }
        }
    }

    async fn ecrire(flux: &mut DuplexStream, message: &str) -> bool {
        let mut octets = message.as_bytes().to_vec();
        octets.extend_from_slice(FIN);
        flux.write_all(&octets).await.is_ok()
    }

    /// Pair qui répond `corps` (contenu du `<rpc-reply>`) à tout `<rpc>` qui contient `motif`
    /// et `<ok/>` aux autres ; rend le client ouvert.
    async fn ouvrir_pair(capacites: &[&str], regles: Vec<(&'static str, String)>) -> ClientNetconf {
        let (client, mut serveur) = tokio::io::duplex(1 << 20);
        let caps: String = capacites
            .iter()
            .map(|c| format!("<capability>{c}</capability>"))
            .collect();
        let hello = format!(
            "<hello xmlns=\"{NS_NC}\"><capabilities>{caps}</capabilities><session-id>9</session-id></hello>"
        );
        tokio::spawn(async move {
            let mut tampon = Vec::new();
            if !ecrire(&mut serveur, &hello).await {
                return;
            }
            while let Some(m) = lire_message(&mut serveur, &mut tampon).await {
                if !m.contains("<rpc") {
                    continue;
                }
                let id = m
                    .find("message-id=\"")
                    .and_then(|d| {
                        let d = d + 12;
                        m[d..].find('"').map(|f| m[d..d + f].to_owned())
                    })
                    .unwrap_or_default();
                let corps = regles
                    .iter()
                    .find(|(motif, _)| m.contains(motif))
                    .map_or_else(|| "<ok/>".to_owned(), |(_, c)| c.clone());
                let reponse =
                    format!("<rpc-reply xmlns=\"{NS_NC}\" message-id=\"{id}\">{corps}</rpc-reply>");
                if !ecrire(&mut serveur, &reponse).await || m.contains("<close-session") {
                    return;
                }
            }
        });
        let delais = DelaisTransport {
            connexion: Duration::from_secs(5),
            reponse: Duration::from_secs(5),
        };
        let transport = TransportNetconf::sur_flux(client, delais).avec_nom("pair-schemas");
        match ClientNetconf::ouvrir(transport, &[CAP_BASE_1_0.to_owned()]).await {
            Ok(c) => c,
            Err(e) => panic!("ouverture du pair impossible : {e}"),
        }
    }

    // ================================================================== listes de modules

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_liste_yang_library() {
        let bibliotheque = concat!(
            "<data><yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">",
            "<module-set><name>complet</name>",
            "<module><name>ex-conf</name><revision>2024-01-10</revision>",
            "<namespace>urn:example:conf</namespace>",
            "<feature>vlan</feature><feature>ipv6</feature>",
            "<deviation>ex-conf-dev</deviation></module>",
            "<module><name>ex-conf-dev</name><revision>2024-02-02</revision>",
            "<namespace>urn:example:conf-dev</namespace></module>",
            "<import-only-module><name>ex-types</name><revision>2023-05-05</revision>",
            "<namespace>urn:example:types</namespace></import-only-module></module-set>",
            "<schema><name>complet</name><module-set>complet</module-set></schema>",
            "<datastore><name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:running</name>",
            "<schema>complet</schema></datastore>",
            "<content-id>contenu-1</content-id></yang-library></data>"
        );
        let mut session = ouvrir_pair(
            &[
                CAP_BASE_1_0,
                "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id=contenu-1",
            ],
            vec![("yang-library", bibliotheque.to_owned())],
        )
        .await;
        let jeu = lire_bibliotheque(&mut session)
            .await
            .expect("lecture de la YANG library");
        let entrees = jeu.entrees();
        assert_eq!(entrees.len(), 3);
        let conf = entrees
            .iter()
            .find(|e| e.nom == "ex-conf")
            .expect("ex-conf");
        assert_eq!(conf.revision.as_deref(), Some("2024-01-10"));
        assert_eq!(conf.espace_de_noms.as_deref(), Some("urn:example:conf"));
        assert_eq!(conf.conformite, Conformite::Implemente);
        assert_eq!(
            conf.fonctionnalites,
            vec!["ipv6".to_owned(), "vlan".to_owned()]
        );
        assert_eq!(conf.deviations, vec!["ex-conf-dev".to_owned()]);
        let types = entrees
            .iter()
            .find(|e| e.nom == "ex-types")
            .expect("ex-types");
        assert_eq!(types.conformite, Conformite::ImportSeulement);
        assert_eq!(jeu.identifiant_contenu(), Some("contenu-1"));
        assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc8525));
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn schemas_liste_modules_state() {
        let banc = Banc::demarrer(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                module_sim("ex-types", "urn:example:types", "2023-05-05", ""),
            ],
            vec![
                "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=ms-1"
                    .to_owned(),
            ],
        )
        .await;
        let mut session = banc.ouvrir().await;
        let jeu = lire_bibliotheque(&mut session)
            .await
            .expect("lecture de modules-state");
        let entrees = jeu.entrees();
        // Contrat nos-connect §2.4 : modules-state est complété par les modules annoncés dans le
        // <hello> ; le simulateur y annonce ietf-netconf-monitoring (RFC 6022) dès qu'il sert des
        // modules. Trois entrées exactement, connues par leur nom.
        let mut noms: Vec<&str> = entrees.iter().map(|e| e.nom.as_str()).collect();
        noms.sort_unstable();
        assert_eq!(noms, vec!["ex-conf", "ex-types", "ietf-netconf-monitoring"]);
        let conf = entrees
            .iter()
            .find(|e| e.nom == "ex-conf")
            .expect("ex-conf");
        assert_eq!(conf.revision.as_deref(), Some("2024-01-10"));
        assert_eq!(conf.espace_de_noms.as_deref(), Some("urn:example:conf"));
        assert_eq!(conf.conformite, Conformite::Implemente);
        let types = entrees
            .iter()
            .find(|e| e.nom == "ex-types")
            .expect("ex-types");
        assert_eq!(types.revision.as_deref(), Some("2023-05-05"));
        assert_eq!(jeu.format_source(), Some(FormatBibliotheque::Rfc7895));
        let texte: String = rpcs_recus(&banc.sim)
            .iter()
            .map(NoeudXml::serialiser)
            .collect();
        assert!(texte.contains("modules-state"), "{texte}");
        assert!(!texte.contains("<yang-library"), "{texte}");
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[tokio::test]
    async fn schemas_liste_netconf_state() {
        let banc = Banc::demarrer(
            vec![
                module_sim("ex-types", "urn:example:types", "2023-05-05", ""),
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                module_sim("ex-conf", "urn:example:conf", "2023-03-03", ""),
            ],
            Vec::new(),
        )
        .await;
        let mut session = banc.ouvrir().await;
        assert!(session.capacites().monitoring);
        let liste = lister_schemas(&mut session).await.expect("lister_schemas");
        let attendu = |nom: &str, ns: &str, version: &str| SchemaDistant {
            identifiant: nom.to_owned(),
            version: Some(version.to_owned()),
            format: "yang".to_owned(),
            espace_de_noms: ns.to_owned(),
            emplacements: vec!["NETCONF".to_owned()],
        };
        assert_eq!(
            liste,
            vec![
                attendu("ex-conf", "urn:example:conf", "2023-03-03"),
                attendu("ex-conf", "urn:example:conf", "2024-01-10"),
                attendu("ex-types", "urn:example:types", "2023-05-05"),
            ]
        );
        assert!(liste.iter().all(SchemaDistant::est_yang));
    }

    // exigence: NSO-DEVICE-SCHEMAS-03
    #[tokio::test]
    async fn schemas_liste_hello_1_0() {
        let banc = Banc::demarrer(
            Vec::new(),
            vec![
                "urn:example:conf?module=ex-conf&revision=2024-01-10&features=vlan,ipv6".to_owned(),
            ],
        )
        .await;
        let mut session = banc.ouvrir().await;
        let jeu = lire_bibliotheque(&mut session)
            .await
            .expect("repli sur le <hello>");
        let entrees = jeu.entrees();
        assert_eq!(entrees.len(), 1);
        assert_eq!(entrees[0].nom, "ex-conf");
        assert_eq!(entrees[0].revision.as_deref(), Some("2024-01-10"));
        assert_eq!(
            entrees[0].espace_de_noms.as_deref(),
            Some("urn:example:conf")
        );
        assert_eq!(entrees[0].conformite, Conformite::Implemente);
        assert_eq!(
            entrees[0].fonctionnalites,
            vec!["ipv6".to_owned(), "vlan".to_owned()]
        );
        assert_eq!(jeu.identifiant_contenu(), None);
        assert_eq!(jeu.format_source(), None);
    }

    // ================================================================== get-schema

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_get_schema_texte() {
        let module = module_sim("ex-conf", "urn:example:conf", "2024-01-10", "");
        let banc = Banc::demarrer(vec![module.clone()], Vec::new()).await;
        let mut session = banc.ouvrir().await;
        let texte = telecharger_schema(&mut session, "ex-conf", Some("2024-01-10"))
            .await
            .expect("get-schema");
        assert_eq!(texte, module.texte);
        assert_eq!(
            get_schema_recus(&banc.sim),
            vec![("ex-conf".to_owned(), Some("2024-01-10".to_owned()))]
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_get_schema_inconnu() {
        let banc = Banc::demarrer(
            vec![module_sim("ex-conf", "urn:example:conf", "2024-01-10", "")],
            Vec::new(),
        )
        .await;
        let mut session = banc.ouvrir().await;
        let e = erreur(telecharger_schema(&mut session, "ex-inconnu", None).await);
        match e.cause() {
            ErreurConnexion::Rpc { erreurs, .. } => {
                assert_eq!(erreurs.len(), 1, "{e}");
                assert_eq!(erreurs[0].etiquette, EtiquetteRpc::InvalidValue);
            }
            autre => panic!("Rpc attendu, reçu {autre:?}"),
        }
        assert!(session.est_utilisable());
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_get_schema_sans_monitoring() {
        let banc = Banc::demarrer(Vec::new(), Vec::new()).await;
        let mut session = banc.ouvrir().await;
        assert!(!session.capacites().annonce(CAP_MONITORING));
        let e = erreur(telecharger_schema(&mut session, "ex-conf", None).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::CapaciteAbsente { capacite }
                    if capacite.contains("ietf-netconf-monitoring")
            ),
            "{e}"
        );
        assert!(rpcs_recus(&banc.sim).is_empty(), "rien d'envoyé");
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_dependances_import_include() {
        let b = module_sim("ex-b", "urn:example:b", "2023-05-05", "");
        let c = ModuleYang {
            nom: "ex-c".to_owned(),
            revision: "2023-06-06".to_owned(),
            espace_noms: "urn:example:a".to_owned(),
            texte: concat!(
                "submodule ex-c {\n  yang-version 1.1;\n  belongs-to ex-a { prefix a; }\n",
                "  import ex-b { prefix b; revision-date 2023-05-05; }\n  revision 2023-06-06;\n}\n"
            )
            .to_owned(),
        };
        let a = module_sim(
            "ex-a",
            "urn:example:a",
            "2024-01-10",
            "  import ex-b { prefix b; revision-date 2023-05-05; }\n  include ex-c { revision-date 2023-06-06; }\n",
        );
        let banc = Banc::demarrer(vec![a.clone(), b.clone(), c.clone()], Vec::new()).await;
        let mut session = banc.ouvrir().await;
        let dossier = Dossier::nouveau();
        let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache");
        let demande = jeu(&["urn:example:a?module=ex-a&revision=2024-01-10"]);
        let ecrits = cache
            .remplir(&mut session, &demande)
            .await
            .expect("remplir");
        assert_eq!(ecrits, 3);
        let mut recus = get_schema_recus(&banc.sim);
        recus.sort();
        assert_eq!(
            recus,
            vec![
                ("ex-a".to_owned(), Some("2024-01-10".to_owned())),
                ("ex-b".to_owned(), Some("2023-05-05".to_owned())),
                ("ex-c".to_owned(), Some("2023-06-06".to_owned())),
            ],
            "A, B et C, une seule fois chacun"
        );
        assert_eq!(
            fichiers(cache.repertoire()),
            vec![
                "ex-a@2024-01-10.yang".to_owned(),
                "ex-b@2023-05-05.yang".to_owned(),
                "ex-c@2023-06-06.yang".to_owned(),
            ]
        );
        let lu = cache
            .texte_module("ex-b", Some("2023-05-05"))
            .expect("lecture du cache");
        assert!(matches!(lu, Some((ref t, FormatSource::Yang)) if *t == b.texte));
    }

    // ================================================================== cache

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_cache_reutilise() {
        let banc = Banc::demarrer(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                module_sim("ex-types", "urn:example:types", "2023-05-05", ""),
            ],
            Vec::new(),
        )
        .await;
        let mut session = banc.ouvrir().await;
        let dossier = Dossier::nouveau();
        let demande = jeu(&[
            "urn:example:conf?module=ex-conf&revision=2024-01-10",
            "urn:example:types?module=ex-types&revision=2023-05-05",
        ]);
        let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache");
        let premier = cache
            .remplir(&mut session, &demande)
            .await
            .expect("1er remplir");
        assert_eq!(premier, 2);
        let avant = get_schema_recus(&banc.sim).len();
        assert_eq!(avant, 2);
        let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache rouvert");
        let second = cache
            .remplir(&mut session, &demande)
            .await
            .expect("2e remplir");
        assert_eq!(second, 0, "rien à écrire la seconde fois");
        assert_eq!(
            get_schema_recus(&banc.sim).len(),
            avant,
            "aucun get-schema de plus"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_cache_revision_differente() {
        let dossier = Dossier::nouveau();
        let types = module_sim("ex-types", "urn:example:types", "2023-05-05", "");
        let ancien = Banc::demarrer(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                types.clone(),
            ],
            Vec::new(),
        )
        .await;
        let mut session = ancien.ouvrir().await;
        let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache");
        let demande = jeu(&[
            "urn:example:conf?module=ex-conf&revision=2024-01-10",
            "urn:example:types?module=ex-types&revision=2023-05-05",
        ]);
        cache
            .remplir(&mut session, &demande)
            .await
            .expect("1er remplir");

        let nouveau = Banc::demarrer(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2025-02-02", ""),
                types,
            ],
            Vec::new(),
        )
        .await;
        let mut session = nouveau.ouvrir().await;
        let demande = jeu(&[
            "urn:example:conf?module=ex-conf&revision=2025-02-02",
            "urn:example:types?module=ex-types&revision=2023-05-05",
        ]);
        let ecrits = cache
            .remplir(&mut session, &demande)
            .await
            .expect("2e remplir");
        assert_eq!(ecrits, 1);
        assert_eq!(
            get_schema_recus(&nouveau.sim),
            vec![("ex-conf".to_owned(), Some("2025-02-02".to_owned()))]
        );
        assert_eq!(
            fichiers(cache.repertoire()),
            vec![
                "ex-conf@2024-01-10.yang".to_owned(),
                "ex-conf@2025-02-02.yang".to_owned(),
                "ex-types@2023-05-05.yang".to_owned(),
            ],
            "l'ancienne révision reste dans le cache"
        );
    }

    // exigence: BRIEF-JUR-5
    #[tokio::test]
    async fn schemas_cache_hors_depot() {
        // Faux dépôt hermétique : un dossier temporaire avec `.git/` et `crates/`.
        let depot = Dossier::nouveau();
        std::fs::create_dir_all(depot.0.join(".git")).expect("faux .git");
        std::fs::create_dir_all(depot.0.join("crates")).expect("faux crates");
        let x = depot.0.join("crates").join("x");
        let cache = x.join("modeles").join("pe1");
        let e = erreur(CacheSchemas::nouveau(cache));
        assert!(
            matches!(&e, ErreurConnexion::CacheDansLeDepot { chemin } if chemin.starts_with(&x)),
            "{e}"
        );
        assert!(
            !x.exists(),
            "aucun fichier ni dossier ne doit être créé dans le dépôt"
        );

        // Contrôle inverse : hors de tout dépôt, le même type de chemin est accepté.
        let libre = Dossier::nouveau();
        let accepte = CacheSchemas::nouveau(libre.0.join("modeles").join("pe1"));
        assert!(accepte.is_ok(), "un cache hors dépôt doit être accepté");
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_module_texte_invalide() {
        let mut session = ouvrir_pair(
            &[
                CAP_BASE_1_0,
                "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring",
            ],
            vec![("<get-schema", "<ok/>".to_owned())],
        )
        .await;
        let dossier = Dossier::nouveau();
        let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache");
        let demande = jeu(&["urn:example:conf?module=ex-conf&revision=2024-01-10"]);
        let e = erreur(cache.remplir(&mut session, &demande).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::XmlInvalide { .. }),
            "{e}"
        );
        assert!(
            fichiers(cache.repertoire()).is_empty(),
            "rien d'écrit dans le cache"
        );
        let direct = erreur(telecharger_schema(&mut session, "ex-conf", None).await);
        assert!(
            matches!(direct.cause(), ErreurConnexion::XmlInvalide { .. }),
            "{direct}"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_module_texte_non_yang() {
        let mut session = ouvrir_pair(
            &[CAP_BASE_1_0, "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"],
            vec![(
                "<get-schema",
                "<data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">ceci n'est pas du YANG</data>"
                    .to_owned(),
            )],
        )
        .await;
        let dossier = Dossier::nouveau();
        let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache");
        let demande = jeu(&["urn:example:conf?module=ex-conf&revision=2024-01-10"]);
        let e = erreur(cache.remplir(&mut session, &demande).await);
        assert!(matches!(e.cause(), ErreurConnexion::Schema(_)), "{e}");
        assert!(
            fichiers(cache.repertoire()).is_empty(),
            "rien d'écrit dans le cache"
        );
    }
}
