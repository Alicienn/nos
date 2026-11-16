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

    use nos_connect::errors::{ConnectionError, RpcLabel};
    use nos_connect::netconf_client::{
        CAP_BASE_1_0, CAP_MONITORING, ClientNetconf, Connector, NetconfConnector, NETCONF_SPACE,
    };
    use nos_connect::netconf_transport::{
        Authentication, SshTarget, TransportTimeouts, Secret, TransportNetconf, HostVerification,
    };
    use nos_connect::schemas::{
        CacheSchemas, RemoteSchema, read_library, list_schemas, download_schema,
    };
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, ConfigSimulator, ModuleYang, SimulatorHandle,
        Direction, Simulator,
    };
    use nos_testkit::sim_store::NodeXml;
    use nos_yang::library::{Conformance, LibraryFormat, ModuleSet, SourceModules};
    use nos_yang::context::FormatSource;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    const NS_NC: &str = NETCONF_SPACE;
    const END: &[u8] = b"]]>]]>";

    // ------------------------------------------------------------------ aides

    fn random() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    /// Module YANG minimal valide, avec un texte qui contient `<` et `&` (échappés en XML).
    fn module_yang(name: &str, ns: &str, revision: &str, links: &str) -> String {
        format!(
            "module {name} {{\n  yang-version 1.1;\n  namespace \"{ns}\";\n  prefix p;\n{links}  description \"a < b & c\";\n  revision {revision};\n}}\n"
        )
    }

    fn module_sim(name: &str, ns: &str, revision: &str, links: &str) -> ModuleYang {
        ModuleYang {
            name: name.to_owned(),
            revision: revision.to_owned(),
            namespace_names: ns.to_owned(),
            text: module_yang(name, ns, revision, links),
        }
    }

    struct Bench {
        sim: SimulatorHandle,
        user: String,
        password: String,
    }

    impl Bench {
        async fn start(modules: Vec<ModuleYang>, caps: Vec<String>) -> Bench {
            let user = format!("u{}", random());
            let password = format!("p{}{}", random(), random());
            let mut config = ConfigSimulator::new_value(
                "sim-wp119-schemas",
                AuthentificationSim::Password {
                    user: user.clone(),
                    password: password.clone(),
                },
            );
            config.modules = modules;
            config.capabilities_additional = caps;
            let sim = Simulator::start(config).await.expect("simulateur");
            Bench {
                sim,
                user,
                password,
            }
        }

        async fn open(&self) -> ClientNetconf {
            let mut target = SshTarget::new_value(
                "127.0.0.1",
                &self.user,
                Authentication::Password(Secret::new(self.password.clone())),
                HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
            );
            target.port = self.sim.address().port();
            let connector = NetconfConnector::new().with_timeouts(TransportTimeouts {
                connection: Duration::from_secs(10),
                response: Duration::from_secs(10),
            });
            match connector.open(&target, None).await {
                Ok(c) => c,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }
    }

    fn rpcs_received(sim: &SimulatorHandle) -> Vec<NodeXml> {
        sim.log()
            .into_iter()
            .filter(|m| m.direction == Direction::Received)
            .filter_map(|m| NodeXml::parse(&m.xml).ok())
            .filter(|n| n.name == "rpc")
            .collect()
    }

    /// `(identifier, version)` de chaque `get-schema` reçu par le simulateur.
    fn get_schema_received(sim: &SimulatorHandle) -> Vec<(String, Option<String>)> {
        let ns = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
        rpcs_received(sim)
            .iter()
            .filter_map(|r| r.children.first())
            .filter(|o| o.name == "get-schema")
            .map(|o| {
                let text = |name: &str| o.child(Some(ns), name).and_then(|n| n.text.clone());
                (text("identifier").unwrap_or_default(), text("version"))
            })
            .collect()
    }

    fn error<T>(outcome: Result<T, ConnectionError>) -> ConnectionError {
        match outcome {
            Err(e) => e,
            Ok(_) => panic!("une erreur était attendue"),
        }
    }

    fn set(capabilities: &[&str]) -> ModuleSet {
        let caps: Vec<String> = capabilities.iter().map(|c| (*c).to_owned()).collect();
        ModuleSet::from_capabilities(&caps).expect("jeu de modules du <hello>")
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            Folder(std::env::temp_dir().join(format!("wp119t-cache-{}", random())))
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn files(folder: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(folder)
            .map(|it| {
                it.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    }

    // ------------------------------------------------------------------ pair scripté

    async fn read_message(flow: &mut DuplexStream, buffer: &mut Vec<u8>) -> Option<String> {
        loop {
            if let Some(p) = buffer.windows(END.len()).position(|w| w == END) {
                let m = String::from_utf8_lossy(&buffer[..p]).into_owned();
                buffer.drain(..p + END.len());
                return Some(m);
            }
            let mut block = [0_u8; 4096];
            match tokio::time::timeout(Duration::from_secs(10), flow.read(&mut block)).await {
                Ok(Ok(n)) if n > 0 => buffer.extend_from_slice(&block[..n]),
                _ => return None,
            }
        }
    }

    async fn write(flow: &mut DuplexStream, message: &str) -> bool {
        let mut bytes = message.as_bytes().to_vec();
        bytes.extend_from_slice(END);
        flow.write_all(&bytes).await.is_ok()
    }

    /// Pair qui répond `body` (contenu du `<rpc-reply>`) à tout `<rpc>` qui contient `pattern`
    /// et `<ok/>` aux autres ; rend le client ouvert.
    async fn open_pair(capabilities: &[&str], rules: Vec<(&'static str, String)>) -> ClientNetconf {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let caps: String = capabilities
            .iter()
            .map(|c| format!("<capability>{c}</capability>"))
            .collect();
        let hello = format!(
            "<hello xmlns=\"{NS_NC}\"><capabilities>{caps}</capabilities><session-id>9</session-id></hello>"
        );
        tokio::spawn(async move {
            let mut buffer = Vec::new();
            if !write(&mut server, &hello).await {
                return;
            }
            while let Some(m) = read_message(&mut server, &mut buffer).await {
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
                let body = rules
                    .iter()
                    .find(|(pattern, _)| m.contains(pattern))
                    .map_or_else(|| "<ok/>".to_owned(), |(_, c)| c.clone());
                let response =
                    format!("<rpc-reply xmlns=\"{NS_NC}\" message-id=\"{id}\">{body}</rpc-reply>");
                if !write(&mut server, &response).await || m.contains("<close-session") {
                    return;
                }
            }
        });
        let timeouts = TransportTimeouts {
            connection: Duration::from_secs(5),
            response: Duration::from_secs(5),
        };
        let transport = TransportNetconf::on_flow(client, timeouts).with_name("pair-schemas");
        match ClientNetconf::open(transport, &[CAP_BASE_1_0.to_owned()]).await {
            Ok(c) => c,
            Err(e) => panic!("ouverture du pair impossible : {e}"),
        }
    }

    // ================================================================== listes de modules

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_list_yang_library() {
        let library = concat!(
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
        let mut session = open_pair(
            &[
                CAP_BASE_1_0,
                "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04&content-id=contenu-1",
            ],
            vec![("yang-library", library.to_owned())],
        )
        .await;
        let set = read_library(&mut session)
            .await
            .expect("lecture de la YANG library");
        let entries = set.entries();
        assert_eq!(entries.len(), 3);
        let conf = entries
            .iter()
            .find(|e| e.name == "ex-conf")
            .expect("ex-conf");
        assert_eq!(conf.revision.as_deref(), Some("2024-01-10"));
        assert_eq!(conf.namespace.as_deref(), Some("urn:example:conf"));
        assert_eq!(conf.conformance, Conformance::Implemented);
        assert_eq!(
            conf.features,
            vec!["ipv6".to_owned(), "vlan".to_owned()]
        );
        assert_eq!(conf.deviations, vec!["ex-conf-dev".to_owned()]);
        let types = entries
            .iter()
            .find(|e| e.name == "ex-types")
            .expect("ex-types");
        assert_eq!(types.conformance, Conformance::ImportOnly);
        assert_eq!(set.identifier_content(), Some("contenu-1"));
        assert_eq!(set.format_source(), Some(LibraryFormat::Rfc8525));
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn schemas_list_modules_state() {
        let bench = Bench::start(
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
        let mut session = bench.open().await;
        let set = read_library(&mut session)
            .await
            .expect("lecture de modules-state");
        let entries = set.entries();
        // Contrat nos-connect §2.4 : modules-state est complété par les modules annoncés dans le
        // <hello> ; le simulateur y annonce ietf-netconf-monitoring (RFC 6022) dès qu'il sert des
        // modules. Trois entrées exactement, connues par leur nom.
        let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["ex-conf", "ex-types", "ietf-netconf-monitoring"]);
        let conf = entries
            .iter()
            .find(|e| e.name == "ex-conf")
            .expect("ex-conf");
        assert_eq!(conf.revision.as_deref(), Some("2024-01-10"));
        assert_eq!(conf.namespace.as_deref(), Some("urn:example:conf"));
        assert_eq!(conf.conformance, Conformance::Implemented);
        let types = entries
            .iter()
            .find(|e| e.name == "ex-types")
            .expect("ex-types");
        assert_eq!(types.revision.as_deref(), Some("2023-05-05"));
        assert_eq!(set.format_source(), Some(LibraryFormat::Rfc7895));
        let text: String = rpcs_received(&bench.sim)
            .iter()
            .map(NodeXml::serialize)
            .collect();
        assert!(text.contains("modules-state"), "{text}");
        assert!(!text.contains("<yang-library"), "{text}");
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[tokio::test]
    async fn schemas_list_netconf_state() {
        let bench = Bench::start(
            vec![
                module_sim("ex-types", "urn:example:types", "2023-05-05", ""),
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                module_sim("ex-conf", "urn:example:conf", "2023-03-03", ""),
            ],
            Vec::new(),
        )
        .await;
        let mut session = bench.open().await;
        assert!(session.capabilities().monitoring);
        let list = list_schemas(&mut session).await.expect("list_schemas");
        let expected = |name: &str, ns: &str, version: &str| RemoteSchema {
            identifier: name.to_owned(),
            version: Some(version.to_owned()),
            format: "yang".to_owned(),
            namespace: ns.to_owned(),
            locations: vec!["NETCONF".to_owned()],
        };
        assert_eq!(
            list,
            vec![
                expected("ex-conf", "urn:example:conf", "2023-03-03"),
                expected("ex-conf", "urn:example:conf", "2024-01-10"),
                expected("ex-types", "urn:example:types", "2023-05-05"),
            ]
        );
        assert!(list.iter().all(RemoteSchema::is_yang));
    }

    // exigence: NSO-DEVICE-SCHEMAS-03
    #[tokio::test]
    async fn schemas_list_hello_1_0() {
        let bench = Bench::start(
            Vec::new(),
            vec![
                "urn:example:conf?module=ex-conf&revision=2024-01-10&features=vlan,ipv6".to_owned(),
            ],
        )
        .await;
        let mut session = bench.open().await;
        let set = read_library(&mut session)
            .await
            .expect("repli sur le <hello>");
        let entries = set.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ex-conf");
        assert_eq!(entries[0].revision.as_deref(), Some("2024-01-10"));
        assert_eq!(
            entries[0].namespace.as_deref(),
            Some("urn:example:conf")
        );
        assert_eq!(entries[0].conformance, Conformance::Implemented);
        assert_eq!(
            entries[0].features,
            vec!["ipv6".to_owned(), "vlan".to_owned()]
        );
        assert_eq!(set.identifier_content(), None);
        assert_eq!(set.format_source(), None);
    }

    // ================================================================== get-schema

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_get_schema_text() {
        let module = module_sim("ex-conf", "urn:example:conf", "2024-01-10", "");
        let bench = Bench::start(vec![module.clone()], Vec::new()).await;
        let mut session = bench.open().await;
        let text = download_schema(&mut session, "ex-conf", Some("2024-01-10"))
            .await
            .expect("get-schema");
        assert_eq!(text, module.text);
        assert_eq!(
            get_schema_received(&bench.sim),
            vec![("ex-conf".to_owned(), Some("2024-01-10".to_owned()))]
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_get_schema_unknown() {
        let bench = Bench::start(
            vec![module_sim("ex-conf", "urn:example:conf", "2024-01-10", "")],
            Vec::new(),
        )
        .await;
        let mut session = bench.open().await;
        let e = error(download_schema(&mut session, "ex-inconnu", None).await);
        match e.cause() {
            ConnectionError::Rpc { errors, .. } => {
                assert_eq!(errors.len(), 1, "{e}");
                assert_eq!(errors[0].label, RpcLabel::InvalidValue);
            }
            other => panic!("Rpc attendu, reçu {other:?}"),
        }
        assert!(session.is_usable());
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_get_schema_without_monitoring() {
        let bench = Bench::start(Vec::new(), Vec::new()).await;
        let mut session = bench.open().await;
        assert!(!session.capabilities().announcement(CAP_MONITORING));
        let e = error(download_schema(&mut session, "ex-conf", None).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::AbsentCapability { capability }
                    if capability.contains("ietf-netconf-monitoring")
            ),
            "{e}"
        );
        assert!(rpcs_received(&bench.sim).is_empty(), "rien d'envoyé");
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_dependencies_import_include() {
        let b = module_sim("ex-b", "urn:example:b", "2023-05-05", "");
        let c = ModuleYang {
            name: "ex-c".to_owned(),
            revision: "2023-06-06".to_owned(),
            namespace_names: "urn:example:a".to_owned(),
            text: concat!(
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
        let bench = Bench::start(vec![a.clone(), b.clone(), c.clone()], Vec::new()).await;
        let mut session = bench.open().await;
        let folder = Folder::new();
        let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache");
        let request = set(&["urn:example:a?module=ex-a&revision=2024-01-10"]);
        let writes_done = cache
            .fill(&mut session, &request)
            .await
            .expect("remplir");
        assert_eq!(writes_done, 3);
        let mut received_list = get_schema_received(&bench.sim);
        received_list.sort();
        assert_eq!(
            received_list,
            vec![
                ("ex-a".to_owned(), Some("2024-01-10".to_owned())),
                ("ex-b".to_owned(), Some("2023-05-05".to_owned())),
                ("ex-c".to_owned(), Some("2023-06-06".to_owned())),
            ],
            "A, B et C, une seule fois chacun"
        );
        assert_eq!(
            files(cache.directory()),
            vec![
                "ex-a@2024-01-10.yang".to_owned(),
                "ex-b@2023-05-05.yang".to_owned(),
                "ex-c@2023-06-06.yang".to_owned(),
            ]
        );
        let lu = cache
            .module_text("ex-b", Some("2023-05-05"))
            .expect("lecture du cache");
        assert!(matches!(lu, Some((ref t, FormatSource::Yang)) if *t == b.text));
    }

    // ================================================================== cache

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_cache_reused() {
        let bench = Bench::start(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                module_sim("ex-types", "urn:example:types", "2023-05-05", ""),
            ],
            Vec::new(),
        )
        .await;
        let mut session = bench.open().await;
        let folder = Folder::new();
        let request = set(&[
            "urn:example:conf?module=ex-conf&revision=2024-01-10",
            "urn:example:types?module=ex-types&revision=2023-05-05",
        ]);
        let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache");
        let first = cache
            .fill(&mut session, &request)
            .await
            .expect("1er remplir");
        assert_eq!(first, 2);
        let prior = get_schema_received(&bench.sim).len();
        assert_eq!(prior, 2);
        let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache rouvert");
        let second = cache
            .fill(&mut session, &request)
            .await
            .expect("2e remplir");
        assert_eq!(second, 0, "rien à écrire la seconde fois");
        assert_eq!(
            get_schema_received(&bench.sim).len(),
            prior,
            "aucun get-schema de plus"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_cache_different_revision() {
        let folder = Folder::new();
        let types = module_sim("ex-types", "urn:example:types", "2023-05-05", "");
        let old = Bench::start(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2024-01-10", ""),
                types.clone(),
            ],
            Vec::new(),
        )
        .await;
        let mut session = old.open().await;
        let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache");
        let request = set(&[
            "urn:example:conf?module=ex-conf&revision=2024-01-10",
            "urn:example:types?module=ex-types&revision=2023-05-05",
        ]);
        cache
            .fill(&mut session, &request)
            .await
            .expect("1er remplir");

        let new = Bench::start(
            vec![
                module_sim("ex-conf", "urn:example:conf", "2025-02-02", ""),
                types,
            ],
            Vec::new(),
        )
        .await;
        let mut session = new.open().await;
        let request = set(&[
            "urn:example:conf?module=ex-conf&revision=2025-02-02",
            "urn:example:types?module=ex-types&revision=2023-05-05",
        ]);
        let writes_done = cache
            .fill(&mut session, &request)
            .await
            .expect("2e remplir");
        assert_eq!(writes_done, 1);
        assert_eq!(
            get_schema_received(&new.sim),
            vec![("ex-conf".to_owned(), Some("2025-02-02".to_owned()))]
        );
        assert_eq!(
            files(cache.directory()),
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
    async fn schemas_cache_outside_repository() {
        // Faux dépôt hermétique : un dossier temporaire avec `.git/` et `crates/`.
        let repository = Folder::new();
        std::fs::create_dir_all(repository.0.join(".git")).expect("faux .git");
        std::fs::create_dir_all(repository.0.join("crates")).expect("faux crates");
        let x = repository.0.join("crates").join("x");
        let cache = x.join("modeles").join("pe1");
        let e = error(CacheSchemas::new(cache));
        assert!(
            matches!(&e, ConnectionError::CacheInRepository { path } if path.starts_with(&x)),
            "{e}"
        );
        assert!(
            !x.exists(),
            "aucun fichier ni dossier ne doit être créé dans le dépôt"
        );

        // Contrôle inverse : hors de tout dépôt, le même type de chemin est accepté.
        let free = Folder::new();
        let accepted = CacheSchemas::new(free.0.join("modeles").join("pe1"));
        assert!(accepted.is_ok(), "un cache hors dépôt doit être accepté");
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_module_text_invalid() {
        let mut session = open_pair(
            &[
                CAP_BASE_1_0,
                "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring",
            ],
            vec![("<get-schema", "<ok/>".to_owned())],
        )
        .await;
        let folder = Folder::new();
        let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache");
        let request = set(&["urn:example:conf?module=ex-conf&revision=2024-01-10"]);
        let e = error(cache.fill(&mut session, &request).await);
        assert!(
            matches!(e.cause(), ConnectionError::XmlInvalid { .. }),
            "{e}"
        );
        assert!(
            files(cache.directory()).is_empty(),
            "rien d'écrit dans le cache"
        );
        let direct = error(download_schema(&mut session, "ex-conf", None).await);
        assert!(
            matches!(direct.cause(), ConnectionError::XmlInvalid { .. }),
            "{direct}"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn schemas_module_text_not_yang() {
        let mut session = open_pair(
            &[CAP_BASE_1_0, "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"],
            vec![(
                "<get-schema",
                "<data xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">ceci n'est pas du YANG</data>"
                    .to_owned(),
            )],
        )
        .await;
        let folder = Folder::new();
        let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache");
        let request = set(&["urn:example:conf?module=ex-conf&revision=2024-01-10"]);
        let e = error(cache.fill(&mut session, &request).await);
        assert!(matches!(e.cause(), ConnectionError::Schema(_)), "{e}");
        assert!(
            files(cache.directory()).is_empty(),
            "rien d'écrit dans le cache"
        );
    }
}
