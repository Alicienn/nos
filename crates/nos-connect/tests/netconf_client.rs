//! Tests d'acceptation verrouillés (WP119T) : le client NETCONF de `nos-connect`
//! (`<hello>`, `message-id`, opérations de la section 7 de la RFC 6241, `candidate`, `validate`,
//! `<rpc-error>`, délais).
//!
//! Écrits contre les signatures du contrat `contrats/nos-connect/connect.md` (§4, §4.1, §4.2, §5)
//! et contre le simulateur `nos-testkit` (`contrats/nos-testkit/testkit.md`), sans lire le code du
//! client. Le simulateur est joint par SSH (`ConnecteurNetconf`) sur `127.0.0.1` ; son journal
//! sert d'oracle indépendant pour ce que le client envoie réellement.
//!
//! Le simulateur ne sait pas tout faire (pas de `validate`, pas de `<hello>` déréglé, pas
//! d'`error-path`, pas de réponse au mauvais `message-id`, pannes `Muet` encore non réalisées).
//! Dans ces seuls cas, le test parle à un **pair scripté** minimal (`PairScripte`) placé sur un
//! flux mémoire : il envoie exactement les octets décrits dans le test, en fin de message
//! (`]]>]]>`, `base:1.0`), et note ce qu'il reçoit. Ce n'est pas un second simulateur.
//!
//! Choix de lecture du contrat par ces tests :
//! - une erreur rendue par `ClientNetconf` est `Operation { .. }` ; on teste sa nature par
//!   `cause()` (contrat §5) ;
//! - le client rend des octets, jamais un arbre : le fragment rendu est comparé en XML au contenu
//!   du simulateur (l'oracle `NoeudXml` de `nos-testkit`), pas décodé par `nos-data` ;
//! - le nom exact de la capacité dans `CapaciteAbsente` n'est pas fixé : on exige qu'il cite la
//!   capacité (`candidate`, `validate`, `rollback-on-error`, `ietf-netconf-monitoring`) ;
//! - la version de base retenue n'a pas d'accesseur : elle s'observe sur les octets que le
//!   simulateur journalise (fin de message ou morceaux).
//
// exigence-na: RFC6241-7.3-MUST-1 règle du serveur (il rend invalid-value) ; le client ajoute seulement un refus local, couvert par copy_config_meme_source_cible

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::erreurs::{
        ErreurConnexion, ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc,
    };
    use nos_connect::netconf_client::{
        CAP_BASE_1_0, CAP_CANDIDATE, CAP_ROLLBACK_ON_ERROR, CAP_VALIDATE, CAP_WRITABLE_RUNNING,
        ClientNetconf, Connecteur, ConnecteurNetconf, ESPACE_NETCONF, Filtre, OptionErreur,
        OptionsEdition,
    };
    use nos_connect::netconf_transport::{
        Authentification, CibleSsh, DelaisTransport, Secret, TransportNetconf, VerificationHote,
    };
    use nos_data::arbre::IdDatastore;
    use nos_data::fusion::OperationParDefaut;
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, ConfigSimulateur, MessageJournal,
        PoigneeSimulateur, Sens, Simulateur, VersionBase,
    };
    use nos_testkit::sim_store::{CheminLeger, Datastore, DefinitionListe, NoeudXml, SchemaLeger};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::task::JoinHandle;

    const NS_NC: &str = ESPACE_NETCONF;
    const NS_CONF: &str = "urn:example:conf";
    const FIN: &[u8] = b"]]>]]>";

    /// Configuration initiale du simulateur : `conf` (deux interfaces), `autre` et `etat`.
    const CONFIG_INITIALE: &str = concat!(
        "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
        "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom>",
        "<interface><name>eth0</name><mtu>1500</mtu></interface>",
        "<interface><name>eth1</name><mtu>9000</mtu></interface></conf>",
        "<autre xmlns=\"urn:example:conf\"><x>hors-filtre</x></autre>",
        "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat>",
        "</data>"
    );

    const FILTRE_CONF: &str = "<conf xmlns=\"urn:example:conf\"/>";

    // ------------------------------------------------------------------ aides : identifiants

    fn aleatoire() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    // ------------------------------------------------------------------ aides : simulateur

    struct Banc {
        sim: PoigneeSimulateur,
        utilisateur: String,
        mot_de_passe: String,
    }

    fn schema_conf() -> SchemaLeger {
        let ns = Some(NS_CONF.to_owned());
        SchemaLeger {
            listes: vec![DefinitionListe {
                chemin: CheminLeger {
                    segments: vec![
                        (ns.clone(), "conf".to_owned()),
                        (ns, "interface".to_owned()),
                    ],
                },
                cles: vec!["name".to_owned()],
            }],
            listes_feuilles: Vec::new(),
        }
    }

    impl Banc {
        async fn demarrer(reglage: impl FnOnce(&mut ConfigSimulateur)) -> Banc {
            let utilisateur = format!("u{}", aleatoire());
            let mot_de_passe = format!("p{}{}", aleatoire(), aleatoire());
            let mut config = ConfigSimulateur::nouvelle(
                "sim-wp119",
                AuthentificationSim::MotDePasse {
                    utilisateur: utilisateur.clone(),
                    mot_de_passe: mot_de_passe.clone(),
                },
            );
            let initiale = NoeudXml::analyser(CONFIG_INITIALE).expect("config initiale");
            config.config_initiale = Some(Arc::new(initiale));
            config.schema = schema_conf();
            reglage(&mut config);
            let sim = Simulateur::demarrer(config).await.expect("simulateur");
            Banc {
                sim,
                utilisateur,
                mot_de_passe,
            }
        }

        fn cible(&self) -> CibleSsh {
            let adresse = self.sim.adresse();
            let mut cible = CibleSsh::nouvelle(
                "127.0.0.1",
                &self.utilisateur,
                Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
                VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
            );
            cible.port = adresse.port();
            cible
        }

        async fn ouvrir(&self) -> ClientNetconf {
            self.ouvrir_avec(connecteur()).await
        }

        async fn ouvrir_avec(&self, connecteur: ConnecteurNetconf) -> ClientNetconf {
            match connecteur.ouvrir(&self.cible(), None).await {
                Ok(client) => client,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }
    }

    fn connecteur() -> ConnecteurNetconf {
        ConnecteurNetconf::nouveau().avec_delais(DelaisTransport {
            connexion: Duration::from_secs(10),
            reponse: Duration::from_secs(10),
        })
    }

    fn erreur<T>(resultat: Result<T, ErreurConnexion>) -> ErreurConnexion {
        match resultat {
            Err(e) => e,
            Ok(_) => panic!("une erreur était attendue"),
        }
    }

    fn erreurs_rpc(e: &ErreurConnexion) -> Vec<ErreurRpc> {
        match e.cause() {
            ErreurConnexion::Rpc { erreurs, .. } => erreurs.clone(),
            _ => Vec::new(),
        }
    }

    fn filtre_conf() -> Filtre {
        Filtre::SousArbre(FILTRE_CONF.as_bytes().to_vec())
    }

    fn charge_nom(nom: &str) -> Vec<u8> {
        format!("<conf xmlns=\"urn:example:conf\"><nom>{nom}</nom></conf>").into_bytes()
    }

    /// Requêtes `<rpc>` reçues par le simulateur, dans l'ordre.
    fn rpcs_recus(sim: &PoigneeSimulateur) -> Vec<(MessageJournal, NoeudXml)> {
        sim.journal()
            .into_iter()
            .filter(|m| m.sens == Sens::Recu)
            .filter_map(|m| NoeudXml::analyser(&m.xml).ok().map(|n| (m, n)))
            .filter(|(_, n)| n.nom == "rpc")
            .collect()
    }

    fn id_message(rpc: &NoeudXml) -> u64 {
        rpc.attributs
            .iter()
            .find(|a| a.nom == "message-id")
            .and_then(|a| a.valeur.parse().ok())
            .expect("message-id entier")
    }

    fn operations_recues(sim: &PoigneeSimulateur) -> Vec<String> {
        rpcs_recus(sim)
            .into_iter()
            .map(|(_, n)| n.enfants.first().map(|e| e.nom.clone()).unwrap_or_default())
            .collect()
    }

    /// Fragment rendu par le client, rangé sous un `<data>` pour l'analyser avec l'oracle.
    fn fragment(octets: &[u8]) -> Vec<NoeudXml> {
        let texte = std::str::from_utf8(octets).expect("fragment UTF-8");
        let document = format!("<data xmlns=\"{NS_NC}\">{texte}</data>");
        NoeudXml::analyser(&document)
            .expect("fragment XML bien formé")
            .enfants
    }

    fn canon(noeud: &NoeudXml) -> NoeudXml {
        let mut copie = noeud.clone();
        copie.enfants = noeud.enfants.iter().map(canon).collect();
        copie.enfants.sort_by_key(NoeudXml::serialiser);
        copie
    }

    fn canon_liste(noeuds: &[NoeudXml]) -> Vec<NoeudXml> {
        let mut liste: Vec<NoeudXml> = noeuds.iter().map(canon).collect();
        liste.sort_by_key(NoeudXml::serialiser);
        liste
    }

    fn xml(texte: &str) -> NoeudXml {
        NoeudXml::analyser(texte).expect("XML de test bien formé")
    }

    fn config_de(sim: &PoigneeSimulateur, ds: Datastore) -> Vec<NoeudXml> {
        canon_liste(&sim.config(ds).enfants)
    }

    async fn attendre_sessions(sim: &PoigneeSimulateur, attendu: usize) -> usize {
        for _ in 0..60 {
            if sim.sessions_ouvertes() == attendu {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sim.sessions_ouvertes()
    }

    // ------------------------------------------------------------------ aides : pair scripté

    #[derive(Default)]
    struct Observations {
        messages: Mutex<Vec<String>>,
        hello_avant_envoi: AtomicBool,
        flux_ferme: AtomicBool,
    }

    enum Regle {
        /// Contenu du `<rpc-reply>`.
        Corps(String),
        /// Contenu du `<rpc-reply>` et `message-id` à y mettre à la place de celui de la requête.
        AutreId(String, String),
        /// Contenu d'un `<rpc-reply>` sans aucun attribut `message-id`.
        SansId(String),
        /// Aucune réponse.
        Muet,
    }

    struct Script {
        hello: String,
        regles: Vec<(&'static str, Regle)>,
        /// `Some(d)` : lit le `<hello>` du client, attend `d`, puis envoie le sien.
        retard_hello: Option<Duration>,
    }

    struct PairScripte {
        client: Option<DuplexStream>,
        obs: Arc<Observations>,
        tache: JoinHandle<()>,
    }

    fn hello_pair(capacites: &[&str], session_id: Option<&str>) -> String {
        let caps: String = capacites
            .iter()
            .map(|c| format!("<capability>{c}</capability>"))
            .collect();
        let session = session_id
            .map(|s| format!("<session-id>{s}</session-id>"))
            .unwrap_or_default();
        format!("<hello xmlns=\"{NS_NC}\"><capabilities>{caps}</capabilities>{session}</hello>")
    }

    enum Lecture {
        Message(String),
        Fin,
        Delai,
    }

    async fn lire_message(
        flux: &mut DuplexStream,
        tampon: &mut Vec<u8>,
        delai: Duration,
    ) -> Lecture {
        loop {
            if let Some(position) = tampon.windows(FIN.len()).position(|w| w == FIN) {
                let message = String::from_utf8_lossy(&tampon[..position]).into_owned();
                tampon.drain(..position + FIN.len());
                return Lecture::Message(message);
            }
            let mut bloc = [0_u8; 4096];
            match tokio::time::timeout(delai, flux.read(&mut bloc)).await {
                Err(_) => return Lecture::Delai,
                Ok(Err(_) | Ok(0)) => return Lecture::Fin,
                Ok(Ok(n)) => tampon.extend_from_slice(&bloc[..n]),
            }
        }
    }

    fn id_de(message: &str) -> Option<String> {
        let debut = message.find("message-id=\"")? + "message-id=\"".len();
        let longueur = message[debut..].find('"')?;
        Some(message[debut..debut + longueur].to_owned())
    }

    async fn ecrire(flux: &mut DuplexStream, message: &str) -> bool {
        let mut octets = message.as_bytes().to_vec();
        octets.extend_from_slice(FIN);
        flux.write_all(&octets).await.is_ok() && flux.flush().await.is_ok()
    }

    async fn jouer(mut flux: DuplexStream, script: Script, obs: Arc<Observations>) {
        let mut tampon = Vec::new();
        let enregistrer = |m: String| {
            if let Ok(mut v) = obs.messages.lock() {
                v.push(m);
            }
        };
        if let Some(retard) = script.retard_hello {
            match lire_message(&mut flux, &mut tampon, Duration::from_secs(3)).await {
                Lecture::Message(m) => {
                    enregistrer(m);
                    obs.hello_avant_envoi.store(true, Ordering::SeqCst);
                }
                Lecture::Fin => {
                    obs.flux_ferme.store(true, Ordering::SeqCst);
                    return;
                }
                Lecture::Delai => {}
            }
            tokio::time::sleep(retard).await;
        }
        if !ecrire(&mut flux, &script.hello).await {
            return;
        }
        loop {
            match lire_message(&mut flux, &mut tampon, Duration::from_secs(10)).await {
                Lecture::Message(m) => {
                    enregistrer(m.clone());
                    if !m.contains("<rpc") {
                        continue;
                    }
                    let id = id_de(&m).unwrap_or_default();
                    if m.contains("<close-session") {
                        let reponse = format!(
                            "<rpc-reply xmlns=\"{NS_NC}\" message-id=\"{id}\"><ok/></rpc-reply>"
                        );
                        ecrire(&mut flux, &reponse).await;
                        return;
                    }
                    let regle = script
                        .regles
                        .iter()
                        .find(|(motif, _)| m.contains(motif))
                        .map(|(_, r)| r);
                    let (corps, id_reponse) = match regle {
                        Some(Regle::Muet) => continue,
                        Some(Regle::SansId(c)) => {
                            let reponse = format!("<rpc-reply xmlns=\"{NS_NC}\">{c}</rpc-reply>");
                            if !ecrire(&mut flux, &reponse).await {
                                return;
                            }
                            continue;
                        }
                        Some(Regle::Corps(c)) => (c.clone(), id),
                        Some(Regle::AutreId(c, autre)) => (c.clone(), autre.clone()),
                        None => ("<ok/>".to_owned(), id),
                    };
                    let reponse = format!(
                        "<rpc-reply xmlns=\"{NS_NC}\" message-id=\"{id_reponse}\">{corps}</rpc-reply>"
                    );
                    if !ecrire(&mut flux, &reponse).await {
                        return;
                    }
                }
                Lecture::Fin => {
                    obs.flux_ferme.store(true, Ordering::SeqCst);
                    return;
                }
                Lecture::Delai => return,
            }
        }
    }

    impl PairScripte {
        fn lancer(script: Script) -> PairScripte {
            let (client, serveur) = tokio::io::duplex(1 << 20);
            let obs = Arc::new(Observations::default());
            let tache = tokio::spawn(jouer(serveur, script, Arc::clone(&obs)));
            PairScripte {
                client: Some(client),
                obs,
                tache,
            }
        }

        async fn ouvrir(
            &mut self,
            reponse: Duration,
            capacites_client: &[String],
        ) -> Result<ClientNetconf, ErreurConnexion> {
            let flux = self.client.take().expect("flux déjà pris");
            let delais = DelaisTransport {
                connexion: Duration::from_secs(5),
                reponse,
            };
            let transport = TransportNetconf::sur_flux(flux, delais).avec_nom("pair-test");
            ClientNetconf::ouvrir(transport, capacites_client).await
        }

        /// Attend la fin du pair (le client doit avoir été abandonné) et rend ce qu'il a vu.
        async fn terminer(self) -> Arc<Observations> {
            let PairScripte { obs, tache, .. } = self;
            let _ = tokio::time::timeout(Duration::from_secs(15), tache).await;
            obs
        }
    }

    /// Ferme le côté client (la fonction prend la session et la libère).
    fn abandonner(_client: ClientNetconf) {}

    fn messages_vus(obs: &Observations) -> Vec<String> {
        obs.messages.lock().map(|v| v.clone()).unwrap_or_default()
    }

    fn caps_1_0() -> Vec<String> {
        vec![CAP_BASE_1_0.to_owned()]
    }

    fn pair_standard(capacites: &[&str], regles: Vec<(&'static str, Regle)>) -> PairScripte {
        PairScripte::lancer(Script {
            hello: hello_pair(capacites, Some("7")),
            regles,
            retard_hello: None,
        })
    }

    // ================================================================== hello

    // exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-6
    #[tokio::test]
    async fn hello_capacites_lues() {
        let module = "urn:example:conf?module=ex-conf&revision=2024-01-10";
        let banc = Banc::demarrer(|c| {
            c.capacites_supplementaires = vec![CAP_VALIDATE.to_owned(), module.to_owned()];
        })
        .await;
        let client = banc.ouvrir().await;
        let capacites = client.capacites();
        assert!(capacites.base_1_0 && capacites.base_1_1);
        assert!(capacites.candidate && capacites.writable_running);
        assert!(capacites.validate);
        assert!(!capacites.confirmed_commit && !capacites.startup);
        assert_eq!(capacites.modules_annonces, vec![module.to_owned()]);
        assert!(capacites.toutes.contains(&module.to_owned()));
        let hello_serveur = banc
            .sim
            .journal()
            .into_iter()
            .find(|m| m.sens == Sens::Envoye)
            .expect("hello du serveur dans le journal");
        assert!(client.id_session() > 0);
        assert_eq!(client.id_session(), hello_serveur.session_id);
    }

    // exigence: RFC6241-8.1-MUST-7
    #[tokio::test]
    async fn hello_client_sans_session_id() {
        let banc = Banc::demarrer(|_| {}).await;
        let _client = banc.ouvrir().await;
        let premier = banc
            .sim
            .journal()
            .into_iter()
            .find(|m| m.sens == Sens::Recu)
            .expect("hello du client dans le journal");
        let hello = xml(&premier.xml);
        assert_eq!(hello.nom, "hello");
        assert!(hello.enfant(Some(NS_NC), "session-id").is_none());
        let annonces: Vec<String> = hello
            .enfant(Some(NS_NC), "capabilities")
            .map(|c| c.enfants.iter().filter_map(|e| e.texte.clone()).collect())
            .unwrap_or_default();
        assert!(annonces.contains(&CAP_BASE_1_0.to_owned()));
        assert!(annonces.contains(&"urn:ietf:params:netconf:base:1.1".to_owned()));
    }

    // exigence: RFC6241-8.1-MUST-10
    #[tokio::test]
    async fn hello_client_envoye_sans_attendre() {
        let mut pair = PairScripte::lancer(Script {
            hello: hello_pair(&[CAP_BASE_1_0], Some("3")),
            regles: Vec::new(),
            retard_hello: Some(Duration::from_secs(1)),
        });
        let client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session ouverte malgré le <hello> retardé du pair");
        assert_eq!(client.id_session(), 3);
        abandonner(client);
        let obs = pair.terminer().await;
        assert!(
            obs.hello_avant_envoi.load(Ordering::SeqCst),
            "le <hello> du client doit partir avant celui du pair"
        );
    }

    // exigence: RFC6241-8.1-MUST-9
    #[tokio::test]
    async fn hello_serveur_sans_session_id_refuse() {
        let mut pair = PairScripte::lancer(Script {
            hello: hello_pair(&[CAP_BASE_1_0], None),
            regles: Vec::new(),
            retard_hello: None,
        });
        let e = erreur(pair.ouvrir(Duration::from_secs(5), &caps_1_0()).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::HelloInvalide { .. }),
            "{e}"
        );
        let obs = pair.terminer().await;
        assert!(obs.flux_ferme.load(Ordering::SeqCst), "flux non fermé");
        let vus = messages_vus(&obs);
        assert!(vus.iter().all(|m| !m.contains("close-session")), "{vus:?}");
    }

    // exigence: RFC6241-8.1-MUST-4
    #[tokio::test]
    async fn hello_aucune_version_commune_refuse() {
        let mut pair = PairScripte::lancer(Script {
            hello: hello_pair(&["urn:ietf:params:netconf:base:2.0"], Some("5")),
            regles: Vec::new(),
            retard_hello: None,
        });
        let e = erreur(pair.ouvrir(Duration::from_secs(5), &caps_1_0()).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::AucuneVersionCommune),
            "{e}"
        );
        let obs = pair.terminer().await;
        let vus = messages_vus(&obs);
        assert!(vus.iter().all(|m| !m.contains("<rpc")), "{vus:?}");
    }

    // exigence: RFC6241-8.1-MUST-5
    #[tokio::test]
    async fn hello_version_la_plus_haute() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        assert!(client.capacites().base_1_0 && client.capacites().base_1_1);
        client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await
            .expect("get-config");
        let journal = banc.sim.journal();
        let hellos: Vec<&MessageJournal> = journal
            .iter()
            .filter(|m| m.sens == Sens::Recu && m.xml.contains("<hello"))
            .collect();
        assert_eq!(hellos.len(), 1);
        assert!(
            hellos[0].octets.ends_with(FIN),
            "le <hello> reste en fin de message"
        );
        let requetes = rpcs_recus(&banc.sim);
        assert_eq!(requetes.len(), 1);
        let octets = &requetes[0].0.octets;
        assert!(
            octets.starts_with(b"\n#"),
            "1.1 retenue : morceaux attendus"
        );
        assert!(octets.ends_with(b"\n##\n"));
    }

    // exigence: RFC6241-8.1-MUST-5
    #[tokio::test]
    async fn hello_version_commune_seulement_1_0() {
        let banc = Banc::demarrer(|c| c.versions_base = vec![VersionBase::V1_0]).await;
        let mut client = banc.ouvrir().await;
        assert!(client.capacites().base_1_0 && !client.capacites().base_1_1);
        client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await
            .expect("get-config");
        let requetes = rpcs_recus(&banc.sim);
        assert_eq!(requetes.len(), 1);
        assert!(
            requetes[0].0.octets.ends_with(FIN),
            "fin de message attendue"
        );
        assert!(!requetes[0].0.octets.starts_with(b"\n#"));
    }

    // exigence: RFC6241-8-MUST-1
    #[tokio::test]
    async fn hello_capacite_inconnue_ignoree() {
        let inconnue = "urn:example:inconnue:1.0";
        let banc =
            Banc::demarrer(|c| c.capacites_supplementaires = vec![inconnue.to_owned()]).await;
        let mut client = banc.ouvrir().await;
        assert!(client.capacites().toutes.contains(&inconnue.to_owned()));
        assert!(client.capacites().candidate);
        let lecture = client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await;
        assert!(lecture.is_ok(), "la session doit rester utilisable");
    }

    // ================================================================== message-id

    // exigence: RFC6241-4.1-MUST-1
    #[tokio::test]
    async fn rpc_message_id_unique_croissant() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        for _ in 0..5 {
            client
                .get_config(IdDatastore::Running, Some(&filtre_conf()))
                .await
                .expect("get-config");
        }
        let ids: Vec<u64> = rpcs_recus(&banc.sim)
            .iter()
            .map(|(_, n)| id_message(n))
            .collect();
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
    }

    // exigence: RFC6241-4.1-MUST-2
    #[tokio::test]
    async fn rpc_reponse_message_id_different_refusee() {
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![(
                "<get-config",
                Regle::AutreId("<data/>".to_owned(), "99".to_owned()),
            )],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = erreur(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::ReponseInattendue { attendu, recu: Some(recu), .. }
                    if attendu == "1" && recu == "99"
            ),
            "{e}"
        );
        assert!(!client.est_utilisable());
        let suite = erreur(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(suite.cause(), ErreurConnexion::SessionFermee),
            "{suite}"
        );
        abandonner(client);
        let obs = pair.terminer().await;
        let requetes = messages_vus(&obs)
            .into_iter()
            .filter(|m| m.contains("<rpc"))
            .count();
        assert_eq!(requetes, 1, "la session inutilisable n'envoie plus rien");
    }

    // exigence: RFC6241-4.5-MUST-2
    #[tokio::test]
    async fn rpc_reponses_dans_l_ordre() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let premier = Filtre::SousArbre(FILTRE_CONF.as_bytes().to_vec());
        let second = Filtre::SousArbre(b"<autre xmlns=\"urn:example:conf\"/>".to_vec());
        let a = client
            .get_config(IdDatastore::Running, Some(&premier))
            .await
            .expect("premier get-config");
        let b = client
            .get_config(IdDatastore::Running, Some(&second))
            .await
            .expect("second get-config");
        assert!(String::from_utf8_lossy(&a).contains("pe-test"));
        assert!(String::from_utf8_lossy(&b).contains("hors-filtre"));
        let journal = banc.sim.journal();
        let ids_recus: Vec<u64> = rpcs_recus(&banc.sim)
            .iter()
            .map(|(_, n)| id_message(n))
            .collect();
        let ids_envoyes: Vec<u64> = journal
            .iter()
            .filter(|m| m.sens == Sens::Envoye)
            .filter_map(|m| NoeudXml::analyser(&m.xml).ok())
            .filter(|n| n.nom == "rpc-reply")
            .map(|n| id_message(&n))
            .collect();
        assert_eq!(ids_recus, ids_envoyes);
        assert_eq!(ids_recus.len(), 2);
        assert!(ids_recus[0] < ids_recus[1]);
    }

    // ================================================================== get-config, get

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn get_config_running_filtre() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let octets = client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await
            .expect("get-config");
        let recu = canon_liste(&fragment(&octets));
        assert_eq!(recu.len(), 1, "seul le sous-arbre demandé est rendu");
        let attendu = canon_liste(&[xml(concat!(
            "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom>",
            "<interface><name>eth0</name><mtu>1500</mtu></interface>",
            "<interface><name>eth1</name><mtu>9000</mtu></interface></conf>"
        ))]);
        assert_eq!(recu, attendu);
        let requetes = rpcs_recus(&banc.sim);
        let get_config = requetes[0].1.enfants.first().expect("get-config reçu");
        assert_eq!(get_config.nom, "get-config");
        let filtre = get_config.enfant(Some(NS_NC), "filter").expect("filter");
        assert!(
            filtre
                .attributs
                .iter()
                .any(|a| a.nom == "type" && a.valeur == "subtree")
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn get_config_candidate() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        client
            .edit_config(
                IdDatastore::Candidate,
                &charge_nom("pe-candidate"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        let candidate = client
            .get_config(IdDatastore::Candidate, Some(&filtre_conf()))
            .await
            .expect("get-config candidate");
        let running = client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await
            .expect("get-config running");
        let candidate = String::from_utf8_lossy(&candidate).into_owned();
        let running = String::from_utf8_lossy(&running).into_owned();
        assert!(candidate.contains("pe-candidate"), "{candidate}");
        assert!(!running.contains("pe-candidate"), "{running}");
        assert!(running.contains("pe-test"), "{running}");
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn get_config_capacite_absente() {
        let banc = Banc::demarrer(|c| c.avec_candidate = false).await;
        let mut client = banc.ouvrir().await;
        assert!(!client.capacites().candidate);
        let e = erreur(client.get_config(IdDatastore::Candidate, None).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::CapaciteAbsente { capacite } if capacite.contains("candidate")
            ),
            "{e}"
        );
        assert!(rpcs_recus(&banc.sim).is_empty(), "rien ne doit être envoyé");
        client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await
            .expect("get-config running");
        let ids: Vec<u64> = rpcs_recus(&banc.sim)
            .iter()
            .map(|(_, n)| id_message(n))
            .collect();
        assert_eq!(ids, vec![1], "le refus local ne consomme pas de message-id");
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn get_donnees_etat() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let filtre = Filtre::SousArbre(b"<etat xmlns=\"urn:example:conf\"/>".to_vec());
        let octets = client.get(Some(&filtre)).await.expect("get");
        let recu = canon_liste(&fragment(&octets));
        let attendu = canon_liste(&[xml(
            "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat>",
        )]);
        assert_eq!(recu, attendu);
        assert_eq!(operations_recues(&banc.sim), vec!["get".to_owned()]);
    }

    // ================================================================== edit-config

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_merge() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let charge = concat!(
            "<conf xmlns=\"urn:example:conf\"><nom>pe-fusionne</nom>",
            "<interface><name>eth0</name><description>lien-amont</description></interface>",
            "<interface><name>eth2</name><mtu>1280</mtu></interface></conf>"
        );
        let options = OptionsEdition {
            operation_defaut: Some(OperationParDefaut::Fusion),
            ..OptionsEdition::default()
        };
        client
            .edit_config(IdDatastore::Running, charge.as_bytes(), &options)
            .await
            .expect("edit-config merge");
        let attendu = canon_liste(&xml(concat!(
            "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
            "<conf xmlns=\"urn:example:conf\"><nom>pe-fusionne</nom>",
            "<interface><name>eth0</name><mtu>1500</mtu><description>lien-amont</description></interface>",
            "<interface><name>eth1</name><mtu>9000</mtu></interface>",
            "<interface><name>eth2</name><mtu>1280</mtu></interface></conf>",
            "<autre xmlns=\"urn:example:conf\"><x>hors-filtre</x></autre>",
            "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat></data>"
        ))
        .enfants);
        assert_eq!(config_de(&banc.sim, Datastore::Running), attendu);
        let requetes = rpcs_recus(&banc.sim);
        assert!(
            requetes[0].0.xml.contains(charge),
            "config copiée octet pour octet"
        );
        let edition = requetes[0].1.enfants.first().expect("edit-config");
        assert_eq!(edition.nom, "edit-config");
        let defaut = edition
            .enfant(Some(NS_NC), "default-operation")
            .and_then(|n| n.texte.clone());
        assert_eq!(defaut.as_deref(), Some("merge"));
    }

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_operations_par_noeud() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let charge = concat!(
            "<conf xmlns=\"urn:example:conf\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
            "<interface nc:operation=\"create\"><name>eth9</name><mtu>1280</mtu></interface>",
            "<interface nc:operation=\"replace\"><name>eth0</name><mtu>1400</mtu></interface>",
            "<interface nc:operation=\"delete\"><name>eth1</name></interface>",
            "<interface nc:operation=\"remove\"><name>absente</name></interface></conf>"
        );
        client
            .edit_config(
                IdDatastore::Running,
                charge.as_bytes(),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config avec opérations");
        let requetes = rpcs_recus(&banc.sim);
        assert!(
            requetes[0].0.xml.contains(charge),
            "config copiée octet pour octet"
        );
        let conf = requetes[0].1.enfants[0]
            .enfant(Some(NS_NC), "config")
            .and_then(|c| c.enfant(Some(NS_CONF), "conf"))
            .expect("<config><conf/>");
        let operations: Vec<(Option<String>, String)> = conf
            .enfants_nommes(Some(NS_CONF), "interface")
            .iter()
            .flat_map(|i| i.attributs.iter())
            .filter(|a| a.nom == "operation")
            .map(|a| (a.espace_noms.clone(), a.valeur.clone()))
            .collect();
        let attendues: Vec<(Option<String>, String)> = ["create", "replace", "delete", "remove"]
            .iter()
            .map(|o| (Some(NS_NC.to_owned()), (*o).to_owned()))
            .collect();
        assert_eq!(operations, attendues);
        let attendu = canon_liste(
            &xml(concat!(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
                "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom>",
                "<interface><name>eth0</name><mtu>1400</mtu></interface>",
                "<interface><name>eth9</name><mtu>1280</mtu></interface></conf>",
                "<autre xmlns=\"urn:example:conf\"><x>hors-filtre</x></autre>",
                "<etat xmlns=\"urn:example:conf\"><uptime>42</uptime></etat></data>"
            ))
            .enfants,
        );
        assert_eq!(config_de(&banc.sim, Datastore::Running), attendu);
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn edit_config_cible_selon_capacites() {
        let banc = Banc::demarrer(|c| c.avec_candidate = false).await;
        let mut client = banc.ouvrir().await;
        assert!(client.capacites().writable_running && !client.capacites().candidate);
        let sur_running = client
            .edit_config(
                IdDatastore::Running,
                &charge_nom("pe-running"),
                &OptionsEdition::default(),
            )
            .await;
        assert!(
            sur_running.is_ok(),
            "running est accepté avec :writable-running"
        );
        let envoyes = rpcs_recus(&banc.sim).len();
        assert_eq!(envoyes, 1);
        let e = erreur(
            client
                .edit_config(
                    IdDatastore::Candidate,
                    &charge_nom("pe-candidate"),
                    &OptionsEdition::default(),
                )
                .await,
        );
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::CapaciteAbsente { capacite } if capacite.contains("candidate")
            ),
            "{e}"
        );
        assert_eq!(
            rpcs_recus(&banc.sim).len(),
            envoyes,
            "refus local : rien d'envoyé"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn edit_config_rollback_on_error() {
        let options = OptionsEdition {
            erreur: Some(OptionErreur::RollbackOnError),
            ..OptionsEdition::default()
        };
        let avec = Banc::demarrer(|c| {
            c.capacites_supplementaires = vec![CAP_ROLLBACK_ON_ERROR.to_owned()];
        })
        .await;
        let mut client = avec.ouvrir().await;
        assert!(client.capacites().rollback_on_error);
        let accepte = client
            .edit_config(IdDatastore::Running, &charge_nom("pe-retour"), &options)
            .await;
        assert!(accepte.is_ok(), "annoncé : doit être envoyé");
        let requetes = rpcs_recus(&avec.sim);
        let edition = requetes[0].1.enfants.first().expect("edit-config");
        let option = edition
            .enfant(Some(NS_NC), "error-option")
            .and_then(|n| n.texte.clone());
        assert_eq!(option.as_deref(), Some("rollback-on-error"));

        let sans = Banc::demarrer(|_| {}).await;
        let mut client = sans.ouvrir().await;
        assert!(!client.capacites().rollback_on_error);
        let e = erreur(
            client
                .edit_config(IdDatastore::Running, &charge_nom("pe-retour"), &options)
                .await,
        );
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::CapaciteAbsente { capacite } if capacite.contains("rollback-on-error")
            ),
            "{e}"
        );
        assert!(
            rpcs_recus(&sans.sim).is_empty(),
            "refus local : rien d'envoyé"
        );
    }

    // ================================================================== rpc-error

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn edit_config_rpc_error_detaillee() {
        let erreur_xml = concat!(
            "<rpc-error xmlns:ex=\"urn:example:conf\">",
            "<error-type>application</error-type>",
            "<error-tag>invalid-value</error-tag>",
            "<error-severity>error</error-severity>",
            "<error-app-tag>mtu-hors-limites</error-app-tag>",
            "<error-path>/ex:conf/ex:interface[ex:name='eth0']/ex:mtu</error-path>",
            "<error-message>mtu hors limites</error-message>",
            "<error-info><bad-element>mtu</bad-element></error-info></rpc-error>"
        );
        let mut pair = pair_standard(
            &[CAP_BASE_1_0, CAP_WRITABLE_RUNNING],
            vec![("<edit-config", Regle::Corps(erreur_xml.to_owned()))],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = erreur(
            client
                .edit_config(
                    IdDatastore::Running,
                    &charge_nom("pe-erreur"),
                    &OptionsEdition::default(),
                )
                .await,
        );
        let erreurs = erreurs_rpc(&e);
        assert_eq!(erreurs.len(), 1, "{e}");
        let rpc = &erreurs[0];
        assert_eq!(rpc.type_erreur, TypeErreurRpc::Application);
        assert_eq!(rpc.etiquette, EtiquetteRpc::InvalidValue);
        assert_eq!(rpc.severite, SeveriteRpc::Error);
        assert_eq!(rpc.etiquette_app.as_deref(), Some("mtu-hors-limites"));
        assert_eq!(
            rpc.chemin.as_deref(),
            Some("/ex:conf/ex:interface[ex:name='eth0']/ex:mtu")
        );
        assert_eq!(rpc.message.as_deref(), Some("mtu hors limites"));
        assert_eq!(rpc.info_texte("bad-element"), Some("mtu"));
        assert!(
            matches!(e.cause(), ErreurConnexion::Rpc { equipement, .. } if equipement == "pair-test"),
            "{e}"
        );
        assert!(
            client.est_utilisable(),
            "une rpc-error ne ferme pas la session"
        );
    }

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rpc_error_plusieurs_erreurs() {
        let corps = concat!(
            "<rpc-error><error-type>protocol</error-type><error-tag>bad-element</error-tag>",
            "<error-severity>error</error-severity><error-message>premiere</error-message></rpc-error>",
            "<rpc-error><error-type>application</error-type><error-tag>data-missing</error-tag>",
            "<error-severity>warning</error-severity><error-message>deuxieme</error-message></rpc-error>",
            "<rpc-error><error-type>rpc</error-type><error-tag>in-use</error-tag>",
            "<error-severity>error</error-severity><error-message>troisieme</error-message></rpc-error>"
        );
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<lock", Regle::Corps(corps.to_owned()))],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = erreur(client.lock(IdDatastore::Running).await);
        let erreurs = erreurs_rpc(&e);
        assert_eq!(erreurs.len(), 3, "toutes les rpc-error sont gardées : {e}");
        let etiquettes: Vec<EtiquetteRpc> = erreurs.iter().map(|r| r.etiquette.clone()).collect();
        assert_eq!(
            etiquettes,
            vec![
                EtiquetteRpc::BadElement,
                EtiquetteRpc::DataMissing,
                EtiquetteRpc::InUse
            ]
        );
        let messages: Vec<Option<&str>> = erreurs.iter().map(|r| r.message.as_deref()).collect();
        assert_eq!(
            messages,
            vec![Some("premiere"), Some("deuxieme"), Some("troisieme")]
        );
        assert_eq!(erreurs[1].severite, SeveriteRpc::Warning);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rpc_error_avertissement_seul() {
        let corps = concat!(
            "<rpc-error><error-type>application</error-type><error-tag>data-exists</error-tag>",
            "<error-severity>warning</error-severity><error-message>deja present</error-message></rpc-error>",
            "<ok/>"
        );
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<lock", Regle::Corps(corps.to_owned()))],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let resultat = client.lock(IdDatastore::Running).await;
        assert!(resultat.is_ok(), "un avertissement seul est un succès");
        let avertissements = client.derniers_avertissements();
        assert_eq!(avertissements.len(), 1);
        assert!(avertissements[0].est_avertissement());
        assert_eq!(avertissements[0].etiquette, EtiquetteRpc::DataExists);
        assert_eq!(avertissements[0].message.as_deref(), Some("deja present"));
        client
            .unlock(IdDatastore::Running)
            .await
            .expect("unlock sans avertissement");
        assert!(
            client.derniers_avertissements().is_empty(),
            "les avertissements sont vidés à l'opération suivante"
        );
    }

    // ================================================================== copy-config, delete-config

    // exigence: BRIEF-TEST-3
    // exigence-na: RFC6241-7.3-MUST-1 règle du serveur ; le client ajoute un refus local (contrat §4)
    #[tokio::test]
    async fn copy_config_meme_source_cible() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let e = erreur(
            client
                .copy_config(IdDatastore::Running, IdDatastore::Running)
                .await,
        );
        assert!(
            matches!(e.cause(), ErreurConnexion::OperationRefusee { .. }),
            "{e}"
        );
        assert!(
            rpcs_recus(&banc.sim).is_empty(),
            "refus local : rien d'envoyé"
        );
        assert!(client.est_utilisable());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn delete_config_running_refuse_localement() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let e = erreur(client.delete_config(IdDatastore::Running).await);
        assert!(
            matches!(e.cause(), ErreurConnexion::OperationRefusee { .. }),
            "{e}"
        );
        assert!(
            rpcs_recus(&banc.sim).is_empty(),
            "refus local : rien d'envoyé"
        );
        assert_eq!(
            config_de(&banc.sim, Datastore::Running),
            canon_liste(&xml(CONFIG_INITIALE).enfants)
        );
    }

    // ================================================================== lock, unlock

    // exigence: RFC6241-7.5-MUST-5, RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn lock_unlock_candidate() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let verrou = client.lock(IdDatastore::Candidate).await;
        assert!(verrou.is_ok(), "lock candidate");
        let deverrou = client.unlock(IdDatastore::Candidate).await;
        assert!(deverrou.is_ok(), "unlock candidate");
        assert_eq!(
            operations_recues(&banc.sim),
            vec!["lock".to_owned(), "unlock".to_owned()]
        );
        let requetes = rpcs_recus(&banc.sim);
        let cible = requetes[0].1.enfants[0]
            .enfant(Some(NS_NC), "target")
            .and_then(|t| t.enfant(Some(NS_NC), "candidate"));
        assert!(
            cible.is_some(),
            "<lock><target><candidate/></target></lock>"
        );
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn lock_refuse_deja_pris() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut detenteur = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        detenteur
            .lock(IdDatastore::Candidate)
            .await
            .expect("lock du détenteur");
        let e = erreur(autre.lock(IdDatastore::Candidate).await);
        let erreurs = erreurs_rpc(&e);
        assert_eq!(erreurs.len(), 1, "{e}");
        assert_eq!(erreurs[0].etiquette, EtiquetteRpc::LockDenied);
        let attendu = detenteur.id_session().to_string();
        assert_eq!(erreurs[0].info_texte("session-id"), Some(attendu.as_str()));
        assert!(autre.est_utilisable());
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn unlock_sans_lock() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        let e = erreur(client.unlock(IdDatastore::Candidate).await);
        let erreurs = erreurs_rpc(&e);
        assert_eq!(erreurs.len(), 1, "{e}");
        assert_eq!(erreurs[0].etiquette, EtiquetteRpc::OperationFailed);
        assert_eq!(erreurs[0].severite, SeveriteRpc::Error);
    }

    // ================================================================== candidate

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn commit_candidate() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        client
            .edit_config(
                IdDatastore::Candidate,
                &charge_nom("pe-valide"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        assert_ne!(
            config_de(&banc.sim, Datastore::Running),
            config_de(&banc.sim, Datastore::Candidate),
            "avant commit, running et candidate diffèrent"
        );
        client.commit().await.expect("commit");
        let running = config_de(&banc.sim, Datastore::Running);
        assert_eq!(running, config_de(&banc.sim, Datastore::Candidate));
        let texte: String = running.iter().map(NoeudXml::serialiser).collect();
        assert!(texte.contains("pe-valide"), "{texte}");
        assert_eq!(
            operations_recues(&banc.sim),
            vec!["edit-config".to_owned(), "commit".to_owned()]
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[tokio::test]
    async fn commit_refuse_in_use() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut detenteur = banc.ouvrir().await;
        let mut client = banc.ouvrir().await;
        detenteur
            .lock(IdDatastore::Running)
            .await
            .expect("lock de running par l'autre session");
        client
            .edit_config(
                IdDatastore::Candidate,
                &charge_nom("pe-bloque"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        let e = erreur(client.commit().await);
        let erreurs = erreurs_rpc(&e);
        assert_eq!(erreurs.len(), 1, "{e}");
        assert_eq!(erreurs[0].etiquette, EtiquetteRpc::InUse);
        assert_eq!(
            config_de(&banc.sim, Datastore::Running),
            canon_liste(&xml(CONFIG_INITIALE).enfants),
            "running reste inchangé"
        );
        assert!(client.est_utilisable());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn discard_changes() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        client
            .edit_config(
                IdDatastore::Candidate,
                &charge_nom("pe-abandonne"),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
        assert_ne!(
            config_de(&banc.sim, Datastore::Running),
            config_de(&banc.sim, Datastore::Candidate)
        );
        client.discard_changes().await.expect("discard-changes");
        assert_eq!(
            config_de(&banc.sim, Datastore::Candidate),
            config_de(&banc.sim, Datastore::Running)
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn validate_candidate() {
        let mut pair = pair_standard(&[CAP_BASE_1_0, CAP_CANDIDATE, CAP_VALIDATE], Vec::new());
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        assert!(client.capacites().validate);
        let resultat = client.validate(IdDatastore::Candidate).await;
        assert!(resultat.is_ok(), "<ok/> attendu");
        abandonner(client);
        let obs = pair.terminer().await;
        let requetes: Vec<NoeudXml> = messages_vus(&obs)
            .iter()
            .filter(|m| m.contains("<rpc"))
            .map(|m| xml(m))
            .collect();
        assert_eq!(requetes.len(), 1);
        let validation = requetes[0].enfants.first().expect("validate");
        assert_eq!(validation.nom, "validate");
        let source = validation
            .enfant(Some(NS_NC), "source")
            .and_then(|s| s.enfant(Some(NS_NC), "candidate"));
        assert!(
            source.is_some(),
            "<validate><source><candidate/></source></validate>"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn validate_capacite_absente() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        assert!(!client.capacites().validate);
        let e = erreur(client.validate(IdDatastore::Candidate).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::CapaciteAbsente { capacite } if capacite.contains("validate")
            ),
            "{e}"
        );
        assert!(
            rpcs_recus(&banc.sim).is_empty(),
            "refus local : rien d'envoyé"
        );
    }

    // ================================================================== sessions

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn close_session() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut client = banc.ouvrir().await;
        client
            .get_config(IdDatastore::Running, Some(&filtre_conf()))
            .await
            .expect("get-config");
        assert_eq!(banc.sim.sessions_ouvertes(), 1);
        let fermeture = client.close_session().await;
        assert!(fermeture.is_ok(), "<ok/> attendu");
        assert_eq!(
            attendre_sessions(&banc.sim, 0).await,
            0,
            "session fermée côté serveur"
        );
        assert_eq!(
            operations_recues(&banc.sim),
            vec!["get-config".to_owned(), "close-session".to_owned()]
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn kill_session() {
        let banc = Banc::demarrer(|_| {}).await;
        let mut tueur = banc.ouvrir().await;
        let mut victime = banc.ouvrir().await;
        assert_eq!(banc.sim.sessions_ouvertes(), 2);
        let resultat = tueur.kill_session(victime.id_session()).await;
        assert!(resultat.is_ok(), "<ok/> attendu");
        assert_eq!(attendre_sessions(&banc.sim, 1).await, 1);
        let lecture = tokio::time::timeout(
            Duration::from_secs(10),
            victime.get_config(IdDatastore::Running, None),
        )
        .await;
        assert!(
            matches!(lecture, Ok(Err(_))),
            "la session tuée ne répond plus"
        );
        assert!(!victime.est_utilisable());
        assert!(tueur.est_utilisable());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn rpc_delai_depasse() {
        let mut pair = pair_standard(&[CAP_BASE_1_0], vec![("<get-config", Regle::Muet)]);
        let mut client = pair
            .ouvrir(Duration::from_secs(2), &caps_1_0())
            .await
            .expect("session");
        let e = erreur(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::DelaiDepasse { operation, .. } if operation == "get-config"
            ),
            "{e}"
        );
        assert!(!client.est_utilisable());
        let suite = erreur(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(suite.cause(), ErreurConnexion::SessionFermee),
            "{suite}"
        );
        let fermeture = client.close_session().await;
        assert!(
            fermeture.is_ok(),
            "close_session d'une session inutilisable rend Ok(())"
        );
        let obs = pair.terminer().await;
        let vus = messages_vus(&obs);
        let requetes = vus.iter().filter(|m| m.contains("<rpc")).count();
        assert_eq!(
            requetes, 1,
            "la session inutilisable n'envoie plus rien : {vus:?}"
        );
        assert!(vus.iter().all(|m| !m.contains("close-session")));
        assert!(obs.flux_ferme.load(Ordering::SeqCst), "transport fermé");
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn rpc_annulation_rend_session_inutilisable() {
        let mut pair = pair_standard(&[CAP_BASE_1_0], vec![("<get-config", Regle::Muet)]);
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let attente = tokio::time::timeout(
            Duration::from_millis(100),
            client.get_config(IdDatastore::Running, None),
        )
        .await;
        assert!(attente.is_err(), "le pair muet ne répond jamais");
        assert!(!client.est_utilisable(), "futur abandonné après l'envoi");
        let suite = erreur(client.get_config(IdDatastore::Running, None).await);
        assert!(
            matches!(suite.cause(), ErreurConnexion::SessionFermee),
            "{suite}"
        );
        let fermeture = client.close_session().await;
        assert!(
            fermeture.is_ok(),
            "close_session d'une session inutilisable rend Ok(())"
        );
        let obs = pair.terminer().await;
        let vus = messages_vus(&obs);
        let requetes = vus.iter().filter(|m| m.contains("<rpc")).count();
        assert_eq!(requetes, 1, "le pair n'a reçu qu'une requête : {vus:?}");
        assert!(vus.iter().all(|m| !m.contains("close-session")));
    }

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn get_config_recopie_xmlns_herites() {
        let corps =
            "<data xmlns:ex=\"urn:example:conf\"><ex:conf><ex:nom>a</ex:nom></ex:conf></data>";
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<get-config", Regle::Corps(corps.to_owned()))],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let octets = client
            .get_config(IdDatastore::Running, None)
            .await
            .expect("get-config");
        let texte = String::from_utf8(octets).expect("UTF-8");
        let ouverture = texte.split('>').next().unwrap_or_default().to_owned();
        assert!(texte.starts_with("<ex:conf "), "{texte}");
        assert!(texte.ends_with("</ex:conf>"), "{texte}");
        assert!(
            ouverture.contains("xmlns:ex=\"urn:example:conf\""),
            "{texte}"
        );
        assert!(
            ouverture.contains("xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\""),
            "{texte}"
        );
        // Le fragment s'analyse seul, sans enveloppe.
        let racine = xml(&texte);
        assert_eq!(racine.nom, "conf");
        assert_eq!(racine.espace_noms.as_deref(), Some(NS_CONF));
        assert_eq!(racine.enfants.len(), 1);
        assert_eq!(racine.enfants[0].texte.as_deref(), Some("a"));
    }

    // exigence: RFC6241-4.1-MUST-2
    #[tokio::test]
    async fn rpc_reponse_inattendue_garde_les_rpc_error() {
        let erreur_xml = concat!(
            "<rpc-error><error-type>rpc</error-type><error-tag>missing-attribute</error-tag>",
            "<error-severity>error</error-severity><error-message>message-id illisible</error-message></rpc-error>"
        );
        // 1. Mauvais message-id, avec une rpc-error.
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![(
                "<get-config",
                Regle::AutreId(erreur_xml.to_owned(), "99".to_owned()),
            )],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = erreur(client.get_config(IdDatastore::Running, None).await);
        match e.cause() {
            ErreurConnexion::ReponseInattendue { recu, erreurs, .. } => {
                assert_eq!(recu.as_deref(), Some("99"));
                assert_eq!(erreurs.len(), 1, "{e}");
                assert_eq!(erreurs[0].etiquette, EtiquetteRpc::MissingAttribute);
                assert_eq!(erreurs[0].message.as_deref(), Some("message-id illisible"));
            }
            autre => panic!("ReponseInattendue attendu, reçu {autre:?}"),
        }
        assert!(!client.est_utilisable());
        abandonner(client);
        pair.terminer().await;

        // 2. Réponse sans message-id qui porte une rpc-error.
        let mut pair = pair_standard(
            &[CAP_BASE_1_0],
            vec![("<get-config", Regle::SansId(erreur_xml.to_owned()))],
        );
        let mut client = pair
            .ouvrir(Duration::from_secs(5), &caps_1_0())
            .await
            .expect("session");
        let e = erreur(client.get_config(IdDatastore::Running, None).await);
        match e.cause() {
            ErreurConnexion::ReponseInattendue {
                attendu,
                recu,
                erreurs,
            } => {
                assert_eq!(attendu, "1");
                assert_eq!(recu, &None);
                assert_eq!(erreurs.len(), 1, "{e}");
                assert_eq!(erreurs[0].etiquette, EtiquetteRpc::MissingAttribute);
            }
            autre => panic!("ReponseInattendue attendu, reçu {autre:?}"),
        }
        assert!(!client.est_utilisable());
    }

    // ================================================================== erreurs

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn erreur_nomme_equipement() {
        let banc = Banc::demarrer(|c| c.avec_candidate = false).await;
        let mut client = banc.ouvrir().await.avec_nom("pe-wp119");

        let refus = erreur(client.delete_config(IdDatastore::Running).await);
        let capacite = erreur(client.get_config(IdDatastore::Candidate, None).await);
        let creation = b"<conf xmlns=\"urn:example:conf\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><interface nc:operation=\"create\"><name>eth0</name></interface></conf>";
        let serveur = erreur(
            client
                .edit_config(IdDatastore::Running, creation, &OptionsEdition::default())
                .await,
        );

        assert!(
            matches!(
                &refus,
                ErreurConnexion::Operation { equipement, operation, .. }
                    if equipement == "pe-wp119" && operation == "delete-config"
            ),
            "{refus}"
        );
        assert!(
            matches!(
                &capacite,
                ErreurConnexion::Operation { equipement, operation, .. }
                    if equipement == "pe-wp119" && operation == "get-config"
            ),
            "{capacite}"
        );
        assert!(
            matches!(
                &serveur,
                ErreurConnexion::Operation { equipement, operation, .. }
                    if equipement == "pe-wp119" && operation == "edit-config"
            ),
            "{serveur}"
        );
        assert!(
            matches!(serveur.cause(), ErreurConnexion::Rpc { .. }),
            "{serveur}"
        );
        let textes = [refus.to_string(), capacite.to_string(), serveur.to_string()];
        let operations = ["delete-config", "get-config", "edit-config"];
        for (texte, operation) in textes.iter().zip(operations) {
            assert!(texte.contains("pe-wp119"), "{texte}");
            assert!(texte.contains(operation), "{texte}");
        }
    }
}
