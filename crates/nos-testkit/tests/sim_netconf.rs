//! Tests d'acceptation verrouillés (WP015T) : trames NETCONF, `ProcesseurNetconf` (sans
//! réseau) et `Simulateur` de bout en bout par SSH, avec un client SSH écrit ici.
//!
//! Écrits contre les signatures publiques du contrat `contrats/nos-testkit/testkit.md`
//! (la §13 prime). Le client SSH de ce fichier n'utilise ni `client_netconf` ni les
//! fonctions de trames du simulateur : il découpe et encode lui-même les trames, pour
//! rester indépendant du code testé. Les identifiants sont tirés au hasard à l'exécution.
//!
//! Choix de ce fichier là où les RFC et le contrat laissent le tag libre (voir le rapport,
//! section « Question ») : une opération inconnue donne `operation-not-supported`
//! (type `protocol`) ; une écriture sur `running` sans `:writable-running` donne
//! `operation-not-supported`.
//
// exigence-na: RFC6241-4.1-MUST-1 exigence de l'émetteur du <rpc> : le simulateur n'en émet pas, le client de test est couvert par WP017T
// exigence-na: RFC6241-4.3-MUST-2 pas de contrôle d'accès (NACM) dans le simulateur de J0 : aucun client n'a de droits restreints
// exigence-na: RFC6241-4.3-MUST-3 le simulateur n'a pas de modèle de données propre ; seul l'app-tag data-not-unique de get-schema existe
// exigence-na: RFC6241-7.5-MUST-3 le simulateur n'a ni accès SNMP ni accès CLI
// exigence-na: RFC6241-7.9-MUST-1 pas de :confirmed-commit en J0 (capacité non annoncée)
// exigence-na: RFC6241-8.1-MUST-7 exigence du client NETCONF : couverte par les tests du client (WP017T)
// exigence-na: RFC6241-8.1-MUST-9 exigence du client NETCONF : couverte par les tests du client (WP017T)
// exigence-na: RFC6241-8.3.1-MUST-1 exigence du client NETCONF (hypothèse sur la candidate partagée) : WP017T
// exigence-na: RFC6242-3-MUST-1 seul l'utilisateur configuré est accepté et il est représentable en XML ; un autre nom échoue à l'authentification (ssh_mauvais_mot_de_passe)
// exigence-na: RFC6242-3-MUST-2 le simulateur écoute sur un port choisi par le système et sert le sous-système sur tout port (RFC6242-3-SHOULD-1) ; la règle du port 830 par défaut concerne un cible externe

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_testkit::sim_netconf::{
    Authentification, CleHote, CleHotePartagee, ConfigSimulateur, DecodeurTrames, ErreurHello,
    ErreurJournal, ErreurSimulateur, ErreurTrame, MessageJournal, ModuleYang, PoigneeSimulateur,
    ProcesseurNetconf, ReponseProcesseur, Sens, Simulateur, VersionBase, encoder_trame,
    journal_depuis_yaml, journal_vers_yaml,
};
use nos_testkit::sim_store::{
    AttributXml, CheminLeger, Datastore, DefinitionListe, ErreurRpc, MagasinSimule,
    NS_NETCONF_BASE, NoeudXml, SchemaLeger, Severite, TagErreur, TypeErreur,
};
use proptest::prelude::*;
use russh::client::{self, Msg};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg};

const BASE: &str = NS_NETCONF_BASE;
const NS_IF: &str = "urn:nosopensource:test:if";
const NS_MON: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
const NS_YL: &str = "urn:ietf:params:xml:ns:yang:ietf-yang-library";
const CAP_10: &str = "urn:ietf:params:netconf:base:1.0";
const CAP_11: &str = "urn:ietf:params:netconf:base:1.1";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_WRITABLE: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
const DELAI: Duration = Duration::from_secs(5);

#[cfg(test)]
mod aide {
    use super::*;

    // ------------------------------------------------------------------ données

    pub const INTERFACES_XML: &str = "<interfaces xmlns=\"urn:nosopensource:test:if\">\
<interface><name>e1</name><mtu>1500</mtu><description>un</description></interface>\
<interface><name>e2</name><mtu>9000</mtu><description>deux</description></interface>\
</interfaces>";

    pub const SYSTEME_XML: &str =
        "<systeme xmlns=\"urn:nosopensource:test:if\"><dns>1.1.1.1</dns></systeme>";

    pub fn config_initiale() -> NoeudXml {
        NoeudXml::analyser(&format!(
            "<data xmlns=\"{BASE}\">{INTERFACES_XML}{SYSTEME_XML}</data>"
        ))
        .unwrap()
    }

    pub fn schema() -> SchemaLeger {
        let chemin = |segments: &[&str]| CheminLeger {
            segments: segments
                .iter()
                .map(|s| (Some(NS_IF.to_string()), (*s).to_string()))
                .collect(),
        };
        SchemaLeger {
            listes: vec![DefinitionListe {
                chemin: chemin(&["interfaces", "interface"]),
                cles: vec!["name".to_string()],
            }],
            listes_feuilles: vec![chemin(&["systeme", "dns"])],
        }
    }

    pub fn module(nom: &str, revision: &str) -> ModuleYang {
        ModuleYang {
            nom: nom.to_string(),
            revision: revision.to_string(),
            espace_noms: format!("urn:test:{nom}"),
            texte: format!(
                "module {nom} {{\n  namespace \"urn:test:{nom}\";\n  prefix t;\n  revision {revision};\n  description \"a < b & c\";\n}}\n"
            ),
        }
    }

    // ------------------------------------------------------------- identifiants

    /// Chaîne hexadécimale tirée au hasard (état aléatoire du système et heure).
    pub fn aleatoire() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    /// Utilisateur et mot de passe aléatoires.
    pub fn identifiants() -> (String, String) {
        (
            format!("u{}", aleatoire()),
            format!("p{}{}", aleatoire(), aleatoire()),
        )
    }

    /// Configuration neutre avec mot de passe aléatoire.
    pub fn config_mdp() -> (ConfigSimulateur, String, String) {
        let (utilisateur, mot_de_passe) = identifiants();
        let mut config = ConfigSimulateur::nouvelle(
            "sim-test",
            Authentification::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            },
        );
        config.config_initiale = Some(Arc::new(config_initiale()));
        config.schema = schema();
        (config, utilisateur, mot_de_passe)
    }

    pub fn config_avec(f: impl FnOnce(&mut ConfigSimulateur)) -> ConfigSimulateur {
        let (mut config, _, _) = config_mdp();
        f(&mut config);
        config
    }

    // ----------------------------------------------------- processeur sans réseau

    pub struct Banc {
        pub proc: ProcesseurNetconf,
        pub magasin: Arc<Mutex<MagasinSimule>>,
    }

    pub fn banc(config: &ConfigSimulateur) -> Banc {
        let magasin = MagasinSimule::nouveau(
            config.schema.clone(),
            config.config_initiale.clone(),
            config.avec_candidate,
        )
        .unwrap();
        let magasin = Arc::new(Mutex::new(magasin));
        let proc = ProcesseurNetconf::nouveau(Arc::clone(&magasin), config);
        Banc { proc, magasin }
    }

    impl Banc {
        /// Envoie `<rpc message-id=id>corps</rpc>` et rend la réponse analysée.
        pub fn rpc(&self, session: u32, id: &str, corps: &str) -> (NoeudXml, ReponseProcesseur) {
            let message = format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{corps}</rpc>");
            self.brut(session, &message)
        }

        /// Envoie un message tel quel.
        pub fn brut(&self, session: u32, message: &str) -> (NoeudXml, ReponseProcesseur) {
            let r = self.proc.traiter(session, message);
            let xml = r.xml.clone().expect("une réponse est attendue");
            (NoeudXml::analyser(&xml).unwrap(), r)
        }

        /// Réponse d'un `rpc` de la session 1.
        pub fn reponse(&self, corps: &str) -> NoeudXml {
            self.rpc(1, "1", corps).0
        }

        pub fn running(&self) -> NoeudXml {
            self.magasin.lock().unwrap().instantane(Datastore::Running)
        }

        pub fn candidate(&self) -> NoeudXml {
            self.magasin
                .lock()
                .unwrap()
                .instantane(Datastore::Candidate)
        }
    }

    pub fn erreurs(reponse: &NoeudXml) -> Vec<ErreurRpc> {
        reponse
            .enfants_nommes(Some(BASE), "rpc-error")
            .iter()
            .map(|n| ErreurRpc::depuis_xml(n).unwrap())
            .collect()
    }

    /// Réponse `<ok/>` sans aucune erreur.
    pub fn verifier_ok(reponse: &NoeudXml) {
        assert_eq!(reponse.nom, "rpc-reply");
        assert_eq!(reponse.espace_noms.as_deref(), Some(BASE));
        assert!(erreurs(reponse).is_empty(), "aucune erreur attendue");
        assert!(reponse.enfant(Some(BASE), "ok").is_some(), "<ok/> attendu");
    }

    /// Réponse faite d'une seule `<rpc-error>` de ce tag, sans `<ok/>` ni `<data>`.
    pub fn verifier_erreur(reponse: &NoeudXml, tag: TagErreur) -> ErreurRpc {
        assert_eq!(reponse.nom, "rpc-reply");
        let mut liste = erreurs(reponse);
        assert_eq!(liste.len(), 1, "une seule rpc-error attendue");
        assert!(reponse.enfant(Some(BASE), "ok").is_none());
        assert!(reponse.enfant(Some(BASE), "data").is_none());
        let erreur = liste.remove(0);
        assert_eq!(erreur.tag, tag);
        assert_eq!(erreur.severite, Severite::Error);
        // Types fixés par l'annexe A de RFC 6241.
        match tag {
            TagErreur::LockDenied => assert_eq!(erreur.type_erreur, TypeErreur::Protocol),
            TagErreur::DataExists | TagErreur::DataMissing => {
                assert_eq!(erreur.type_erreur, TypeErreur::Application)
            }
            _ => {}
        }
        erreur
    }

    pub fn donnees(reponse: &NoeudXml) -> &NoeudXml {
        assert!(erreurs(reponse).is_empty(), "aucune erreur attendue");
        reponse.enfant(Some(BASE), "data").expect("<data> attendu")
    }

    pub fn attribut(n: &NoeudXml, nom: &str) -> Option<String> {
        n.attributs
            .iter()
            .find(|a| a.espace_noms.is_none() && a.nom == nom)
            .map(|a| a.valeur.clone())
    }

    pub fn capacites(hello: &NoeudXml) -> Vec<String> {
        hello
            .enfant(Some(BASE), "capabilities")
            .expect("<capabilities>")
            .enfants_nommes(Some(BASE), "capability")
            .iter()
            .map(|c| c.texte.clone().unwrap_or_default())
            .collect()
    }

    /// `<hello>` d'un client.
    pub fn hello_xml(capacites: &[&str], session_id: Option<&str>) -> String {
        let caps: String = capacites
            .iter()
            .map(|c| format!("<capability>{c}</capability>"))
            .collect();
        let session = session_id
            .map(|s| format!("<session-id>{s}</session-id>"))
            .unwrap_or_default();
        format!("<hello xmlns=\"{BASE}\"><capabilities>{caps}</capabilities>{session}</hello>")
    }

    /// Noms (triés) des entrées de la liste `interface`.
    pub fn noms_interfaces(data: &NoeudXml) -> Vec<String> {
        let mut noms: Vec<String> = data
            .enfants_nommes(Some(NS_IF), "interfaces")
            .iter()
            .flat_map(|i| i.enfants_nommes(Some(NS_IF), "interface"))
            .filter_map(|e| e.enfant(Some(NS_IF), "name").and_then(|n| n.texte.clone()))
            .collect();
        noms.sort();
        noms
    }

    /// Texte de la feuille `feuille` de l'entrée `nom`.
    pub fn feuille_de(data: &NoeudXml, nom: &str, feuille: &str) -> Option<String> {
        data.enfants_nommes(Some(NS_IF), "interfaces")
            .iter()
            .flat_map(|i| i.enfants_nommes(Some(NS_IF), "interface"))
            .find(|e| {
                e.enfant(Some(NS_IF), "name")
                    .and_then(|n| n.texte.as_deref())
                    == Some(nom)
            })
            .and_then(|e| e.enfant(Some(NS_IF), feuille))
            .and_then(|f| f.texte.clone())
    }

    pub fn descendants<'a>(n: &'a NoeudXml, nom: &str, sortie: &mut Vec<&'a NoeudXml>) {
        for e in &n.enfants {
            if e.nom == nom {
                sortie.push(e);
            }
            descendants(e, nom, sortie);
        }
    }

    /// Texte du premier enfant direct de ce nom local (tout espace de noms).
    pub fn texte_de(n: &NoeudXml, nom: &str) -> String {
        n.enfants
            .iter()
            .find(|e| e.nom == nom)
            .and_then(|e| e.texte.clone())
            .unwrap_or_default()
    }

    pub const EDIT_E3: &str = "<edit-config><target><running/></target><config>\
<interfaces xmlns=\"urn:nosopensource:test:if\"><interface><name>e3</name><mtu>1200</mtu></interface></interfaces>\
</config></edit-config>";

    pub const GET_CONFIG_RUNNING: &str = "<get-config><source><running/></source></get-config>";

    // ------------------------------------------------------------ trames du client

    /// Encodage de trames propre à ce fichier (indépendant du simulateur).
    pub fn encoder(version: VersionBase, message: &str) -> Vec<u8> {
        match version {
            VersionBase::V1_0 => format!("{message}]]>]]>").into_bytes(),
            VersionBase::V1_1 => format!("\n#{}\n{}\n##\n", message.len(), message).into_bytes(),
        }
    }

    /// Extrait un message complet du tampon (`None` s'il n'est pas complet).
    pub fn extraire(version: VersionBase, tampon: &mut Vec<u8>) -> Option<String> {
        match version {
            VersionBase::V1_0 => {
                let marque = b"]]>]]>";
                let position = tampon.windows(marque.len()).position(|w| w == marque)?;
                let message = tampon[..position].to_vec();
                tampon.drain(..position + marque.len());
                Some(String::from_utf8(message).expect("UTF-8"))
            }
            VersionBase::V1_1 => {
                let mut position = 0;
                let mut message = Vec::new();
                loop {
                    if tampon.len() < position + 3 {
                        return None;
                    }
                    assert_eq!(
                        &tampon[position..position + 2],
                        b"\n#",
                        "trame 1.1 invalide reçue du serveur"
                    );
                    if tampon[position + 2] == b'#' {
                        if tampon.len() < position + 4 {
                            return None;
                        }
                        assert_eq!(tampon[position + 3], b'\n', "fin de trame invalide");
                        tampon.drain(..position + 4);
                        return Some(String::from_utf8(message).expect("UTF-8"));
                    }
                    let fin = tampon[position + 2..].iter().position(|b| *b == b'\n')?;
                    let taille: usize =
                        std::str::from_utf8(&tampon[position + 2..position + 2 + fin])
                            .expect("ASCII")
                            .parse()
                            .expect("taille de bloc numérique");
                    let debut = position + 2 + fin + 1;
                    if tampon.len() < debut + taille {
                        return None;
                    }
                    message.extend_from_slice(&tampon[debut..debut + taille]);
                    position = debut + taille;
                }
            }
        }
    }

    // --------------------------------------------------------------- client SSH

    pub struct Observateur {
        pub empreinte: Arc<Mutex<Option<String>>>,
    }

    impl client::Handler for Observateur {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            cle: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            if let PublicKeyOrCertificate::PublicKey { key, .. } = cle {
                *self.empreinte.lock().unwrap() =
                    Some(key.fingerprint(HashAlg::Sha256).to_string());
            }
            Ok(true)
        }
    }

    pub struct Connexion {
        pub handle: client::Handle<Observateur>,
        pub empreinte: Arc<Mutex<Option<String>>>,
    }

    impl Connexion {
        /// Empreinte de la clé d'hôte vue par le client.
        pub fn empreinte_vue(&self) -> String {
            self.empreinte
                .lock()
                .unwrap()
                .clone()
                .expect("clé d'hôte vue")
        }
    }

    /// Ouvre la connexion SSH, sans s'authentifier.
    pub async fn connecter(adresse: SocketAddr) -> Connexion {
        let empreinte = Arc::new(Mutex::new(None));
        let observateur = Observateur {
            empreinte: Arc::clone(&empreinte),
        };
        let handle = tokio::time::timeout(
            DELAI,
            client::connect(Arc::new(client::Config::default()), adresse, observateur),
        )
        .await
        .expect("délai de connexion")
        .unwrap();
        Connexion { handle, empreinte }
    }

    /// Connexion authentifiée par mot de passe.
    pub async fn connexion_mdp(adresse: SocketAddr, utilisateur: &str, mdp: &str) -> Connexion {
        let mut connexion = connecter(adresse).await;
        let resultat = connexion
            .handle
            .authenticate_password(utilisateur, mdp)
            .await
            .unwrap();
        assert!(resultat.success(), "authentification attendue");
        connexion
    }

    #[derive(Debug)]
    pub enum Lecture {
        Message(String),
        Ferme,
        Delai,
    }

    /// Flux du sous-système `netconf`, avec son tampon d'octets reçus.
    pub struct Flux {
        canal: Channel<Msg>,
        pub tampon: Vec<u8>,
        pub ferme: bool,
        confirme: bool,
    }

    impl Flux {
        pub async fn ouvrir(handle: &client::Handle<Observateur>) -> Flux {
            let canal = handle.channel_open_session().await.unwrap();
            canal.request_subsystem(true, "netconf").await.unwrap();
            let mut flux = Flux {
                canal,
                tampon: Vec::new(),
                ferme: false,
                confirme: false,
            };
            while !flux.confirme {
                assert!(
                    !flux.ferme,
                    "canal fermé avant la confirmation du sous-système"
                );
                assert!(flux.attendre().await, "délai : sous-système non confirmé");
            }
            flux
        }

        /// Attend un événement du canal ; `false` si le délai est dépassé.
        pub async fn attendre(&mut self) -> bool {
            match tokio::time::timeout(DELAI, self.canal.wait()).await {
                Err(_) => false,
                Ok(None) => {
                    self.ferme = true;
                    true
                }
                Ok(Some(ChannelMsg::Data { data })) => {
                    self.tampon.extend_from_slice(&data);
                    true
                }
                Ok(Some(ChannelMsg::Success)) => {
                    self.confirme = true;
                    true
                }
                Ok(Some(ChannelMsg::Failure)) => panic!("sous-système netconf refusé"),
                Ok(Some(ChannelMsg::Eof | ChannelMsg::Close)) => {
                    self.ferme = true;
                    true
                }
                Ok(Some(_)) => true,
            }
        }

        pub async fn lire(&mut self, version: VersionBase) -> Lecture {
            loop {
                if let Some(m) = extraire(version, &mut self.tampon) {
                    return Lecture::Message(m);
                }
                if self.ferme {
                    return Lecture::Ferme;
                }
                if !self.attendre().await {
                    return Lecture::Delai;
                }
            }
        }

        pub async fn envoyer(&self, octets: &[u8]) -> bool {
            self.canal.data(octets).await.is_ok()
        }

        /// Attend que le serveur ferme le canal ; `false` si le délai est dépassé.
        pub async fn attendre_fermeture(&mut self) -> bool {
            while !self.ferme {
                if !self.attendre().await {
                    return false;
                }
            }
            true
        }
    }

    /// Session NETCONF ouverte par le client brut (hello échangés).
    pub struct SessionBrute {
        pub flux: Flux,
        handle: client::Handle<Observateur>,
        pub version: VersionBase,
        pub id: u32,
        pub caps: Vec<String>,
        compteur: u32,
    }

    /// Ouvre le sous-système, lit le `<hello>` du serveur, envoie celui du client.
    pub async fn ouvrir_session(connexion: Connexion, caps_client: &[&str]) -> SessionBrute {
        let Connexion { handle, .. } = connexion;
        let mut flux = Flux::ouvrir(&handle).await;
        let hello = match flux.lire(VersionBase::V1_0).await {
            Lecture::Message(m) => m,
            autre => panic!("hello du serveur absent : {autre:?}"),
        };
        // Garde-fous sur le texte brut, avant toute analyse.
        assert!(
            hello.contains("urn:ietf:params:netconf:base:1.0"),
            "base:1.0 attendu dans le hello : {hello}"
        );
        assert!(
            hello.contains("<session-id>"),
            "session-id attendu dans le hello : {hello}"
        );
        let arbre = NoeudXml::analyser(&hello).unwrap();
        assert_eq!(arbre.nom, "hello");
        let id: u32 = arbre
            .enfant(Some(BASE), "session-id")
            .and_then(|n| n.texte.clone())
            .expect("session-id")
            .parse()
            .expect("session-id numérique");
        let caps = capacites(&arbre);
        let hello_client = hello_xml(caps_client, None);
        assert!(
            flux.envoyer(&encoder(VersionBase::V1_0, &hello_client))
                .await,
            "envoi du hello"
        );
        let version = if caps.iter().any(|c| c == CAP_11) && caps_client.contains(&CAP_11) {
            VersionBase::V1_1
        } else {
            VersionBase::V1_0
        };
        SessionBrute {
            flux,
            handle,
            version,
            id,
            caps,
            compteur: 0,
        }
    }

    impl SessionBrute {
        /// Message `<rpc>` complet pour ce corps (le `message-id` est donné).
        pub fn message_rpc(id: &str, corps: &str) -> String {
            format!("<rpc xmlns=\"{BASE}\" message-id=\"{id}\">{corps}</rpc>")
        }

        /// Envoie un `<rpc>` et rend le texte brut de la réponse.
        pub async fn rpc_brut(&mut self, corps: &str) -> (String, String) {
            self.compteur += 1;
            let id = self.compteur.to_string();
            let message = Self::message_rpc(&id, corps);
            assert!(self.flux.envoyer(&encoder(self.version, &message)).await);
            let reponse = match self.flux.lire(self.version).await {
                Lecture::Message(m) => m,
                autre => panic!("réponse attendue, obtenu {autre:?}"),
            };
            (id, reponse)
        }

        /// Envoie un `<rpc>` et lit sa réponse (identifiant vérifié).
        pub async fn rpc(&mut self, corps: &str) -> NoeudXml {
            let (id, reponse) = self.rpc_brut(corps).await;
            let arbre = NoeudXml::analyser(&reponse).unwrap();
            assert_eq!(arbre.nom, "rpc-reply");
            assert_eq!(attribut(&arbre, "message-id"), Some(id));
            arbre
        }

        /// Coupe la connexion.
        pub async fn deconnecter(self) {
            let _ = self.flux.canal.close().await;
            let _ = self
                .handle
                .disconnect(russh::Disconnect::ByApplication, "fin du test", "fr")
                .await;
        }
    }

    /// Attend (avec délai) que le simulateur compte `n` sessions ouvertes.
    pub async fn attendre_sessions(sim: &PoigneeSimulateur, n: usize) {
        let limite = tokio::time::Instant::now() + DELAI;
        while sim.sessions_ouvertes() != n {
            assert!(
                tokio::time::Instant::now() < limite,
                "sessions_ouvertes() = {} au lieu de {n}",
                sim.sessions_ouvertes()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Attend (avec délai) qu'une entrée du journal vérifie `condition`.
    pub async fn attendre_journal(
        sim: &PoigneeSimulateur,
        condition: impl Fn(&[MessageJournal]) -> bool,
    ) -> Vec<MessageJournal> {
        let limite = tokio::time::Instant::now() + DELAI;
        loop {
            let journal = sim.journal();
            if condition(&journal) {
                return journal;
            }
            assert!(tokio::time::Instant::now() < limite, "journal incomplet");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Clé privée Ed25519 tirée au hasard (générée par `rcgen`).
    pub fn cle_ed25519() -> PrivateKey {
        let paire = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        russh::keys::decode_secret_key(&paire.serialize_pem(), None).unwrap()
    }

    pub fn avec_hash(cle: PrivateKey) -> PrivateKeyWithHashAlg {
        PrivateKeyWithHashAlg::new(Arc::new(cle), None)
    }

    pub async fn demarrer(config: ConfigSimulateur) -> PoigneeSimulateur {
        Simulateur::demarrer(config).await.unwrap()
    }
}
use aide::*;

// ===========================================================================
// Réglages et petites fonctions
// ===========================================================================

// exigence: RFC6241-8.1-MUST-2
#[test]
fn version_base_urn() {
    assert_eq!(VersionBase::V1_0.urn(), CAP_10);
    assert_eq!(VersionBase::V1_1.urn(), CAP_11);
}

// exigence: BRIEF-BANC-2
#[test]
fn config_par_defaut() {
    let (utilisateur, mot_de_passe) = identifiants();
    let config = ConfigSimulateur::nouvelle(
        "sim-00001",
        Authentification::MotDePasse {
            utilisateur,
            mot_de_passe,
        },
    );
    assert_eq!(config.nom, "sim-00001");
    assert_eq!(config.ecoute, "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    assert!(matches!(config.cle_hote, CleHote::Generee));
    assert_eq!(config.versions_base.len(), 2);
    assert!(config.versions_base.contains(&VersionBase::V1_0));
    assert!(config.versions_base.contains(&VersionBase::V1_1));
    assert!(config.avec_candidate);
    assert!(config.running_modifiable);
    assert!(config.journaliser);
    assert_eq!(config.delai_hello, Duration::from_secs(30));
    assert_eq!(config.taille_max_message, 64 * 1024 * 1024);
    assert!(config.modules.is_empty());
    assert!(config.capacites_supplementaires.is_empty());
}

// ===========================================================================
// Trames (RFC 6242 §4)
// ===========================================================================

// exigence: RFC6242-4.3-MUST-1
#[test]
fn trame_10_encode() {
    assert_eq!(
        encoder_trame(VersionBase::V1_0, "<a/>"),
        b"<a/>]]>]]>".to_vec()
    );
    assert_eq!(
        encoder_trame(VersionBase::V1_0, "<a>é</a>"),
        "<a>é</a>]]>]]>".as_bytes().to_vec()
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn trame_11_encode() {
    // RFC 6242 §4.2 : la taille de bloc est en octets, pas en caractères.
    assert_eq!(
        encoder_trame(VersionBase::V1_1, "<a/>"),
        b"\n#4\n<a/>\n##\n".to_vec()
    );
    assert_eq!(
        encoder_trame(VersionBase::V1_1, "<a>é</a>"),
        "\n#9\n<a>é</a>\n##\n".as_bytes().to_vec()
    );
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn trame_10_decoupee() {
    let message = "<rpc-reply/>";
    let flux = encoder(VersionBase::V1_0, message);
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    for (i, octet) in flux.iter().enumerate() {
        let messages = decodeur.pousser(&[*octet]).unwrap();
        if i + 1 < flux.len() {
            assert!(
                messages.is_empty(),
                "message complet trop tôt à l'octet {i}"
            );
        } else {
            assert_eq!(messages, vec![message.to_string()]);
        }
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn trame_11_decoupee() {
    // RFC 6242 §4.2 : un message livré octet par octet n'apparaît qu'à son dernier octet.
    let message = "<rpc-reply>é</rpc-reply>";
    let flux = encoder(VersionBase::V1_1, message);
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1024);
    for (i, octet) in flux.iter().enumerate() {
        let messages = decodeur.pousser(&[*octet]).unwrap();
        if i + 1 < flux.len() {
            assert!(
                messages.is_empty(),
                "message complet trop tôt à l'octet {i}"
            );
        } else {
            assert_eq!(messages, vec![message.to_string()]);
        }
    }
    // En-tête incomplet : pas d'erreur, le reste est gardé.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1024);
    assert_eq!(decodeur.pousser(b"\n#").unwrap(), Vec::<String>::new());
    assert_eq!(
        decodeur.pousser(b"4\n<a/>\n##\n").unwrap(),
        vec!["<a/>".to_string()]
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn trame_11_plusieurs_blocs() {
    // RFC 6242 §4.2 : un message en trois blocs est réassemblé.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1024);
    let messages = decodeur
        .pousser(b"\n#3\n<a>\n#4\n<b/>\n#4\n</a>\n##\n")
        .unwrap();
    assert_eq!(messages, vec!["<a><b/></a>".to_string()]);
}

// exigence: BRIEF-BANC-2
#[test]
fn trame_plusieurs_messages_dans_un_envoi() {
    // `pousser` rend les messages complets dans l'ordre et garde le reste.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    assert_eq!(
        decodeur.pousser(b"<a/>]]>]]><b/>]]>]]><c/>]]").unwrap(),
        vec!["<a/>".to_string(), "<b/>".to_string()]
    );
    assert_eq!(decodeur.pousser(b">]]>").unwrap(), vec!["<c/>".to_string()]);

    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1024);
    let mut octets = encoder(VersionBase::V1_1, "<a/>");
    octets.extend(encoder(VersionBase::V1_1, "<b/>"));
    let troisieme = encoder(VersionBase::V1_1, "<c/>");
    octets.extend_from_slice(&troisieme[..5]);
    assert_eq!(
        decodeur.pousser(&octets).unwrap(),
        vec!["<a/>".to_string(), "<b/>".to_string()]
    );
    assert_eq!(
        decodeur.pousser(&troisieme[5..]).unwrap(),
        vec!["<c/>".to_string()]
    );
}

// exigence: RFC6242-4.1-MUST-1
#[test]
fn trame_passer_en_11() {
    // RFC 6242 §4.1 : le <hello> est terminé par ]]>]]> ; ensuite les deux côtés passent
    // aux trames par blocs si les deux annoncent base:1.1. Le décodeur garde les octets
    // qui suivent le hello et les relit en 1.1 après `passer_en`.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    let mut octets = b"<hello/>]]>]]>".to_vec();
    octets.extend(encoder(VersionBase::V1_1, "<rpc/>"));
    assert_eq!(
        decodeur.pousser(&octets).unwrap(),
        vec!["<hello/>".to_string()]
    );
    decodeur.passer_en(VersionBase::V1_1);
    assert_eq!(
        decodeur
            .pousser(&encoder(VersionBase::V1_1, "<b/>"))
            .unwrap(),
        vec!["<rpc/>".to_string(), "<b/>".to_string()]
    );
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn trame_11_entete_invalide() {
    // Taille de bloc nulle ou non numérique : TailleBlocInvalide.
    for entete in [&b"\n#0\n"[..], b"\n#abc\n"] {
        let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1 << 20);
        assert_eq!(
            decodeur.pousser(entete),
            Err(ErreurTrame::TailleBlocInvalide),
            "en-tête {entete:?}"
        );
    }
    // Taille au-delà de 4294967295 : en-tête ou taille invalide.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1 << 20);
    let resultat = decodeur.pousser(b"\n#4294967296\n");
    assert!(
        matches!(
            resultat,
            Err(ErreurTrame::EnTeteInvalide | ErreurTrame::TailleBlocInvalide)
        ),
        "obtenu {resultat:?}"
    );
    // Ne commence pas par \n# : EnTeteInvalide.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1 << 20);
    assert_eq!(decodeur.pousser(b"<a/>"), Err(ErreurTrame::EnTeteInvalide));
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn trame_trop_grande() {
    // Un bloc annoncé plus grand que la limite est refusé dès l'en-tête, sans attendre
    // (ni allouer) les données.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1000);
    assert_eq!(
        decodeur.pousser(b"\n#2000\n"),
        Err(ErreurTrame::MessageTropGrand { limite: 1000 })
    );
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1000);
    assert_eq!(
        decodeur.pousser(b"\n#4294967295\n"),
        Err(ErreurTrame::MessageTropGrand { limite: 1000 })
    );
    // La limite vaut pour le message entier, pas pour chaque bloc.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
    assert_eq!(
        decodeur.pousser(b"\n#6\nabcdef\n#6\nghijkl\n##\n"),
        Err(ErreurTrame::MessageTropGrand { limite: 10 })
    );
    // En 1.0, sans marque de fin, le tampon ne grossit pas indéfiniment : le rejet n'a lieu
    // qu'au-delà de taille_max + 6 octets en attente (contrat §16.5, une marque de fin
    // incomplète peut déjà être dans le tampon).
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 10);
    assert_eq!(decodeur.pousser(&[b'a'; 6]), Ok(Vec::new()));
    assert_eq!(
        decodeur.pousser(&[b'a'; 20]),
        Err(ErreurTrame::MessageTropGrand { limite: 10 })
    );
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn trame_taille_limite() {
    // Un message de exactement `taille_max` octets passe, un octet de plus est refusé.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 10);
    assert_eq!(
        decodeur.pousser(b"0123456789]]>]]>"),
        Ok(vec!["0123456789".to_string()])
    );
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 10);
    assert_eq!(
        decodeur.pousser(b"0123456789a]]>]]>"),
        Err(ErreurTrame::MessageTropGrand { limite: 10 })
    );
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
    assert_eq!(
        decodeur.pousser(b"\n#10\n0123456789\n##\n"),
        Ok(vec!["0123456789".to_string()])
    );
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 10);
    assert_eq!(
        decodeur.pousser(b"\n#11\n0123456789a\n##\n"),
        Err(ErreurTrame::MessageTropGrand { limite: 10 })
    );
}

// exigence: RFC6241-3-MUST-1
#[test]
fn trame_utf8_invalide() {
    // RFC 6241 §3 : les messages sont en UTF-8.
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    assert_eq!(
        decodeur.pousser(b"\xff\xfe]]>]]>"),
        Err(ErreurTrame::Utf8Invalide)
    );
    let mut decodeur = DecodeurTrames::nouveau(VersionBase::V1_1, 1024);
    assert_eq!(
        decodeur.pousser(b"\n#2\n\xff\xfe\n##\n"),
        Err(ErreurTrame::Utf8Invalide)
    );
}

fn message_alea() -> impl Strategy<Value = String> {
    // 1 à 3 000 caractères (jusqu'à 9 000 octets), sans la marque de fin du 1.0.
    "[ -~éà€\n]{1,3000}".prop_filter("pas de marque de fin", |s| {
        !s.contains("]]>]]>") && !s.ends_with("]]>")
    })
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 48, ..ProptestConfig::default() })]

    // exigence: RFC6242-4.3-MUST-1, BRIEF-BANC-2
    #[test]
    fn prop_trames_aller_retour(
        messages in proptest::collection::vec(message_alea(), 1..4),
        coupes in proptest::collection::vec(1usize..64, 1..32),
        en_11 in any::<bool>(),
    ) {
        let version = if en_11 { VersionBase::V1_1 } else { VersionBase::V1_0 };
        let mut flux = Vec::new();
        for m in &messages {
            flux.extend(encoder_trame(version, m));
        }
        let mut decodeur = DecodeurTrames::nouveau(version, 64 * 1024);
        let mut recus = Vec::new();
        let mut position = 0;
        let mut i = 0;
        while position < flux.len() {
            let n = coupes[i % coupes.len()].min(flux.len() - position);
            let lot = decodeur
                .pousser(&flux[position..position + n])
                .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
            recus.extend(lot);
            position += n;
            i += 1;
        }
        prop_assert_eq!(recus, messages);
    }
}

// ===========================================================================
// Journal : YAML
// ===========================================================================

// exigence: BRIEF-BANC-3
#[test]
fn journal_yaml_aller_retour() {
    let journal = vec![
        MessageJournal {
            session_id: 3,
            sens: Sens::Recu,
            instant_ms: 12,
            xml: "<rpc message-id=\"1\"><get/></rpc>".to_string(),
            octets: vec![0, 255, 10, 35],
        },
        MessageJournal {
            session_id: 3,
            sens: Sens::Envoye,
            instant_ms: 15,
            xml: "<rpc-reply message-id=\"1\"><data/></rpc-reply>".to_string(),
            octets: Vec::new(),
        },
    ];
    let yaml = journal_vers_yaml(&journal);
    assert!(yaml.contains("recu"));
    assert!(yaml.contains("envoye"));
    assert!(yaml.contains("00ff0a23"), "octets en hexadécimal minuscule");
    assert_eq!(journal_depuis_yaml(&yaml), Ok(journal));
    assert_eq!(journal_depuis_yaml(&journal_vers_yaml(&[])), Ok(Vec::new()));
}

// exigence: BRIEF-BANC-3
#[test]
fn journal_yaml_lecture_et_erreurs() {
    // La clé `octets` est facultative à la lecture.
    let lu = journal_depuis_yaml("- {session_id: 1, sens: recu, instant_ms: 5, xml: '<a/>'}");
    assert_eq!(
        lu,
        Ok(vec![MessageJournal {
            session_id: 1,
            sens: Sens::Recu,
            instant_ms: 5,
            xml: "<a/>".to_string(),
            octets: Vec::new(),
        }])
    );
    // Sens inconnu, hexadécimal impair ou invalide, clé manquante, YAML invalide.
    for mauvais in [
        "- {session_id: 1, sens: ailleurs, instant_ms: 5, xml: '<a/>'}",
        "- {session_id: 1, sens: recu, instant_ms: 5, xml: '<a/>', octets: abc}",
        "- {session_id: 1, sens: recu, instant_ms: 5, xml: '<a/>', octets: zz}",
        "- {session_id: 1, sens: recu, instant_ms: 5}",
        "- [: :",
    ] {
        assert!(
            matches!(
                journal_depuis_yaml(mauvais),
                Err(ErreurJournal::Yaml { .. })
            ),
            "devrait être refusé : {mauvais}"
        );
    }
}

// ===========================================================================
// <hello> (RFC 6241 §8.1)
// ===========================================================================

// exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-6
#[test]
fn hello_serveur_session_id() {
    let b = banc(&config_avec(|_| {}));
    let hello = NoeudXml::analyser(&b.proc.hello_serveur(7)).unwrap();
    assert_eq!(hello.nom, "hello");
    assert_eq!(hello.espace_noms.as_deref(), Some(BASE));
    assert!(
        b.proc
            .hello_serveur(7)
            .contains("<session-id>7</session-id>"),
        "le session-id est écrit en clair"
    );
    assert_eq!(texte_de(&hello, "session-id"), "7");
    let mut caps = capacites(&hello);
    caps.sort();
    let mut attendues = vec![
        CAP_10.to_string(),
        CAP_11.to_string(),
        CAP_CANDIDATE.to_string(),
        CAP_WRITABLE.to_string(),
    ];
    attendues.sort();
    assert_eq!(caps, attendues);
    // Un autre numéro de session.
    let autre = NoeudXml::analyser(&b.proc.hello_serveur(4242)).unwrap();
    assert_eq!(texte_de(&autre, "session-id"), "4242");
}

// exigence: RFC6241-8.1-MUST-2
#[test]
fn hello_serveur_base_11_annoncee() {
    // RFC 6241 §8.1 : chaque pair envoie au moins base:1.1 (configuration par défaut).
    let b = banc(&config_avec(|_| {}));
    let hello = NoeudXml::analyser(&b.proc.hello_serveur(1)).unwrap();
    assert!(capacites(&hello).iter().any(|c| c == CAP_11));
}

// exigence: BRIEF-BANC-2
#[test]
fn hello_capacites_ordre() {
    // Contrat : bases, puis candidate, puis writable-running, puis les capacités
    // supplémentaires, dans l'ordre.
    let b = banc(&config_avec(|c| {
        c.capacites_supplementaires =
            vec!["urn:test:cap-a".to_string(), "urn:test:cap-b".to_string()];
    }));
    let hello = NoeudXml::analyser(&b.proc.hello_serveur(1)).unwrap();
    let caps = capacites(&hello);
    assert_eq!(caps.len(), 6);
    let place = |c: &str| caps.iter().position(|x| x == c).unwrap();
    assert!(place(CAP_10) < place(CAP_CANDIDATE));
    assert!(place(CAP_11) < place(CAP_CANDIDATE));
    assert!(place(CAP_CANDIDATE) < place(CAP_WRITABLE));
    assert_eq!(caps[4], "urn:test:cap-a");
    assert_eq!(caps[5], "urn:test:cap-b");
}

// exigence: RFC6241-8.1-MUST-8
#[test]
fn hello_client_avec_session_id() {
    let b = banc(&config_avec(|_| {}));
    let hello = hello_xml(&[CAP_10, CAP_11], Some("4"));
    assert_eq!(
        b.proc.traiter_hello_client(&hello),
        Err(ErreurHello::SessionIdPresent)
    );
    // Sans session-id, le même hello est accepté.
    assert_eq!(
        b.proc
            .traiter_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_1)
    );
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[test]
fn hello_sans_version_commune() {
    let b = banc(&config_avec(|_| {}));
    let base_2 = "urn:ietf:params:netconf:base:2.0";
    assert_eq!(
        b.proc.traiter_hello_client(&hello_xml(&[base_2], None)),
        Err(ErreurHello::SansVersionCommune)
    );
    // Un serveur qui n'annonce que 1.0 face à un client qui n'annonce que 1.1.
    let b10 = banc(&config_avec(|c| c.versions_base = vec![VersionBase::V1_0]));
    assert_eq!(
        b10.proc.traiter_hello_client(&hello_xml(&[CAP_11], None)),
        Err(ErreurHello::SansVersionCommune)
    );
}

// exigence: RFC6241-8.1-MUST-5, RFC6241-8-MUST-1
#[test]
fn hello_version_la_plus_haute() {
    let b = banc(&config_avec(|_| {}));
    assert_eq!(
        b.proc
            .traiter_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_1)
    );
    // L'ordre d'annonce ne change rien.
    assert_eq!(
        b.proc
            .traiter_hello_client(&hello_xml(&[CAP_11, CAP_10], None)),
        Ok(VersionBase::V1_1)
    );
    assert_eq!(
        b.proc.traiter_hello_client(&hello_xml(&[CAP_10], None)),
        Ok(VersionBase::V1_0)
    );
    // Capacités inconnues du client : ignorées (RFC 6241 §8).
    assert_eq!(
        b.proc.traiter_hello_client(&hello_xml(
            &["urn:exemple:capacite-inconnue", CAP_10, CAP_11],
            None
        )),
        Ok(VersionBase::V1_1)
    );
    // Côté serveur : la plus haute version commune, pas la plus haute annoncée.
    let b10 = banc(&config_avec(|c| c.versions_base = vec![VersionBase::V1_0]));
    assert_eq!(
        b10.proc
            .traiter_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_0)
    );
    let b11 = banc(&config_avec(|c| c.versions_base = vec![VersionBase::V1_1]));
    assert_eq!(
        b11.proc
            .traiter_hello_client(&hello_xml(&[CAP_10, CAP_11], None)),
        Ok(VersionBase::V1_1)
    );
}

// exigence: RFC6241-8.1-MUST-3
#[test]
fn hello_xml_invalide() {
    let b = banc(&config_avec(|_| {}));
    assert_eq!(
        b.proc.traiter_hello_client("<hello"),
        Err(ErreurHello::XmlInvalide)
    );
    assert_eq!(
        b.proc
            .traiter_hello_client(&format!("<rpc xmlns=\"{BASE}\"/>")),
        Err(ErreurHello::XmlInvalide)
    );
}

// ===========================================================================
// <rpc> et <rpc-reply> (RFC 6241 §4)
// ===========================================================================

// exigence: RFC6241-4.1-MUST-2, RFC6241-4.2-MUST-1
#[test]
fn rpc_attributs_renvoyes() {
    let b = banc(&config_avec(|_| {}));
    let message = format!(
        "<rpc xmlns=\"{BASE}\" xmlns:x=\"urn:z\" message-id=\"5\" x:a=\"b\">{GET_CONFIG_RUNNING}</rpc>"
    );
    let (reponse, brute) = b.brut(1, &message);
    assert_eq!(reponse.nom, "rpc-reply");
    assert_eq!(reponse.espace_noms.as_deref(), Some(BASE));
    assert_eq!(attribut(&reponse, "message-id").as_deref(), Some("5"));
    assert!(reponse.attributs.contains(&AttributXml {
        espace_noms: Some("urn:z".to_string()),
        nom: "a".to_string(),
        valeur: "b".to_string()
    }));
    assert_eq!(reponse.attributs.len(), 2);
    assert!(!brute.fermer);
    assert_eq!(brute.tuer_session, None);
}

// exigence: RFC6241-4.2-MUST-1
#[test]
fn rpc_attribut_echappe() {
    // Les valeurs d'attributs sont renvoyées sans altération.
    let b = banc(&config_avec(|_| {}));
    let (reponse, _) = b.rpc(1, "m&amp;1 &lt;x&gt;", GET_CONFIG_RUNNING);
    assert_eq!(attribut(&reponse, "message-id").as_deref(), Some("m&1 <x>"));
}

// exigence: RFC6241-4.1-MUST-2, RFC6241-4.3-MUST-1
#[test]
fn rpc_sans_message_id() {
    let b = banc(&config_avec(|_| {}));
    let message = format!("<rpc xmlns=\"{BASE}\">{GET_CONFIG_RUNNING}</rpc>");
    let (reponse, _) = b.brut(1, &message);
    // RFC 6241 §4.1 et annexe A : attribut obligatoire absent.
    let erreurs_recues = erreurs(&reponse);
    assert_eq!(erreurs_recues.len(), 1);
    assert_eq!(erreurs_recues[0].tag, TagErreur::MissingAttribute);
    assert_eq!(erreurs_recues[0].severite, Severite::Error);
    assert_eq!(erreurs_recues[0].type_erreur, TypeErreur::Rpc);
    assert!(
        erreurs_recues[0]
            .info
            .iter()
            .any(|n| n.nom == "bad-attribute" && n.texte.as_deref() == Some("message-id")),
        "error-info doit porter bad-attribute = message-id"
    );
    assert!(reponse.enfant(Some(BASE), "ok").is_none());
    assert!(reponse.enfant(Some(BASE), "data").is_none());
    verifier_erreur(&reponse, TagErreur::MissingAttribute);
}

// exigence: RFC6241-3-SHOULD-1, RFC6241-4.3-MUST-1
#[test]
fn rpc_illisible() {
    let b = banc(&config_avec(|_| {}));
    for casse in [
        "<rpc message-id=\"1\"",
        "<rpc><get></rpc>",
        "pas du xml",
        "",
    ] {
        let (reponse, brute) = b.brut(1, casse);
        let erreur = verifier_erreur(&reponse, TagErreur::MalformedMessage);
        assert_eq!(
            erreur.type_erreur,
            TypeErreur::Rpc,
            "annexe A : malformed-message"
        );
        assert!(!brute.fermer);
    }
}

// exigence: RFC6241-3.2-MUST-1
#[test]
fn rpc_dtd_refusee() {
    // Une déclaration de type de document dans un <rpc> est refusée.
    let b = banc(&config_avec(|_| {}));
    let message = format!(
        "<!DOCTYPE rpc [<!ENTITY x \"y\">]><rpc xmlns=\"{BASE}\" message-id=\"1\">{GET_CONFIG_RUNNING}</rpc>"
    );
    let (reponse, brute) = b.brut(1, &message);
    let erreurs_recues = erreurs(&reponse);
    assert_eq!(erreurs_recues.len(), 1);
    assert_eq!(erreurs_recues[0].tag, TagErreur::MalformedMessage);
    assert_eq!(erreurs_recues[0].type_erreur, TypeErreur::Rpc);
    assert!(reponse.enfant(Some(BASE), "data").is_none());
    assert!(!brute.fermer);
    verifier_erreur(&reponse, TagErreur::MalformedMessage);
}

// exigence: RFC6241-3-SHOULD-1
#[test]
fn rpc_illisible_base_10_seule() {
    // Contrat §16.4 : en base 1.0 seule, pas de malformed-message ; la session est fermée
    // sans rpc-error.
    let b = banc(&config_avec(|c| c.versions_base = vec![VersionBase::V1_0]));
    for casse in ["<rpc message-id=\"1\"", "pas du xml"] {
        let r = b.proc.traiter(1, casse);
        assert_eq!(r.xml, None, "aucune rpc-error pour {casse:?}");
        assert!(r.fermer);
        assert_eq!(r.tuer_session, None);
    }
    // Un message lisible reste traité normalement.
    let (reponse, brute) = b.rpc(1, "1", GET_CONFIG_RUNNING);
    assert!(erreurs(&reponse).is_empty());
    assert!(!brute.fermer);
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn rpc_operation_inconnue() {
    // Choix (annexe A de RFC 6241) : `operation-not-supported` (type protocol) pour une
    // opération que le serveur n'implémente pas ; `unknown-element` désigne un élément
    // inattendu à l'intérieur d'une structure connue. C'est aussi le tag que le contrat
    // donne aux opérations absentes (commit sans candidate, get-schema sans module).
    let b = banc(&config_avec(|_| {}));
    let (reponse, brute) = b.rpc(1, "9", "<frobnicate/>");
    assert_eq!(attribut(&reponse, "message-id").as_deref(), Some("9"));
    let erreur = verifier_erreur(&reponse, TagErreur::OperationNotSupported);
    assert_eq!(erreur.type_erreur, TypeErreur::Protocol);
    assert!(!brute.fermer);
    assert_eq!(brute.tuer_session, None);
}

// ===========================================================================
// get-config, get (RFC 6241 §7.1, §7.7)
// ===========================================================================

// exigence: BRIEF-BANC-2
#[test]
fn get_config_running() {
    // RFC 6241 §7.1 : la configuration initiale est rendue dans <data>.
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse(GET_CONFIG_RUNNING);
    assert_eq!(reponse.nom, "rpc-reply");
    assert_eq!(reponse.enfants.len(), 1, "seul <data> dans la réponse");
    let data = donnees(&reponse);
    assert_eq!(data.enfants, config_initiale().enfants);
}

// exigence: BRIEF-BANC-2
#[test]
fn get_config_filtre() {
    // RFC 6241 §7.1 et §6 : seule la partie filtrée.
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse(&format!(
        "<get-config><source><running/></source><filter type=\"subtree\">\
<interfaces xmlns=\"{NS_IF}\"><interface><name>e1</name></interface></interfaces></filter></get-config>"
    ));
    let data = donnees(&reponse);
    assert_eq!(noms_interfaces(data), vec!["e1".to_string()]);
    assert_eq!(feuille_de(data, "e1", "mtu").as_deref(), Some("1500"));
    assert!(data.enfant(Some(NS_IF), "systeme").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn get_config_candidate() {
    // RFC 6241 §7.1 : lecture de candidate quand elle existe, erreur quand elle n'existe pas.
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse("<get-config><source><candidate/></source></get-config>");
    assert_eq!(donnees(&reponse).enfants, config_initiale().enfants);
    let sans = banc(&config_avec(|c| c.avec_candidate = false));
    let reponse = sans.reponse("<get-config><source><candidate/></source></get-config>");
    verifier_erreur(&reponse, TagErreur::OperationNotSupported);
}

// exigence: BRIEF-BANC-2
#[test]
fn get_sans_etat() {
    // RFC 6241 §7.7 : <get> rend la configuration ; sans module, aucune donnée d'état.
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse("<get/>");
    let data = donnees(&reponse);
    assert_eq!(data.enfants, config_initiale().enfants);
    // Un filtre de supervision ne retient rien quand aucun module n'est configuré.
    let filtree = b.reponse(&format!(
        "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MON}\"/></filter></get>"
    ));
    assert!(donnees(&filtree).enfants.is_empty());
}

// ===========================================================================
// edit-config, copy-config, delete-config (RFC 6241 §7.2 à §7.4, §8.2)
// ===========================================================================

// exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
#[test]
fn edit_config_ok() {
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse(EDIT_E3);
    verifier_ok(&reponse);
    let apres = b.reponse(GET_CONFIG_RUNNING);
    let data = donnees(&apres);
    assert_eq!(
        noms_interfaces(data),
        vec!["e1".to_string(), "e2".to_string(), "e3".to_string()]
    );
    assert_eq!(feuille_de(data, "e3", "mtu").as_deref(), Some("1200"));
    // Les entrées existantes n'ont pas bougé.
    assert_eq!(feuille_de(data, "e1", "description").as_deref(), Some("un"));
    // candidate non plus (l'écriture est sur running).
    assert_eq!(b.candidate(), config_initiale());
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_config_options() {
    // RFC 6241 §7.2 : default-operation et error-option.
    let b = banc(&config_avec(|_| {}));
    let avant = b.running();
    // Contrat §16.6 : sous `none`, un emplacement existant n'est pas modifié ...
    let existant = "<edit-config><target><running/></target>\
<default-operation>none</default-operation><config>\
<interfaces xmlns=\"urn:nosopensource:test:if\"><interface><name>e1</name><mtu>1</mtu></interface></interfaces>\
</config></edit-config>";
    verifier_ok(&b.reponse(existant));
    assert_eq!(b.running(), avant, "default-operation none ne modifie rien");
    assert_eq!(
        feuille_de(&b.running(), "e1", "mtu").as_deref(),
        Some("1500")
    );
    // ... et un emplacement absent donne data-missing (type application).
    let aucune = EDIT_E3.replace(
        "<config>",
        "<default-operation>none</default-operation><config>",
    );
    let reponse = b.reponse(&aucune);
    let liste = erreurs(&reponse);
    assert_eq!(liste.len(), 1);
    assert_eq!(liste[0].tag, TagErreur::DataMissing);
    assert_eq!(liste[0].type_erreur, TypeErreur::Application);
    assert!(reponse.enfant(Some(BASE), "ok").is_none());
    assert_eq!(b.running(), avant, "rien n'est créé");

    // continue-on-error : l'erreur de la première entrée n'empêche pas la seconde.
    let continuer = "<edit-config><target><running/></target>\
<error-option>continue-on-error</error-option><config xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\
<interfaces xmlns=\"urn:nosopensource:test:if\">\
<interface nc:operation=\"create\"><name>e1</name></interface>\
<interface nc:operation=\"create\"><name>e3</name></interface>\
</interfaces></config></edit-config>";
    let reponse = b.reponse(continuer);
    assert_eq!(reponse.nom, "rpc-reply");
    let liste = erreurs(&reponse);
    assert_eq!(liste.len(), 1);
    assert_eq!(liste[0].tag, TagErreur::DataExists);
    assert!(reponse.enfant(Some(BASE), "ok").is_none());
    assert!(noms_interfaces(&b.running()).contains(&"e3".to_string()));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_config_racine_invalide() {
    // RFC 6241 §7.2 : <config> est obligatoire ; annexe A : missing-element.
    // Contenu qui n'est pas dans un <config> valide : l'erreur est rendue, running intact.
    let b = banc(&config_avec(|_| {}));
    let avant = b.running();
    let reponse = b.reponse("<edit-config><target><running/></target></edit-config>");
    let liste = erreurs(&reponse);
    assert_eq!(liste.len(), 1);
    assert_eq!(liste[0].tag, TagErreur::MissingElement);
    assert_eq!(b.running(), avant);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_config_candidate() {
    // RFC 6241 §8.3 : écriture dans candidate, running ne bouge pas.
    let b = banc(&config_avec(|_| {}));
    let sur_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verifier_ok(&b.reponse(&sur_candidate));
    assert_eq!(b.running(), config_initiale());
    assert!(noms_interfaces(&b.candidate()).contains(&"e3".to_string()));
    // Sans candidate : operation-not-supported.
    let sans = banc(&config_avec(|c| c.avec_candidate = false));
    let reponse = sans.reponse(&sur_candidate);
    verifier_erreur(&reponse, TagErreur::OperationNotSupported);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_running_non_modifiable() {
    // RFC 6241 §8.2 : sans :writable-running, <edit-config> sur running est refusé.
    // Choix du test : operation-not-supported (le contrat ne fixe pas le tag).
    let b = banc(&config_avec(|c| c.running_modifiable = false));
    let reponse = b.reponse(EDIT_E3);
    verifier_erreur(&reponse, TagErreur::OperationNotSupported);
    assert_eq!(b.running(), config_initiale());
    // La lecture reste possible.
    let lecture = b.reponse(GET_CONFIG_RUNNING);
    assert_eq!(donnees(&lecture).enfants, config_initiale().enfants);
}

// exigence: BRIEF-BANC-2
#[test]
fn copy_config_rpc() {
    // RFC 6241 §7.3 : copie de running vers candidate après une modification de running.
    let b = banc(&config_avec(|_| {}));
    verifier_ok(&b.reponse(EDIT_E3));
    let reponse = b.reponse(
        "<copy-config><target><candidate/></target><source><running/></source></copy-config>",
    );
    verifier_ok(&reponse);
    assert_eq!(b.candidate(), b.running());
    assert!(noms_interfaces(&b.candidate()).contains(&"e3".to_string()));
}

// exigence: RFC6241-7.3-MUST-1
#[test]
fn copy_config_meme_source_cible() {
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse(
        "<copy-config><target><running/></target><source><running/></source></copy-config>",
    );
    verifier_erreur(&reponse, TagErreur::InvalidValue);
    assert_eq!(b.running(), config_initiale());
}

// exigence: BRIEF-BANC-2
#[test]
fn delete_config_running() {
    // RFC 6241 §7.4 : running ne se supprime pas.
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse("<delete-config><target><running/></target></delete-config>");
    verifier_erreur(&reponse, TagErreur::OperationNotSupported);
    assert_eq!(b.running(), config_initiale());
}

// ===========================================================================
// Capacités (RFC 6241 §8.2, §8.3 ; RFC 6022 §2)
// ===========================================================================

// exigence: BRIEF-BANC-2
#[test]
fn capacites_annoncees() {
    // RFC 6241 §8.2 (:writable-running) et §8.3 (:candidate)
    for (candidate, modifiable) in [(true, true), (true, false), (false, true), (false, false)] {
        let b = banc(&config_avec(|c| {
            c.avec_candidate = candidate;
            c.running_modifiable = modifiable;
        }));
        let hello = NoeudXml::analyser(&b.proc.hello_serveur(1)).unwrap();
        let caps = capacites(&hello);
        assert_eq!(
            caps.iter().any(|c| c == CAP_CANDIDATE),
            candidate,
            "candidate={candidate} writable-running={modifiable}"
        );
        assert_eq!(
            caps.iter().any(|c| c == CAP_WRITABLE),
            modifiable,
            "candidate={candidate} writable-running={modifiable}"
        );
        // Capacités jamais annoncées en J0.
        for interdite in [
            "confirmed-commit",
            ":validate",
            ":url",
            ":startup",
            ":xpath",
            "rollback-on-error",
        ] {
            assert!(
                !caps.iter().any(|c| c.contains(interdite)),
                "capacité non prévue annoncée : {interdite}"
            );
        }
        assert_eq!(
            caps.len(),
            2 + usize::from(candidate) + usize::from(modifiable)
        );
    }
}

// exigence: RFC6022-2-MUST-1
#[test]
fn capacite_supervision_selon_modules() {
    let sans = banc(&config_avec(|_| {}));
    let hello = NoeudXml::analyser(&sans.proc.hello_serveur(1)).unwrap();
    assert!(!capacites(&hello).iter().any(|c| c.starts_with(NS_MON)));

    let avec = banc(&config_avec(|c| {
        c.modules = vec![module("essai", "2024-01-01")]
    }));
    let hello = NoeudXml::analyser(&avec.proc.hello_serveur(1)).unwrap();
    let supervision: Vec<_> = capacites(&hello)
        .into_iter()
        .filter(|c| c.starts_with(NS_MON))
        .collect();
    assert_eq!(
        supervision.len(),
        1,
        "ietf-netconf-monitoring annoncé une fois"
    );
}

// ===========================================================================
// lock, unlock, commit, close-session, kill-session (RFC 6241 §7.5 à §7.9, §8.3)
// ===========================================================================

// exigence: RFC6241-7.5-MUST-5, RFC6241-7.6-MUST-1
#[test]
fn lock_unlock_ok() {
    let b = banc(&config_avec(|_| {}));
    verifier_ok(&b.reponse("<lock><target><running/></target></lock>"));
    assert_eq!(
        b.magasin
            .lock()
            .unwrap()
            .detenteur_verrou(Datastore::Running),
        Some(1)
    );
    verifier_ok(&b.reponse("<unlock><target><running/></target></unlock>"));
    assert_eq!(
        b.magasin
            .lock()
            .unwrap()
            .detenteur_verrou(Datastore::Running),
        None
    );
    // Déverrouiller sans verrou : une rpc-error.
    let reponse = b.reponse("<unlock><target><running/></target></unlock>");
    verifier_erreur(&reponse, TagErreur::OperationFailed);
}

// exigence: RFC6241-7.5-MUST-1, RFC6241-7.5-MUST-5
#[test]
fn lock_refuse_autre_session() {
    let b = banc(&config_avec(|_| {}));
    verifier_ok(&b.rpc(1, "1", "<lock><target><running/></target></lock>").0);
    let (reponse, _) = b.rpc(2, "2", "<lock><target><running/></target></lock>");
    let erreur = verifier_erreur(&reponse, TagErreur::LockDenied);
    assert!(
        erreur
            .info
            .iter()
            .any(|n| n.nom == "session-id" && n.texte.as_deref() == Some("1"))
    );
    // La session 2 ne peut pas écrire sur running ; la 1 le peut.
    let (reponse, _) = b.rpc(2, "3", EDIT_E3);
    verifier_erreur(&reponse, TagErreur::InUse);
    assert_eq!(b.running(), config_initiale());
    verifier_ok(&b.rpc(1, "4", EDIT_E3).0);
}

// exigence: RFC6241-8.3.4.1-MUST-2
#[test]
fn commit_et_discard() {
    // RFC 6241 §8.3.4 : commit valide candidate dans running ; discard-changes l'abandonne.
    let b = banc(&config_avec(|_| {}));
    let sur_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verifier_ok(&b.reponse(&sur_candidate));
    assert_eq!(b.running(), config_initiale());
    verifier_ok(&b.reponse("<commit/>"));
    assert!(noms_interfaces(&b.running()).contains(&"e3".to_string()));
    assert_eq!(b.running(), b.candidate());

    // discard-changes
    let b = banc(&config_avec(|_| {}));
    verifier_ok(&b.reponse(&sur_candidate));
    verifier_ok(&b.reponse("<discard-changes/>"));
    assert_eq!(b.candidate(), config_initiale());
    assert_eq!(b.running(), config_initiale());

    // Sans candidate : operation-not-supported pour les deux.
    let sans = banc(&config_avec(|c| c.avec_candidate = false));
    verifier_erreur(&sans.reponse("<commit/>"), TagErreur::OperationNotSupported);
    verifier_erreur(
        &sans.reponse("<discard-changes/>"),
        TagErreur::OperationNotSupported,
    );
}

// exigence: RFC6241-8.3.4.1-MUST-1, RFC6241-8.3.4.1-MUST-3
#[test]
fn commit_refuse_si_verrou() {
    let b = banc(&config_avec(|_| {}));
    let sur_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verifier_ok(&b.rpc(1, "1", &sur_candidate).0);
    verifier_ok(&b.rpc(2, "2", "<lock><target><running/></target></lock>").0);
    let (reponse, _) = b.rpc(1, "3", "<commit/>");
    verifier_erreur(&reponse, TagErreur::InUse);
    assert_eq!(b.running(), config_initiale(), "running reste inchangé");
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn commit_refuse_si_candidate_verrouillee() {
    // Contrat §16.2 : commit refusé avec in-use (type protocol) si candidate est verrouillée
    // par une autre session.
    let b = banc(&config_avec(|_| {}));
    let sur_candidate = EDIT_E3.replace("<running/>", "<candidate/>");
    verifier_ok(&b.rpc(1, "1", &sur_candidate).0);
    let (r, _) = b.rpc(2, "2", "<lock><target><candidate/></target></lock>");
    // candidate contient déjà des changements : le verrou est refusé, on les abandonne d'abord.
    assert_eq!(erreurs(&r).len(), 1);
    verifier_ok(&b.rpc(1, "3", "<discard-changes/>").0);
    verifier_ok(
        &b.rpc(2, "4", "<lock><target><candidate/></target></lock>")
            .0,
    );
    let (reponse, _) = b.rpc(1, "5", "<commit/>");
    let erreur = verifier_erreur(&reponse, TagErreur::InUse);
    assert_eq!(erreur.type_erreur, TypeErreur::Protocol);
    assert_eq!(b.running(), config_initiale());
}

// exigence: BRIEF-BANC-2
#[test]
fn close_session() {
    // RFC 6241 §7.8
    let b = banc(&config_avec(|_| {}));
    let (reponse, brute) = b.rpc(1, "7", "<close-session/>");
    verifier_ok(&reponse);
    assert_eq!(attribut(&reponse, "message-id").as_deref(), Some("7"));
    assert!(brute.fermer);
    assert_eq!(brute.tuer_session, None);
}

// exigence: BRIEF-BANC-2
#[test]
fn kill_session() {
    // RFC 6241 §7.9 : la session 2 demande de tuer la session 1.
    let b = banc(&config_avec(|_| {}));
    let (reponse, brute) = b.rpc(
        2,
        "1",
        "<kill-session><session-id>1</session-id></kill-session>",
    );
    verifier_ok(&reponse);
    assert_eq!(brute.tuer_session, Some(1));
    assert!(!brute.fermer);
}

// exigence: BRIEF-BANC-2
#[test]
fn kill_session_soi_meme() {
    // RFC 6241 §7.9 : une session ne se tue pas elle-même (utiliser close-session).
    let b = banc(&config_avec(|_| {}));
    let (reponse, brute) = b.rpc(
        1,
        "1",
        "<kill-session><session-id>1</session-id></kill-session>",
    );
    verifier_erreur(&reponse, TagErreur::InvalidValue);
    assert_eq!(brute.tuer_session, None);
    assert!(!brute.fermer);
}

// ===========================================================================
// get-schema, supervision, YANG library (RFC 6022, RFC 7895, RFC 8525)
// ===========================================================================

fn get_schema(identifiant: &str, complement: &str) -> String {
    format!(
        "<get-schema xmlns=\"{NS_MON}\"><identifier>{identifiant}</identifier>{complement}</get-schema>"
    )
}

fn donnees_schema(reponse: &NoeudXml) -> Option<String> {
    reponse
        .enfants
        .iter()
        .find(|n| n.nom == "data")
        .and_then(|n| n.texte.clone())
}

// exigence: RFC6022-5-MUST-2, RFC6022-5-MUST-4
#[test]
fn get_schema_module_connu() {
    let essai = module("essai", "2024-01-01");
    let b = banc(&config_avec(|c| {
        c.modules = vec![essai.clone(), module("autre", "2023-05-05")];
    }));
    let reponse = b.reponse(&get_schema("essai", ""));
    assert!(erreurs(&reponse).is_empty());
    assert_eq!(donnees_schema(&reponse), Some(essai.texte.clone()));
    // Avec la version et le format explicites.
    let reponse = b.reponse(&get_schema(
        "essai",
        "<version>2024-01-01</version><format>yang</format>",
    ));
    assert_eq!(donnees_schema(&reponse), Some(essai.texte));
    let autre = b.reponse(&get_schema("autre", ""));
    assert_eq!(
        donnees_schema(&autre),
        Some(module("autre", "2023-05-05").texte)
    );
}

// exigence: RFC6022-5-MUST-2
#[test]
fn get_schema_inconnu() {
    let b = banc(&config_avec(|c| {
        c.modules = vec![module("essai", "2024-01-01")]
    }));
    let demandes = [
        get_schema("absent", ""),
        // Version inconnue d'un module connu.
        get_schema("essai", "<version>1999-01-01</version>"),
        // Format autre que yang.
        get_schema("essai", "<format>yin</format>"),
    ];
    for demande in &demandes {
        let reponse = b.reponse(demande);
        let liste = erreurs(&reponse);
        assert_eq!(liste.len(), 1, "{demande}");
        assert_eq!(liste[0].tag, TagErreur::InvalidValue, "{demande}");
        assert_eq!(donnees_schema(&reponse), None, "{demande}");
        verifier_erreur(&reponse, TagErreur::InvalidValue);
    }
}

// exigence: RFC6022-2.1.3-MUST-1
#[test]
fn get_schema_revision_ambigue() {
    // Contrat §13 : sans `version` alors que le module a plusieurs révisions,
    // operation-failed avec l'app-tag data-not-unique (RFC 6022 §3.1).
    let ancien = module("essai", "2023-05-05");
    let recent = module("essai", "2024-01-01");
    let b = banc(&config_avec(|c| {
        c.modules = vec![ancien.clone(), recent.clone()];
    }));
    let erreur = verifier_erreur(
        &b.reponse(&get_schema("essai", "")),
        TagErreur::OperationFailed,
    );
    assert_eq!(erreur.app_tag.as_deref(), Some("data-not-unique"));
    let r1 = b.reponse(&get_schema("essai", "<version>2023-05-05</version>"));
    assert_eq!(donnees_schema(&r1), Some(ancien.texte));
    let r2 = b.reponse(&get_schema("essai", "<version>2024-01-01</version>"));
    assert_eq!(donnees_schema(&r2), Some(recent.texte));
}

// exigence: BRIEF-BANC-2
#[test]
fn get_schema_sans_modules() {
    // Contrat : sans module configuré, l'opération n'existe pas.
    let b = banc(&config_avec(|_| {}));
    let reponse = b.reponse(&get_schema("essai", ""));
    let liste = erreurs(&reponse);
    assert_eq!(liste.len(), 1);
    assert_eq!(liste[0].tag, TagErreur::OperationNotSupported);
    assert_eq!(donnees_schema(&reponse), None);
    verifier_erreur(&reponse, TagErreur::OperationNotSupported);
}

// exigence: RFC6022-2.1.3-MUST-1, RFC6022-5-MUST-2, RFC6022-5-MUST-4
#[test]
fn netconf_state_schemas() {
    // RFC 6022 §2 : une entrée par version de chaque module (identifier, version, format,
    // namespace, location).
    let b = banc(&config_avec(|c| {
        c.modules = vec![
            module("essai", "2024-01-01"),
            module("essai", "2023-05-05"),
            module("autre", "2022-02-02"),
        ];
    }));
    let reponse = b.reponse(&format!(
        "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MON}\"><schemas/></netconf-state></filter></get>"
    ));
    let data = donnees(&reponse);
    let mut schemas = Vec::new();
    descendants(data, "schema", &mut schemas);
    let mut obtenu: Vec<(String, String, String, String, String)> = schemas
        .iter()
        .map(|s| {
            (
                texte_de(s, "identifier"),
                texte_de(s, "version"),
                texte_de(s, "format"),
                texte_de(s, "namespace"),
                texte_de(s, "location"),
            )
        })
        .collect();
    obtenu.sort();
    let entree = |nom: &str, version: &str| {
        (
            nom.to_string(),
            version.to_string(),
            "yang".to_string(),
            format!("urn:test:{nom}"),
            "NETCONF".to_string(),
        )
    };
    let mut attendu = vec![
        entree("essai", "2024-01-01"),
        entree("essai", "2023-05-05"),
        entree("autre", "2022-02-02"),
    ];
    attendu.sort();
    assert_eq!(obtenu, attendu);
    let netconf_state = data.enfant(Some(NS_MON), "netconf-state").unwrap();
    assert_eq!(netconf_state.enfants.len(), 1);
    assert!(data.enfant(Some(NS_IF), "interfaces").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn yang_library_8525() {
    // RFC 8525 §3 : le jeu de modules, avec nom, révision et espace de noms de chacun.
    let b = banc(&config_avec(|c| {
        c.modules = vec![module("essai", "2024-01-01"), module("autre", "2022-02-02")];
    }));
    let reponse = b.reponse(&format!(
        "<get><filter type=\"subtree\"><yang-library xmlns=\"{NS_YL}\"/></filter></get>"
    ));
    let data = donnees(&reponse);
    let bibliotheque = data
        .enfant(Some(NS_YL), "yang-library")
        .expect("yang-library");
    let mut modules = Vec::new();
    descendants(bibliotheque, "module", &mut modules);
    let mut obtenu: Vec<(String, String, String)> = modules
        .iter()
        .map(|m| {
            (
                texte_de(m, "name"),
                texte_de(m, "revision"),
                texte_de(m, "namespace"),
            )
        })
        .collect();
    obtenu.sort();
    assert_eq!(
        obtenu,
        vec![
            (
                "autre".to_string(),
                "2022-02-02".to_string(),
                "urn:test:autre".to_string()
            ),
            (
                "essai".to_string(),
                "2024-01-01".to_string(),
                "urn:test:essai".to_string()
            ),
        ]
    );
    assert!(data.enfant(Some(NS_IF), "interfaces").is_none());
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn modules_state_7895() {
    // RFC 7895 §2 : module-set-id et une entrée par révision de chaque module.
    let b = banc(&config_avec(|c| {
        c.modules = vec![module("essai", "2024-01-01"), module("essai", "2023-05-05")];
    }));
    let reponse = b.reponse(&format!(
        "<get><filter type=\"subtree\"><modules-state xmlns=\"{NS_YL}\"/></filter></get>"
    ));
    let data = donnees(&reponse);
    let etat = data
        .enfant(Some(NS_YL), "modules-state")
        .expect("modules-state");
    assert!(
        !texte_de(etat, "module-set-id").is_empty(),
        "module-set-id présent et non vide"
    );
    let mut modules = etat.enfants_nommes(Some(NS_YL), "module");
    assert_eq!(modules.len(), 2);
    modules.sort_by_key(|m| texte_de(m, "revision"));
    assert_eq!(texte_de(modules[0], "name"), "essai");
    assert_eq!(texte_de(modules[0], "revision"), "2023-05-05");
    assert_eq!(texte_de(modules[1], "revision"), "2024-01-01");
    for m in &modules {
        assert_eq!(texte_de(m, "namespace"), "urn:test:essai");
        assert_eq!(texte_de(m, "conformance-type"), "implement");
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn get_avec_modules_ajoute_les_etats() {
    // Contrat : avec des modules, <get> rend en plus les trois sous-arbres calculés.
    let b = banc(&config_avec(|c| {
        c.modules = vec![module("essai", "2024-01-01")]
    }));
    let reponse = b.reponse("<get/>");
    let data = donnees(&reponse);
    assert!(data.enfant(Some(NS_MON), "netconf-state").is_some());
    assert!(data.enfant(Some(NS_YL), "yang-library").is_some());
    assert!(data.enfant(Some(NS_YL), "modules-state").is_some());
    assert_eq!(
        noms_interfaces(data),
        vec!["e1".to_string(), "e2".to_string()]
    );
    // get-config, lui, ne rend que la configuration.
    let config = b.reponse(GET_CONFIG_RUNNING);
    assert_eq!(donnees(&config).enfants, config_initiale().enfants);
}

// ===========================================================================
// Simulateur de bout en bout par SSH
// ===========================================================================

// exigence: RFC6242-4.1-MUST-1, RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-10, RFC6242-3-SHOULD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_hello_et_get_config() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    assert_eq!(sim.nom(), "sim-test");
    assert_eq!(sim.adresse().ip().to_string(), "127.0.0.1");
    assert_ne!(sim.adresse().port(), 0, "le port réel est rendu");
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    // Le client lit le <hello> du serveur (terminé par ]]>]]>) avant d'envoyer le sien :
    // le serveur n'attend pas celui du client.
    let mut session = ouvrir_session(connexion, &[CAP_10, CAP_11]).await;
    assert_eq!(session.version, VersionBase::V1_1);
    assert!(session.id > 0);
    assert!(session.caps.iter().any(|c| c == CAP_11));
    assert_eq!(session.caps, sim.capacites());
    let reponse = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(donnees(&reponse).enfants, config_initiale().enfants);
    assert_eq!(sim.sessions_ouvertes(), 1);
    session.deconnecter().await;
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

// exigence: RFC6242-4.1-MUST-1, RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_base_10_seulement() {
    let (mut config, utilisateur, mdp) = config_mdp();
    config.versions_base = vec![VersionBase::V1_0];
    let sim = demarrer(config).await;
    assert!(!sim.capacites().iter().any(|c| c == CAP_11));
    assert!(sim.capacites().iter().any(|c| c == CAP_10));
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    // Le client annonce les deux versions ; la version commune est 1.0.
    let mut session = ouvrir_session(connexion, &[CAP_10, CAP_11]).await;
    assert!(!session.caps.iter().any(|c| c == CAP_11));
    assert_eq!(session.version, VersionBase::V1_0);
    // L'échange se fait en ]]>]]> : le lecteur du test ne comprend rien d'autre.
    let reponse = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(donnees(&reponse).enfants, config_initiale().enfants);
    session.deconnecter().await;
    sim.arreter().await;
}

// exigence: RFC6242-6-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_mauvais_mot_de_passe() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    // Mauvais mot de passe.
    let mut connexion = connecter(sim.adresse()).await;
    let resultat = connexion
        .handle
        .authenticate_password(&utilisateur, format!("{mdp}x"))
        .await
        .unwrap();
    assert!(!resultat.success());
    // Mauvais utilisateur, bon mot de passe.
    let mut connexion = connecter(sim.adresse()).await;
    let resultat = connexion
        .handle
        .authenticate_password(format!("{utilisateur}x"), &mdp)
        .await
        .unwrap();
    assert!(!resultat.success());
    // Aucune session NETCONF n'a été ouverte, aucun message n'a été journalisé.
    assert_eq!(sim.sessions_ouvertes(), 0);
    assert!(sim.journal().is_empty());
    // Le bon couple, lui, passe.
    let _bonne = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    sim.arreter().await;
}

// exigence: RFC6242-6-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_cle_publique() {
    let autorisee = cle_ed25519();
    let autre = cle_ed25519();
    let (utilisateur, _) = identifiants();
    let config = {
        let (mut config, _, _) = config_mdp();
        config.authentification = Authentification::ClesPubliques {
            utilisateur: utilisateur.clone(),
            cles_openssh: vec![autorisee.public_key().to_openssh().unwrap()],
        };
        config
    };
    let sim = demarrer(config).await;
    // Clé autorisée.
    let mut connexion = connecter(sim.adresse()).await;
    let resultat = connexion
        .handle
        .authenticate_publickey(&utilisateur, avec_hash(autorisee.clone()))
        .await
        .unwrap();
    assert!(resultat.success());
    let mut session = ouvrir_session(connexion, &[CAP_11]).await;
    let reponse = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(donnees(&reponse).enfants, config_initiale().enfants);
    session.deconnecter().await;
    // Autre clé : refusée.
    let mut connexion = connecter(sim.adresse()).await;
    let resultat = connexion
        .handle
        .authenticate_publickey(&utilisateur, avec_hash(autre))
        .await
        .unwrap();
    assert!(!resultat.success());
    // Bonne clé, mauvais utilisateur : refusée.
    let mut connexion = connecter(sim.adresse()).await;
    let resultat = connexion
        .handle
        .authenticate_publickey(format!("{utilisateur}x"), avec_hash(autorisee))
        .await
        .unwrap();
    assert!(!resultat.success());
    // Le mot de passe n'est pas un moyen d'entrer avec cette configuration.
    let mut connexion = connecter(sim.adresse()).await;
    let resultat = connexion
        .handle
        .authenticate_password(&utilisateur, "nimporte-quoi")
        .await
        .unwrap();
    assert!(!resultat.success());
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_empreinte() {
    let (config, _, _) = config_mdp();
    let sim = demarrer(config).await;
    let empreinte = sim.empreinte_cle_hote();
    assert!(empreinte.starts_with("SHA256:"));
    assert!(!empreinte.contains('='), "base64 sans remplissage");
    assert_eq!(empreinte, sim.empreinte_cle_hote());
    let connexion = connecter(sim.adresse()).await;
    assert_eq!(connexion.empreinte_vue(), empreinte);
    // Un autre simulateur à clé générée a une autre empreinte.
    let (config, _, _) = config_mdp();
    let autre = demarrer(config).await;
    assert_ne!(autre.empreinte_cle_hote(), empreinte);
    autre.arreter().await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_cle_hote_partagee() {
    let cle = Arc::new(CleHotePartagee::generer().unwrap());
    let empreinte = cle.empreinte();
    assert!(empreinte.starts_with("SHA256:"));
    let mut sims = Vec::new();
    for _ in 0..2 {
        let (mut config, _, _) = config_mdp();
        config.cle_hote = CleHote::Partagee(Arc::clone(&cle));
        sims.push(demarrer(config).await);
    }
    for sim in &sims {
        assert_eq!(sim.empreinte_cle_hote(), empreinte);
        let connexion = connecter(sim.adresse()).await;
        assert_eq!(connexion.empreinte_vue(), empreinte);
    }
    assert_ne!(sims[0].adresse(), sims[1].adresse());
    for sim in sims {
        sim.arreter().await;
    }
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demarrage_cle_hote_illisible() {
    let chemin: PathBuf = std::env::temp_dir().join(format!("nos-cle-absente-{}", aleatoire()));
    let charge = CleHotePartagee::charger(&chemin);
    assert!(matches!(
        charge,
        Err(ErreurSimulateur::CleHote { chemin: Some(ref c), .. }) if *c == chemin
    ));
    let (mut config, _, _) = config_mdp();
    config.cle_hote = CleHote::Fichier(chemin.clone());
    let resultat = Simulateur::demarrer(config).await;
    assert!(matches!(
        resultat,
        Err(ErreurSimulateur::CleHote { chemin: Some(ref c), .. }) if *c == chemin
    ));
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demarrage_configuration_invalide() {
    // Contrat §13 : une configuration initiale dont la racine n'est pas <data>.
    let (mut config, _, _) = config_mdp();
    config.config_initiale = Some(Arc::new(
        NoeudXml::analyser(&format!("<config xmlns=\"{BASE}\"/>")).unwrap(),
    ));
    let resultat = Simulateur::demarrer(config).await;
    assert!(matches!(
        resultat,
        Err(ErreurSimulateur::Configuration { .. })
    ));
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn demarrage_ecoute_impossible() {
    let (config, _, _) = config_mdp();
    let premier = demarrer(config).await;
    let (mut config, _, _) = config_mdp();
    config.ecoute = premier.adresse();
    let resultat = Simulateur::demarrer(config).await;
    assert!(matches!(
        resultat,
        Err(ErreurSimulateur::Ecoute { adresse, .. }) if adresse == premier.adresse()
    ));
    premier.arreter().await;
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_trame_invalide_ferme() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    let mut session = ouvrir_session(connexion, &[CAP_10, CAP_11]).await;
    assert_eq!(session.version, VersionBase::V1_1);
    // La session fonctionne, puis un en-tête de bloc invalide arrive.
    let reponse = session.rpc(GET_CONFIG_RUNNING).await;
    assert!(erreurs(&reponse).is_empty());
    assert!(session.flux.envoyer(b"\n#xyz\n").await);
    assert!(
        session.flux.attendre_fermeture().await,
        "le simulateur doit fermer le canal"
    );
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

// exigence: RFC6242-5-MUST-1, RFC6242-5-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_close_session_ferme() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    let mut session = ouvrir_session(connexion, &[CAP_10, CAP_11]).await;
    // close-session et, dans le même envoi, un autre rpc : il ne doit pas être traité.
    let version = session.version;
    let close = SessionBrute::message_rpc("1", "<close-session/>");
    let suivant = SessionBrute::message_rpc("2", GET_CONFIG_RUNNING);
    let mut octets = encoder(version, &close);
    octets.extend(encoder(version, &suivant));
    assert!(session.flux.envoyer(&octets).await);
    let premier = match session.flux.lire(version).await {
        Lecture::Message(m) => NoeudXml::analyser(&m).unwrap(),
        autre => panic!("réponse à close-session attendue : {autre:?}"),
    };
    verifier_ok(&premier);
    assert_eq!(attribut(&premier, "message-id").as_deref(), Some("1"));
    // Ensuite le canal est fermé, sans réponse au second rpc.
    match session.flux.lire(version).await {
        Lecture::Ferme => {}
        autre => panic!("canal fermé attendu, obtenu {autre:?}"),
    }
    attendre_sessions(&sim, 0).await;
    let journal = sim.journal();
    assert!(
        !journal.iter().any(|m| m.sens == Sens::Envoye
            && m.session_id == session.id
            && attribut(&NoeudXml::analyser(&m.xml).unwrap(), "message-id").as_deref()
                == Some("2")),
        "le rpc suivant close-session ne doit pas recevoir de réponse"
    );
    sim.arreter().await;
}

// exigence: RFC6241-7.5-MUST-1, RFC6241-2.1-MUST-2
// RFC 6241 §7.9 (kill-session) : les verrous de la session tuée sont libérés.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_kill_session() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let mut premiere = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_11],
    )
    .await;
    let mut seconde = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_11],
    )
    .await;
    assert_ne!(premiere.id, seconde.id);
    // La première tient le verrou de running ; la seconde ne l'obtient pas.
    let verrou = "<lock><target><running/></target></lock>";
    verifier_ok(&premiere.rpc(verrou).await);
    let refus = seconde.rpc(verrou).await;
    let erreur = verifier_erreur(&refus, TagErreur::LockDenied);
    let id_premiere = premiere.id.to_string();
    assert!(
        erreur
            .info
            .iter()
            .any(|n| n.nom == "session-id" && n.texte.as_deref() == Some(id_premiere.as_str()))
    );
    // La seconde tue la première.
    let kill = format!("<kill-session><session-id>{id_premiere}</session-id></kill-session>");
    verifier_ok(&seconde.rpc(&kill).await);
    assert!(
        premiere.flux.attendre_fermeture().await,
        "la session tuée doit être fermée"
    );
    // Ses verrous sont libérés : le lock de la seconde réussit (avec reprises courtes
    // le temps que le simulateur termine le nettoyage).
    let limite = tokio::time::Instant::now() + DELAI;
    loop {
        let reponse = seconde.rpc(verrou).await;
        if erreurs(&reponse).is_empty() {
            verifier_ok(&reponse);
            break;
        }
        assert!(tokio::time::Instant::now() < limite, "verrou jamais libéré");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    attendre_sessions(&sim, 1).await;
    seconde.deconnecter().await;
    sim.arreter().await;
}

// exigence: RFC6241-8.1-MUST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_session_ids_distincts() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let mut sessions = Vec::new();
    for _ in 0..3 {
        let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
        let mut session = ouvrir_session(connexion, &[CAP_10, CAP_11]).await;
        // Une première opération garantit que la session est bien établie.
        verifier_ok_ou_donnees(&session.rpc(GET_CONFIG_RUNNING).await);
        sessions.push(session);
    }
    let mut ids: Vec<u32> = sessions.iter().map(|s| s.id).collect();
    assert!(ids.iter().all(|id| *id > 0), "identifiants non nuls");
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 3, "trois identifiants différents");
    assert_eq!(sim.sessions_ouvertes(), 3);
    // Une session qui se ferme sort du décompte.
    let derniere = sessions.pop().unwrap();
    derniere.deconnecter().await;
    attendre_sessions(&sim, 2).await;
    for s in sessions {
        s.deconnecter().await;
    }
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

fn verifier_ok_ou_donnees(reponse: &NoeudXml) {
    assert!(erreurs(reponse).is_empty());
    assert!(reponse.enfant(Some(BASE), "data").is_some());
}

// exigence: RFC6241-8.1-MUST-8
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_hello_client_session_id() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    let mut flux = Flux::ouvrir(&connexion.handle).await;
    assert!(matches!(
        flux.lire(VersionBase::V1_0).await,
        Lecture::Message(_)
    ));
    let hello = hello_xml(&[CAP_10, CAP_11], Some("5"));
    assert!(flux.envoyer(&encoder(VersionBase::V1_0, &hello)).await);
    assert!(
        flux.attendre_fermeture().await,
        "le serveur doit terminer la session"
    );
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_hello_sans_version_commune() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    let mut flux = Flux::ouvrir(&connexion.handle).await;
    assert!(matches!(
        flux.lire(VersionBase::V1_0).await,
        Lecture::Message(_)
    ));
    let hello = hello_xml(&["urn:ietf:params:netconf:base:2.0"], None);
    assert!(flux.envoyer(&encoder(VersionBase::V1_0, &hello)).await);
    assert!(
        flux.attendre_fermeture().await,
        "le serveur ne continue pas sans version commune"
    );
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_delai_hello() {
    let (mut config, utilisateur, mdp) = config_mdp();
    // Le délai court depuis l'ouverture du sous-système (contrat §16.3).
    config.delai_hello = Duration::from_secs(1);
    let sim = demarrer(config).await;
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    let mut flux = Flux::ouvrir(&connexion.handle).await;
    assert!(matches!(
        flux.lire(VersionBase::V1_0).await,
        Lecture::Message(_)
    ));
    // Le client ne répond pas : le serveur ferme après le délai du <hello>.
    assert!(flux.attendre_fermeture().await);
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_message_trop_grand_ferme() {
    // Contrat §16.5 : un message plus grand que taille_max_message ferme la session,
    // en 1.0 comme en 1.1.
    for versions in [
        vec![VersionBase::V1_0],
        vec![VersionBase::V1_0, VersionBase::V1_1],
    ] {
        let en_11 = versions.contains(&VersionBase::V1_1);
        let (mut config, utilisateur, mdp) = config_mdp();
        config.versions_base = versions;
        config.taille_max_message = 2000;
        let sim = demarrer(config).await;
        let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
        let mut session = ouvrir_session(connexion, &[CAP_10, CAP_11]).await;
        assert_eq!(session.version == VersionBase::V1_1, en_11);
        // Un petit message passe.
        let reponse = session.rpc(GET_CONFIG_RUNNING).await;
        assert!(erreurs(&reponse).is_empty());
        // Un message de plus de 2 000 octets ferme la session, sans réponse.
        let grand = SessionBrute::message_rpc(
            "99",
            &format!("{GET_CONFIG_RUNNING}<!-- {} -->", "a".repeat(3000)),
        );
        assert!(grand.len() > 2000);
        let version = session.version;
        assert!(session.flux.envoyer(&encoder(version, &grand)).await);
        assert!(
            session.flux.attendre_fermeture().await,
            "le simulateur doit fermer la session (1.1 : {en_11})"
        );
        attendre_sessions(&sim, 0).await;
        sim.arreter().await;
    }
}

// exigence: RFC6241-3-SHOULD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_base_10_message_illisible_ferme() {
    // Contrat §16.4 : en base 1.0 seule, malformed-message est interdit (annexe A) ;
    // un message illisible ferme la session sans rpc-error.
    let (mut config, utilisateur, mdp) = config_mdp();
    config.versions_base = vec![VersionBase::V1_0];
    let sim = demarrer(config).await;
    let connexion = connexion_mdp(sim.adresse(), &utilisateur, &mdp).await;
    let mut session = ouvrir_session(connexion, &[CAP_10]).await;
    assert_eq!(session.version, VersionBase::V1_0);
    let reponse = session.rpc(GET_CONFIG_RUNNING).await;
    assert!(erreurs(&reponse).is_empty());
    assert!(
        session
            .flux
            .envoyer(&encoder(VersionBase::V1_0, "<rpc message-id=\"2\""))
            .await
    );
    assert!(
        session.flux.attendre_fermeture().await,
        "la session doit être fermée"
    );
    assert!(
        session.flux.tampon.is_empty(),
        "aucune rpc-error ne doit être envoyée"
    );
    attendre_sessions(&sim, 0).await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_messages() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    assert!(sim.journal().is_empty());
    let mut session = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_10, CAP_11],
    )
    .await;
    let id = session.id;
    let _ = session.rpc(GET_CONFIG_RUNNING).await;
    let journal = attendre_journal(&sim, |j| {
        j.iter()
            .any(|m| m.sens == Sens::Envoye && m.xml.contains("rpc-reply"))
    })
    .await;
    let recu = journal
        .iter()
        .find(|m| m.sens == Sens::Recu && m.xml.contains("get-config"))
        .expect("le rpc reçu est journalisé");
    let envoye = journal
        .iter()
        .find(|m| m.sens == Sens::Envoye && m.xml.contains("rpc-reply"))
        .expect("la réponse envoyée est journalisée");
    assert_eq!(recu.session_id, id);
    assert_eq!(envoye.session_id, id);
    let arbre_recu = NoeudXml::analyser(&recu.xml).unwrap();
    let arbre_envoye = NoeudXml::analyser(&envoye.xml).unwrap();
    assert_eq!(arbre_recu.nom, "rpc");
    assert_eq!(attribut(&arbre_recu, "message-id").as_deref(), Some("1"));
    assert_eq!(arbre_envoye.nom, "rpc-reply");
    assert_eq!(attribut(&arbre_envoye, "message-id").as_deref(), Some("1"));
    assert!(recu.instant_ms <= envoye.instant_ms);
    // Le journal passe par YAML sans perte.
    let yaml = journal_vers_yaml(&journal);
    assert_eq!(journal_depuis_yaml(&yaml), Ok(journal.clone()));
    // vider_journal efface tout.
    sim.vider_journal();
    assert!(sim.journal().is_empty());
    session.deconnecter().await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_desactive() {
    let (mut config, utilisateur, mdp) = config_mdp();
    config.journaliser = false;
    let sim = demarrer(config).await;
    let mut session = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_11],
    )
    .await;
    let _ = session.rpc(GET_CONFIG_RUNNING).await;
    assert!(sim.journal().is_empty());
    session.deconnecter().await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_octets_recus() {
    // Le message reçu porte dans `octets` la trame exacte envoyée par le client.
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let mut session = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_10, CAP_11],
    )
    .await;
    assert_eq!(session.version, VersionBase::V1_1);
    let message = SessionBrute::message_rpc("77", GET_CONFIG_RUNNING);
    let trame = encoder(VersionBase::V1_1, &message);
    assert!(trame.starts_with(b"\n#"));
    assert!(session.flux.envoyer(&trame).await);
    let reponse = match session.flux.lire(VersionBase::V1_1).await {
        Lecture::Message(m) => m,
        autre => panic!("réponse attendue : {autre:?}"),
    };
    let journal = attendre_journal(&sim, |j| {
        j.iter().any(|m| m.sens == Sens::Envoye && m.xml == reponse)
    })
    .await;
    let recu = journal
        .iter()
        .find(|m| m.sens == Sens::Recu && m.xml == message)
        .expect("message reçu journalisé tel quel");
    assert_eq!(recu.octets, trame, "octets reçus, trames comprises");
    let envoye = journal
        .iter()
        .find(|m| m.sens == Sens::Envoye && m.xml == reponse)
        .expect("réponse journalisée");
    let mut tampon = envoye.octets.clone();
    assert!(envoye.octets.starts_with(b"\n#"));
    assert!(envoye.octets.ends_with(b"\n##\n"));
    assert_eq!(extraire(VersionBase::V1_1, &mut tampon), Some(reponse));
    assert!(tampon.is_empty());
    session.deconnecter().await;
    sim.arreter().await;
}

// exigence: RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_octets_recus_10() {
    // Même chose en trames 1.0 : le message suivi de ]]>]]>.
    let (mut config, utilisateur, mdp) = config_mdp();
    config.versions_base = vec![VersionBase::V1_0];
    let sim = demarrer(config).await;
    let mut session = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_10],
    )
    .await;
    let message = SessionBrute::message_rpc("78", GET_CONFIG_RUNNING);
    assert!(
        session
            .flux
            .envoyer(&encoder(VersionBase::V1_0, &message))
            .await
    );
    let reponse = match session.flux.lire(VersionBase::V1_0).await {
        Lecture::Message(m) => m,
        autre => panic!("réponse attendue : {autre:?}"),
    };
    let journal = attendre_journal(&sim, |j| {
        j.iter().any(|m| m.sens == Sens::Envoye && m.xml == reponse)
    })
    .await;
    let recu = journal
        .iter()
        .find(|m| m.sens == Sens::Recu && m.xml == message)
        .expect("message reçu journalisé");
    assert_eq!(recu.octets, format!("{message}]]>]]>").into_bytes());
    let envoye = journal
        .iter()
        .find(|m| m.sens == Sens::Envoye && m.xml == reponse)
        .expect("réponse journalisée");
    assert_eq!(envoye.octets, format!("{reponse}]]>]]>").into_bytes());
    session.deconnecter().await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remplacer_config() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    assert_eq!(
        sim.config(Datastore::Running).enfants,
        config_initiale().enfants
    );
    let nouvelle = NoeudXml::analyser(&format!(
        "<data xmlns=\"{BASE}\"><interfaces xmlns=\"{NS_IF}\"><interface><name>e7</name><mtu>77</mtu></interface></interfaces></data>"
    ))
    .unwrap();
    sim.remplacer_config(Datastore::Running, nouvelle.clone());
    assert_eq!(sim.config(Datastore::Running), nouvelle);
    // Une session voit la nouvelle configuration.
    let mut session = ouvrir_session(
        connexion_mdp(sim.adresse(), &utilisateur, &mdp).await,
        &[CAP_11],
    )
    .await;
    let reponse = session.rpc(GET_CONFIG_RUNNING).await;
    assert_eq!(donnees(&reponse).enfants, nouvelle.enfants);
    // Une racine qui n'est pas <data> est sans effet.
    sim.remplacer_config(Datastore::Running, NoeudXml::element(Some(BASE), "config"));
    assert_eq!(sim.config(Datastore::Running), nouvelle);
    // candidate n'a pas changé.
    assert_eq!(
        sim.config(Datastore::Candidate).enfants,
        config_initiale().enfants
    );
    session.deconnecter().await;
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remplacer_config_sans_candidate() {
    let (mut config, _, _) = config_mdp();
    config.avec_candidate = false;
    let sim = demarrer(config).await;
    let vide = sim.config(Datastore::Candidate);
    assert_eq!(vide.nom, "data");
    assert!(vide.enfants.is_empty());
    sim.remplacer_config(
        Datastore::Candidate,
        NoeudXml::element(Some(BASE), "data").avec_enfant(NoeudXml::element(Some(NS_IF), "x")),
    );
    assert!(sim.config(Datastore::Candidate).enfants.is_empty());
    assert!(!sim.capacites().iter().any(|c| c == CAP_CANDIDATE));
    sim.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn arreter_ferme_ecoute_et_sessions() {
    let (config, utilisateur, mdp) = config_mdp();
    let sim = demarrer(config).await;
    let adresse = sim.adresse();
    let mut session =
        ouvrir_session(connexion_mdp(adresse, &utilisateur, &mdp).await, &[CAP_11]).await;
    let _ = session.rpc(GET_CONFIG_RUNNING).await;
    sim.arreter().await;
    // Les sessions ouvertes sont fermées.
    assert!(session.flux.attendre_fermeture().await);
    // Le port n'accepte plus de connexion (attente jusqu'à 1 s).
    let limite = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut refuse = false;
    while tokio::time::Instant::now() < limite {
        let essai = tokio::time::timeout(DELAI, tokio::net::TcpStream::connect(adresse))
            .await
            .expect("délai de connexion");
        if essai.is_err() {
            refuse = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(refuse, "le port doit être fermé");
}
