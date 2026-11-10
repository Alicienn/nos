//! Client NETCONF de test (SSH, RFC 6242 ; opérations de RFC 6241).
//!
//! Contrat de WP017. Ce client a **son propre**
//! code de trames : il ne réutilise pas celui du simulateur, pour que l'un vérifie l'autre.
//! Une `<rpc-error>` n'est **pas** une [`ErreurClient`] : elle est dans
//! [`ReponseRpc::erreurs`].

use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::client;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};
use thiserror::Error;

use crate::sim_netconf::{MessageJournal, Sens, VersionBase};
use crate::sim_store::{
    Datastore, ErreurRpc, ErreurXml, NS_NETCONF_BASE, NoeudXml, OperationDefaut, OptionErreur,
    Severite,
};

/// Fin de message de la base 1.0 (RFC 6242 §4.3).
const FIN_10: &[u8] = b"]]>]]>";
/// Taille maximale d'un message reçu, en octets (protège la mémoire du client).
const TAILLE_MAX_MESSAGE: usize = 256 * 1024 * 1024;

/// Secret de connexion. `Debug` masque les valeurs (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    /// Mot de passe.
    MotDePasse(String),
    /// Chemin d'un fichier de clé privée.
    ClePrivee(PathBuf),
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::MotDePasse(_) => f.write_str("MotDePasse(\"***\")"),
            Secret::ClePrivee(_) => f.write_str("ClePrivee(\"***\")"),
        }
    }
}

/// Politique de vérification de la clé d'hôte du serveur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolitiqueCleHote {
    /// Accepte n'importe quelle clé (banc et simulateurs seulement).
    AccepterTout,
    /// N'accepte que la clé dont l'empreinte est `SHA256:<base64 sans =>`.
    Empreinte(String),
}

/// Paramètres d'une connexion NETCONF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParametresConnexion {
    /// Nom ou adresse de l'hôte.
    pub hote: String,
    /// Port TCP.
    pub port: u16,
    /// Nom d'utilisateur.
    pub utilisateur: String,
    /// Secret (jamais affiché).
    pub secret: Secret,
    /// Vérification de la clé d'hôte.
    pub cle_hote: PolitiqueCleHote,
    /// Délai maximal de connexion et de chaque échange.
    pub delai: Duration,
    /// Versions de base annoncées dans le `<hello>`.
    pub versions: Vec<VersionBase>,
}

/// Options de `<edit-config>`. `Default` (dérivé) : `Merge` et `StopOnError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptionsEdition {
    /// `default-operation`.
    pub operation_defaut: OperationDefaut,
    /// `error-option`.
    pub option_erreur: OptionErreur,
}

/// Réponse à un RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReponseRpc {
    /// `message-id` de la réponse.
    pub message_id: String,
    /// `true` si et seulement si la réponse ne contient **aucune** `<rpc-error>` de sévérité
    /// `error` : `<ok/>` seul, `<data>` seul, ou même une réponse vide (ni `<ok/>` ni
    /// `<data>`, par exemple un `<rpc-reply>` à contenu propre à une opération) donnent
    /// `true`. Une `<rpc-error>` de sévérité `warning` ne rend pas `ok` faux (elle reste
    /// dans `erreurs`).
    pub ok: bool,
    /// Les `<rpc-error>` de la réponse (une erreur de protocole n'est pas une erreur du client).
    pub erreurs: Vec<ErreurRpc>,
    /// L'élément `<data>` d'un `get` ou `get-config`.
    pub donnees: Option<NoeudXml>,
    /// Le texte brut de la réponse, sans les trames.
    pub brut: String,
}

/// Point d'entrée du client.
#[derive(Debug)]
pub struct ClientNetconf;

impl ClientNetconf {
    /// Ouvre une session NETCONF : connexion SSH, sous-système `netconf`, échange des
    /// `<hello>`, choix de la version de base (RFC 6242 §3, §4.1).
    ///
    /// # Erreurs
    ///
    /// [`ErreurClient`] : connexion refusée, authentification refusée, clé d'hôte refusée,
    /// `<hello>` invalide, délai dépassé.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::client_netconf::{
    ///     ClientNetconf, ParametresConnexion, PolitiqueCleHote, Secret,
    /// };
    /// use nos_testkit::sim_netconf::VersionBase;
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let session = ClientNetconf::connecter(ParametresConnexion {
    ///     hote: "127.0.0.1".into(),
    ///     port: 830,
    ///     utilisateur: std::env::var("NOS_SIM_UTILISATEUR")?,
    ///     secret: Secret::MotDePasse(std::env::var("NOS_SIM_MOT_DE_PASSE")?),
    ///     cle_hote: PolitiqueCleHote::AccepterTout,
    ///     delai: Duration::from_secs(10),
    ///     versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    /// })
    /// .await?;
    /// println!("session {}", session.id_session());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connecter(
        parametres: ParametresConnexion,
    ) -> Result<SessionNetconf, ErreurClient> {
        let delai = parametres.delai;
        match tokio::time::timeout(delai, etablir(parametres)).await {
            Ok(resultat) => resultat,
            Err(_) => Err(ErreurClient::Delai {
                operation: "connexion".to_string(),
                duree: delai,
            }),
        }
    }
}

/// Session NETCONF ouverte. Les méthodes réseau sont `async`.
pub struct SessionNetconf {
    handle: client::Handle<Poignee>,
    canal: CanalNetconf,
    id: u32,
    capacites: Vec<String>,
    version: VersionBase,
    delai: Duration,
    prochain_id: u64,
    journal: Vec<MessageJournal>,
    debut: Instant,
}

impl SessionNetconf {
    /// Identifiant de session donné par le serveur dans son `<hello>`.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _id = session.id_session();
    /// # }
    /// ```
    pub fn id_session(&self) -> u32 {
        self.id
    }

    /// Capacités annoncées par le serveur.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _a_candidate = session
    ///     .capacites_serveur()
    ///     .iter()
    ///     .any(|c| c.contains(":candidate"));
    /// # }
    /// ```
    pub fn capacites_serveur(&self) -> &[String] {
        &self.capacites
    }

    /// Version de base négociée.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _version = session.version_base();
    /// # }
    /// ```
    pub fn version_base(&self) -> VersionBase {
        self.version
    }

    /// Envoie un RPC : `contenu` est placé dans `<rpc message-id="...">`, le `message-id` de
    /// la réponse est vérifié.
    ///
    /// # Erreurs
    ///
    /// [`ErreurClient`] ; en particulier [`ErreurClient::MessageIdIncoherent`]. Une
    /// `<rpc-error>` du serveur est dans `ReponseRpc::erreurs`, pas ici.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.rpc("<get/>").await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rpc(&mut self, contenu: &str) -> Result<ReponseRpc, ErreurClient> {
        self.prochain_id += 1;
        let id = self.prochain_id.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\">{contenu}</rpc>");
        let brut = self.echanger(&message, "réponse").await?;
        let reponse = lire_reponse(&brut)?;
        if reponse.message_id != id {
            return Err(ErreurClient::MessageIdIncoherent {
                attendu: id,
                recu: reponse.message_id,
            });
        }
        Ok(reponse)
    }

    /// Envoie un message tel quel (trames ajoutées, rien d'autre) et renvoie la réponse brute.
    ///
    /// Sert aux tests de messages invalides.
    ///
    /// # Erreurs
    ///
    /// [`ErreurClient::Trame`], [`ErreurClient::Delai`], [`ErreurClient::SessionFermee`].
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let brut = session.rpc_brut("<rpc/>").await?;
    /// assert!(brut.contains("rpc-reply"));
    /// # Ok(())
    /// # }
    /// ```
    pub async fn rpc_brut(&mut self, message: &str) -> Result<String, ErreurClient> {
        self.echanger(message, "réponse").await
    }

    /// `<get-config>` (RFC 6241 §7.1) avec un filtre de sous-arbre facultatif (contenu de
    /// `<filter type="subtree">`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.get_config(Datastore::Running, None).await?;
    /// assert!(reponse.donnees.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_config(
        &mut self,
        ds: Datastore,
        filtre: Option<&str>,
    ) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!(
            "<get-config><source><{}/></source>{}</get-config>",
            nom_datastore(ds),
            xml_filtre(filtre)
        );
        self.rpc(&contenu).await
    }

    /// `<edit-config>` (RFC 6241 §7.2) ; `config` est le contenu de `<config>`.
    ///
    /// ```no_run
    /// use nos_testkit::client_netconf::OptionsEdition;
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session
    ///     .edit_config(Datastore::Candidate, "<a xmlns=\"urn:x\"/>", OptionsEdition::default())
    ///     .await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn edit_config(
        &mut self,
        ds: Datastore,
        config: &str,
        options: OptionsEdition,
    ) -> Result<ReponseRpc, ErreurClient> {
        let operation = match options.operation_defaut {
            OperationDefaut::Merge => "merge",
            OperationDefaut::Replace => "replace",
            OperationDefaut::Aucune => "none",
        };
        let erreur = match options.option_erreur {
            OptionErreur::StopOnError => "stop-on-error",
            OptionErreur::ContinueOnError => "continue-on-error",
            OptionErreur::RollbackOnError => "rollback-on-error",
        };
        let contenu = format!(
            "<edit-config><target><{}/></target><default-operation>{operation}</default-operation><error-option>{erreur}</error-option><config>{config}</config></edit-config>",
            nom_datastore(ds)
        );
        self.rpc(&contenu).await
    }

    /// `<copy-config>` (RFC 6241 §7.3) ; `source` est le contenu de `<source>` (par exemple
    /// `<running/>` ou `<config>...</config>`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.copy_config(Datastore::Candidate, "<running/>").await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn copy_config(
        &mut self,
        cible: Datastore,
        source: &str,
    ) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!(
            "<copy-config><target><{}/></target><source>{source}</source></copy-config>",
            nom_datastore(cible)
        );
        self.rpc(&contenu).await
    }

    /// `<delete-config>` (RFC 6241 §7.4).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.delete_config(Datastore::Candidate).await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn delete_config(&mut self, ds: Datastore) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!(
            "<delete-config><target><{}/></target></delete-config>",
            nom_datastore(ds)
        );
        self.rpc(&contenu).await
    }

    /// `<lock>` (RFC 6241 §7.5).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.lock(Datastore::Running).await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn lock(&mut self, ds: Datastore) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!("<lock><target><{}/></target></lock>", nom_datastore(ds));
        self.rpc(&contenu).await
    }

    /// `<unlock>` (RFC 6241 §7.6).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.unlock(Datastore::Running).await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn unlock(&mut self, ds: Datastore) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!("<unlock><target><{}/></target></unlock>", nom_datastore(ds));
        self.rpc(&contenu).await
    }

    /// `<get>` (RFC 6241 §7.7) avec un filtre de sous-arbre facultatif.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.get(None).await?;
    /// assert!(reponse.donnees.is_some());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get(&mut self, filtre: Option<&str>) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!("<get>{}</get>", xml_filtre(filtre));
        self.rpc(&contenu).await
    }

    /// `<commit>` (RFC 6241 §8.3.4.1).
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.commit().await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn commit(&mut self) -> Result<ReponseRpc, ErreurClient> {
        self.rpc("<commit/>").await
    }

    /// `<discard-changes>` (RFC 6241 §8.3.4.2).
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.discard_changes().await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn discard_changes(&mut self) -> Result<ReponseRpc, ErreurClient> {
        self.rpc("<discard-changes/>").await
    }

    /// `<kill-session>` (RFC 6241 §7.9) pour la session d'identifiant `id`.
    ///
    /// ```no_run
    /// # async fn f(session: &mut nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.kill_session(2).await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn kill_session(&mut self, id: u32) -> Result<ReponseRpc, ErreurClient> {
        let contenu = format!("<kill-session><session-id>{id}</session-id></kill-session>");
        self.rpc(&contenu).await
    }

    /// `<close-session>` (RFC 6241 §7.8) puis fermeture de la connexion. Consomme la session.
    ///
    /// ```no_run
    /// # async fn f(session: nos_testkit::client_netconf::SessionNetconf)
    /// # -> Result<(), Box<dyn std::error::Error>> {
    /// let reponse = session.close_session().await?;
    /// assert!(reponse.ok);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn close_session(mut self) -> Result<ReponseRpc, ErreurClient> {
        let resultat = self.rpc("<close-session/>").await;
        let _ = self.canal.fermer().await;
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "fin de session", "fr")
            .await;
        resultat
    }

    /// Journal des messages échangés par cette session, **du point de vue du client** :
    /// `Sens::Envoye` = envoyé par le client, `Sens::Recu` = reçu par le client. C'est
    /// l'inverse de la vue « équipement » des journaux de simulateur ; l'action de scénario
    /// `capturer: journal` inverse les sens pour écrire la vue **équipement**
    /// (`Sens::Recu` = reçu par l'équipement).
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _messages = session.journal();
    /// # }
    /// ```
    pub fn journal(&self) -> Vec<MessageJournal> {
        self.journal.clone()
    }
}

/// Erreur du client (hors `<rpc-error>`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurClient {
    /// La connexion TCP ou SSH a échoué.
    #[error("connexion à {hote}:{port} impossible : {raison}")]
    Connexion {
        /// Hôte visé.
        hote: String,
        /// Port visé.
        port: u16,
        /// Cause.
        raison: String,
    },
    /// L'authentification est refusée.
    #[error("authentification refusée pour l'utilisateur {utilisateur}")]
    Authentification {
        /// Nom d'utilisateur.
        utilisateur: String,
    },
    /// La clé d'hôte du serveur ne correspond pas à l'empreinte attendue.
    #[error("clé d'hôte refusée : attendue {attendue}, reçue {recue}")]
    CleHoteRefusee {
        /// Empreinte attendue.
        attendue: String,
        /// Empreinte reçue.
        recue: String,
    },
    /// Le `<hello>` du serveur est invalide ou la négociation échoue.
    #[error("<hello> : {raison}")]
    Hello {
        /// Cause.
        raison: String,
    },
    /// Une trame est invalide.
    #[error("trame invalide : {raison}")]
    Trame {
        /// Cause.
        raison: String,
    },
    /// Le délai est dépassé.
    #[error("délai dépassé pendant {operation} ({duree:?})")]
    Delai {
        /// Ce qui était en cours.
        operation: String,
        /// Durée attendue.
        duree: Duration,
    },
    /// La session a été fermée par le serveur.
    #[error("session fermée")]
    SessionFermee,
    /// Une réponse n'est pas du XML valide.
    #[error("XML invalide : {0}")]
    Xml(#[from] ErreurXml),
    /// Le `message-id` de la réponse n'est pas celui de la requête.
    #[error("message-id incohérent : attendu {attendu}, reçu {recu}")]
    MessageIdIncoherent {
        /// Identifiant envoyé.
        attendu: String,
        /// Identifiant reçu.
        recu: String,
    },
}

// ---------------------------------------------------------------------------------------
// Trames (code propre au client, indépendant de celui du simulateur)
// ---------------------------------------------------------------------------------------

/// Encode un message avec les trames de la version donnée (RFC 6242 §4.2 et §4.3).
fn encoder(version: VersionBase, message: &str) -> Vec<u8> {
    match version {
        VersionBase::V1_0 => {
            let mut octets = message.as_bytes().to_vec();
            octets.extend_from_slice(FIN_10);
            octets
        }
        VersionBase::V1_1 => {
            let mut octets = Vec::with_capacity(message.len() + 16);
            if !message.is_empty() {
                octets.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
                octets.extend_from_slice(message.as_bytes());
            }
            octets.extend_from_slice(b"\n##\n");
            octets
        }
    }
}

/// Un message complet lu sur le canal.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MessageRecu {
    /// Texte du message, sans les trames.
    texte: String,
    /// Octets lus, trames comprises.
    octets: Vec<u8>,
}

/// Décodeur de trames du client : reçoit des morceaux d'octets de taille quelconque et rend
/// les messages complets, un par un.
#[derive(Debug)]
struct Decodeur {
    version: VersionBase,
    tampon: Vec<u8>,
    /// Début de la zone de `tampon` déjà balayée sans y trouver `]]>]]>` (base 1.0).
    balayes: usize,
}

impl Decodeur {
    fn nouveau() -> Decodeur {
        Decodeur {
            version: VersionBase::V1_0,
            tampon: Vec::new(),
            balayes: 0,
        }
    }

    /// Change de version ; les octets déjà reçus sont conservés.
    fn passer_en(&mut self, version: VersionBase) {
        self.version = version;
        self.balayes = 0;
    }

    fn ajouter(&mut self, octets: &[u8]) {
        self.tampon.extend_from_slice(octets);
    }

    /// Extrait le prochain message complet, s'il y en a un.
    fn suivant(&mut self) -> Result<Option<MessageRecu>, ErreurClient> {
        match self.version {
            VersionBase::V1_0 => self.suivant_10(),
            VersionBase::V1_1 => self.suivant_11(),
        }
    }

    fn suivant_10(&mut self) -> Result<Option<MessageRecu>, ErreurClient> {
        let depart = self.balayes.saturating_sub(FIN_10.len() - 1);
        let position = self.tampon[depart..]
            .windows(FIN_10.len())
            .position(|fenetre| fenetre == FIN_10)
            .map(|p| p + depart);
        let Some(position) = position else {
            if self.tampon.len() > TAILLE_MAX_MESSAGE + FIN_10.len() {
                return Err(trame("message trop grand"));
            }
            self.balayes = self.tampon.len();
            return Ok(None);
        };
        let fin = position + FIN_10.len();
        let octets: Vec<u8> = self.tampon.drain(..fin).collect();
        self.balayes = 0;
        let texte = texte_utf8(&octets[..position])?;
        Ok(Some(MessageRecu { texte, octets }))
    }

    fn suivant_11(&mut self) -> Result<Option<MessageRecu>, ErreurClient> {
        let mut position = 0usize;
        let mut corps: Vec<u8> = Vec::new();
        loop {
            // en-tête de bloc : « \n# », puis la taille et « \n », ou « #\n » pour la fin
            if self.octet(position, b'\n')?.is_none() || self.octet(position + 1, b'#')?.is_none() {
                return Ok(None);
            }
            let Some(&premier) = self.tampon.get(position + 2) else {
                return Ok(None);
            };
            if premier == b'#' {
                if self.octet(position + 3, b'\n')?.is_none() {
                    return Ok(None);
                }
                let octets: Vec<u8> = self.tampon.drain(..position + 4).collect();
                let texte = texte_utf8(&corps)?;
                return Ok(Some(MessageRecu { texte, octets }));
            }
            let mut taille: usize = 0;
            let mut chiffres = 0usize;
            let mut curseur = position + 2;
            loop {
                let Some(&c) = self.tampon.get(curseur) else {
                    return Ok(None);
                };
                if c == b'\n' {
                    break;
                }
                let valide = c.is_ascii_digit() && !(chiffres == 0 && c == b'0');
                if !valide || chiffres >= 10 {
                    return Err(trame("taille de bloc invalide"));
                }
                taille = taille * 10 + usize::from(c - b'0');
                chiffres += 1;
                curseur += 1;
            }
            if chiffres == 0 || taille > u32::MAX as usize {
                return Err(trame("taille de bloc invalide"));
            }
            if corps.len() + taille > TAILLE_MAX_MESSAGE {
                return Err(trame("message trop grand"));
            }
            let debut_bloc = curseur + 1;
            let fin_bloc = debut_bloc + taille;
            if self.tampon.len() < fin_bloc {
                return Ok(None);
            }
            corps.extend_from_slice(&self.tampon[debut_bloc..fin_bloc]);
            position = fin_bloc;
        }
    }

    /// Contrôle l'octet à `position` : `Ok(Some(()))` s'il vaut `attendu`, `Ok(None)` s'il
    /// n'est pas encore arrivé, une erreur de trame sinon.
    fn octet(&self, position: usize, attendu: u8) -> Result<Option<()>, ErreurClient> {
        match self.tampon.get(position) {
            None => Ok(None),
            Some(&o) if o == attendu => Ok(Some(())),
            Some(_) => Err(trame("en-tête de bloc invalide")),
        }
    }
}

fn trame(raison: &str) -> ErreurClient {
    ErreurClient::Trame {
        raison: raison.to_string(),
    }
}

fn texte_utf8(octets: &[u8]) -> Result<String, ErreurClient> {
    String::from_utf8(octets.to_vec()).map_err(|_| trame("message non UTF-8"))
}

// ---------------------------------------------------------------------------------------
// Canal NETCONF
// ---------------------------------------------------------------------------------------

/// Le sous-système `netconf` ouvert, avec son décodeur.
struct CanalNetconf {
    canal: russh::Channel<client::Msg>,
    decodeur: Decodeur,
}

impl CanalNetconf {
    async fn envoyer(&self, octets: &[u8]) -> Result<(), ErreurClient> {
        self.canal
            .data(octets)
            .await
            .map_err(|_| ErreurClient::SessionFermee)
    }

    /// Attend le prochain message complet.
    async fn recevoir(&mut self) -> Result<MessageRecu, ErreurClient> {
        loop {
            if let Some(message) = self.decodeur.suivant()? {
                return Ok(message);
            }
            match self.canal.wait().await {
                Some(ChannelMsg::Data { data }) => self.decodeur.ajouter(&data),
                Some(ChannelMsg::Failure) => {
                    return Err(ErreurClient::Hello {
                        raison: "sous-système netconf refusé par le serveur".to_string(),
                    });
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                    return Err(ErreurClient::SessionFermee);
                }
                Some(_) => {}
            }
        }
    }

    async fn fermer(&self) -> Result<(), russh::Error> {
        self.canal.eof().await?;
        self.canal.close().await
    }
}

/// Gestionnaire SSH du client : vérifie la clé d'hôte et garde l'empreinte reçue.
struct Poignee {
    politique: PolitiqueCleHote,
    recue: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Poignee {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        cle: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let empreinte = match cle {
            PublicKeyOrCertificate::PublicKey { key, .. } => {
                key.fingerprint(HashAlg::Sha256).to_string()
            }
            PublicKeyOrCertificate::Certificate(certificat) => certificat
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string(),
        };
        let acceptee = empreinte_acceptee(&self.politique, &empreinte);
        if let Ok(mut recue) = self.recue.lock() {
            *recue = Some(empreinte);
        }
        Ok(acceptee)
    }
}

/// `true` si la politique accepte l'empreinte reçue (`SHA256:<base64>`, `=` final toléré).
fn empreinte_acceptee(politique: &PolitiqueCleHote, recue: &str) -> bool {
    match politique {
        PolitiqueCleHote::AccepterTout => true,
        PolitiqueCleHote::Empreinte(attendue) => {
            attendue.trim_end_matches('=') == recue.trim_end_matches('=')
        }
    }
}

/// Établit la session : SSH, authentification, sous-système, `<hello>`.
async fn etablir(parametres: ParametresConnexion) -> Result<SessionNetconf, ErreurClient> {
    let debut = Instant::now();
    let recue = Arc::new(Mutex::new(None));
    let poignee = Poignee {
        politique: parametres.cle_hote.clone(),
        recue: recue.clone(),
    };
    let configuration = Arc::new(client::Config::default());
    let adresse = (parametres.hote.as_str(), parametres.port);
    let mut handle = client::connect(configuration, adresse, poignee)
        .await
        .map_err(|e| {
            let empreinte = recue.lock().ok().and_then(|g| g.clone());
            erreur_connexion(&parametres, empreinte.as_deref(), &e)
        })?;
    authentifier(&mut handle, &parametres).await?;
    let canal = handle
        .channel_open_session()
        .await
        .map_err(|e| erreur_ssh(&parametres, &e))?;
    canal
        .request_subsystem(true, "netconf")
        .await
        .map_err(|e| erreur_ssh(&parametres, &e))?;
    let mut canal = CanalNetconf {
        canal,
        decodeur: Decodeur::nouveau(),
    };

    // RFC 6241 §8.1 : chaque pair envoie son <hello> sans attendre l'autre.
    let hello_client = construire_hello(&parametres.versions);
    let octets_client = encoder(VersionBase::V1_0, &hello_client);
    canal.envoyer(&octets_client).await?;
    let hello = canal.recevoir().await?;
    let serveur = lire_hello(&hello.texte)?;
    let version = choisir_version(&parametres.versions, &serveur.capacites)?;
    canal.decodeur.passer_en(version);

    let mut session = SessionNetconf {
        handle,
        canal,
        id: serveur.session_id,
        capacites: serveur.capacites,
        version,
        delai: parametres.delai,
        prochain_id: 0,
        journal: Vec::new(),
        debut,
    };
    session.journaliser(Sens::Envoye, &hello_client, octets_client);
    session.journaliser(Sens::Recu, &hello.texte, hello.octets);
    Ok(session)
}

fn ms_depuis(debut: Instant) -> u64 {
    u64::try_from(debut.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn authentifier(
    handle: &mut client::Handle<Poignee>,
    parametres: &ParametresConnexion,
) -> Result<(), ErreurClient> {
    let resultat = match &parametres.secret {
        Secret::MotDePasse(mot_de_passe) => handle
            .authenticate_password(parametres.utilisateur.clone(), mot_de_passe.clone())
            .await
            .map_err(|e| erreur_ssh(parametres, &e))?,
        Secret::ClePrivee(chemin) => {
            let cle = russh::keys::load_secret_key(chemin, None).map_err(|_| {
                ErreurClient::Connexion {
                    hote: parametres.hote.clone(),
                    port: parametres.port,
                    raison: "clé privée illisible".to_string(),
                }
            })?;
            let hachage = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| erreur_ssh(parametres, &e))?
                .flatten();
            handle
                .authenticate_publickey(
                    parametres.utilisateur.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(cle), hachage),
                )
                .await
                .map_err(|e| erreur_ssh(parametres, &e))?
        }
    };
    if resultat.success() {
        Ok(())
    } else {
        Err(ErreurClient::Authentification {
            utilisateur: parametres.utilisateur.clone(),
        })
    }
}

fn erreur_ssh(parametres: &ParametresConnexion, e: &russh::Error) -> ErreurClient {
    ErreurClient::Connexion {
        hote: parametres.hote.clone(),
        port: parametres.port,
        raison: e.to_string(),
    }
}

/// Erreur de `client::connect` : clé d'hôte refusée si l'empreinte reçue ne correspond pas à
/// celle qui était attendue, sinon connexion impossible.
fn erreur_connexion(
    parametres: &ParametresConnexion,
    recue: Option<&str>,
    e: &russh::Error,
) -> ErreurClient {
    if let (PolitiqueCleHote::Empreinte(attendue), Some(recue)) = (&parametres.cle_hote, recue)
        && !empreinte_acceptee(&parametres.cle_hote, recue)
    {
        return ErreurClient::CleHoteRefusee {
            attendue: attendue.clone(),
            recue: recue.to_string(),
        };
    }
    erreur_ssh(parametres, e)
}

// ---------------------------------------------------------------------------------------
// <hello> et réponses
// ---------------------------------------------------------------------------------------

/// Le `<hello>` du client : les capacités de base des versions demandées.
fn construire_hello(versions: &[VersionBase]) -> String {
    let mut capacites = NoeudXml::element(Some(NS_NETCONF_BASE), "capabilities");
    for version in versions {
        capacites = capacites.avec_enfant(
            NoeudXml::element(Some(NS_NETCONF_BASE), "capability").avec_texte(version.urn()),
        );
    }
    NoeudXml::element(Some(NS_NETCONF_BASE), "hello")
        .avec_enfant(capacites)
        .serialiser()
}

/// Ce que le client retient du `<hello>` du serveur.
#[derive(Debug, PartialEq, Eq)]
struct HelloServeur {
    session_id: u32,
    capacites: Vec<String>,
}

fn erreur_hello(raison: &str) -> ErreurClient {
    ErreurClient::Hello {
        raison: raison.to_string(),
    }
}

/// Lit le `<hello>` du serveur (RFC 6241 §8.1) : `<session-id>` obligatoire.
fn lire_hello(xml: &str) -> Result<HelloServeur, ErreurClient> {
    let hello = NoeudXml::analyser(xml).map_err(|e| ErreurClient::Hello {
        raison: e.to_string(),
    })?;
    if hello.nom != "hello" || hello.espace_noms.as_deref() != Some(NS_NETCONF_BASE) {
        return Err(erreur_hello("le premier message n'est pas un <hello>"));
    }
    let capacites: Vec<String> = hello
        .enfant(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or_else(|| erreur_hello("<capabilities> absent"))?
        .enfants_nommes(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.texte.as_deref().map(|t| t.trim().to_string()))
        .collect();
    let session_id = hello
        .enfant(Some(NS_NETCONF_BASE), "session-id")
        .and_then(|n| n.texte.as_deref())
        .ok_or_else(|| erreur_hello("<session-id> absent"))?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| erreur_hello("<session-id> invalide"))?;
    Ok(HelloServeur {
        session_id,
        capacites,
    })
}

/// Version la plus haute annoncée par les deux côtés (RFC 6242 §4.1).
fn choisir_version(
    demandees: &[VersionBase],
    capacites: &[String],
) -> Result<VersionBase, ErreurClient> {
    [VersionBase::V1_1, VersionBase::V1_0]
        .into_iter()
        .find(|v| demandees.contains(v) && capacites.iter().any(|c| c == v.urn()))
        .ok_or_else(|| erreur_hello("aucune version de base commune"))
}

fn nom_datastore(ds: Datastore) -> &'static str {
    match ds {
        Datastore::Running => "running",
        Datastore::Candidate => "candidate",
    }
}

fn xml_filtre(filtre: Option<&str>) -> String {
    filtre.map_or_else(String::new, |f| {
        format!("<filter type=\"subtree\">{f}</filter>")
    })
}

/// Analyse un `<rpc-reply>`.
fn lire_reponse(brut: &str) -> Result<ReponseRpc, ErreurClient> {
    let racine = NoeudXml::analyser(brut)?;
    if racine.nom != "rpc-reply" {
        return Err(ErreurClient::Trame {
            raison: format!("<rpc-reply> attendu, <{}> reçu", racine.nom),
        });
    }
    let message_id = racine
        .attributs
        .iter()
        .find(|a| a.nom == "message-id")
        .map(|a| a.valeur.clone())
        .unwrap_or_default();
    let erreurs = racine
        .enfants_nommes(Some(NS_NETCONF_BASE), "rpc-error")
        .into_iter()
        .map(ErreurRpc::depuis_xml)
        .collect::<Result<Vec<ErreurRpc>, ErreurXml>>()?;
    let ok = !erreurs.iter().any(|e| e.severite == Severite::Error);
    let donnees = racine.enfant(Some(NS_NETCONF_BASE), "data").cloned();
    Ok(ReponseRpc {
        message_id,
        ok,
        erreurs,
        donnees,
        brut: brut.to_string(),
    })
}

impl SessionNetconf {
    /// Envoie un message (trames ajoutées) et attend le message suivant, dans le délai.
    async fn echanger(&mut self, message: &str, operation: &str) -> Result<String, ErreurClient> {
        let delai = self.delai;
        match tokio::time::timeout(delai, self.echanger_sans_delai(message)).await {
            Ok(resultat) => resultat,
            Err(_) => Err(ErreurClient::Delai {
                operation: operation.to_string(),
                duree: delai,
            }),
        }
    }

    async fn echanger_sans_delai(&mut self, message: &str) -> Result<String, ErreurClient> {
        let octets = encoder(self.version, message);
        self.canal.envoyer(&octets).await?;
        self.journaliser(Sens::Envoye, message, octets);
        let recu = self.canal.recevoir().await?;
        self.journaliser(Sens::Recu, &recu.texte, recu.octets);
        Ok(recu.texte)
    }

    fn journaliser(&mut self, sens: Sens, xml: &str, octets: Vec<u8>) {
        self.journal.push(MessageJournal {
            session_id: self.id,
            sens,
            instant_ms: ms_depuis(self.debut),
            xml: xml.to_string(),
            octets,
        });
    }
}

impl fmt::Debug for SessionNetconf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionNetconf")
            .field("id", &self.id)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pousser(d: &mut Decodeur, octets: &[u8]) -> Vec<String> {
        d.ajouter(octets);
        let mut sortie = Vec::new();
        while let Some(m) = d.suivant().unwrap() {
            sortie.push(m.texte);
        }
        sortie
    }

    #[test]
    fn encoder_formats() {
        assert_eq!(encoder(VersionBase::V1_0, "<a/>"), b"<a/>]]>]]>".to_vec());
        assert_eq!(
            encoder(VersionBase::V1_1, "<a/>"),
            b"\n#4\n<a/>\n##\n".to_vec()
        );
        assert_eq!(encoder(VersionBase::V1_1, ""), b"\n##\n".to_vec());
    }

    #[test]
    fn decodeur_10_marque_coupee() {
        let mut d = Decodeur::nouveau();
        assert!(pousser(&mut d, b"<a/>]]>").is_empty());
        assert_eq!(pousser(&mut d, b"]]><b/>]]"), vec!["<a/>".to_string()]);
        assert_eq!(pousser(&mut d, b">]]>"), vec!["<b/>".to_string()]);
    }

    #[test]
    fn decodeur_10_octets_et_deux_messages() {
        let mut d = Decodeur::nouveau();
        d.ajouter(b"<a/>]]>]]><b/>]]>]]>");
        let a = d.suivant().unwrap().unwrap();
        assert_eq!(a.texte, "<a/>");
        assert_eq!(a.octets, b"<a/>]]>]]>".to_vec());
        assert_eq!(d.suivant().unwrap().unwrap().texte, "<b/>");
        assert!(d.suivant().unwrap().is_none());
    }

    #[test]
    fn decodeur_11_blocs() {
        let mut d = Decodeur::nouveau();
        d.passer_en(VersionBase::V1_1);
        let m = b"\n#2\n<a\n#3\n/>x\n##\n";
        for o in m.iter().take(m.len() - 1) {
            assert!(pousser(&mut d, &[*o]).is_empty());
        }
        assert_eq!(
            pousser(&mut d, &m[m.len() - 1..]),
            vec!["<a/>x".to_string()]
        );
    }

    #[test]
    fn decodeur_11_invalides() {
        let cas: [&[u8]; 7] = [
            b"x",
            b"\n#zz\n",
            b"\n#0\n",
            b"\n#\n",
            b"\n#12345678901\n",
            b"\n#1\nab\n##\n",
            b"\n#4294967296\n",
        ];
        for brut in cas {
            let mut d = Decodeur::nouveau();
            d.passer_en(VersionBase::V1_1);
            d.ajouter(brut);
            assert!(
                matches!(d.suivant(), Err(ErreurClient::Trame { .. })),
                "{brut:?}"
            );
        }
        let mut d = Decodeur::nouveau();
        d.passer_en(VersionBase::V1_1);
        d.ajouter(b"\n#2\n\xff\xfe\n##\n");
        assert!(matches!(d.suivant(), Err(ErreurClient::Trame { .. })));
        let mut d = Decodeur::nouveau();
        d.ajouter(b"\xff]]>]]>");
        assert!(matches!(d.suivant(), Err(ErreurClient::Trame { .. })));
    }

    #[test]
    fn decodeur_11_incomplet() {
        let mut d = Decodeur::nouveau();
        d.passer_en(VersionBase::V1_1);
        let cas: [&[u8]; 8] = [
            b"",
            b"\n",
            b"\n#",
            b"\n#1",
            b"\n#1\n",
            b"\n#1\na",
            b"\n#1\na\n##",
            b"\n#",
        ];
        for brut in cas {
            d.tampon.clear();
            d.ajouter(brut);
            assert!(d.suivant().unwrap().is_none(), "{brut:?}");
        }
    }

    #[test]
    fn hello_client_et_serveur() {
        let h = construire_hello(&[VersionBase::V1_0, VersionBase::V1_1]);
        assert!(h.contains(VersionBase::V1_0.urn()) && h.contains(VersionBase::V1_1.urn()));
        assert!(!h.contains("session-id"));
        let s = format!(
            "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities><capability> {} </capability><capability>urn:x</capability></capabilities><session-id>7</session-id></hello>",
            VersionBase::V1_1.urn()
        );
        let lu = lire_hello(&s).unwrap();
        assert_eq!(lu.session_id, 7);
        assert_eq!(lu.capacites.len(), 2);
        assert_eq!(lu.capacites[0], VersionBase::V1_1.urn());
    }

    #[test]
    fn hello_invalides() {
        let cas = [
            "<hello".to_string(),
            "<autre/>".to_string(),
            "<hello xmlns=\"urn:x\"/>".to_string(),
            format!("<hello xmlns=\"{NS_NETCONF_BASE}\"/>"),
            format!("<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/></hello>"),
            format!(
                "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/><session-id>0</session-id></hello>"
            ),
            format!(
                "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities/><session-id>x</session-id></hello>"
            ),
        ];
        for c in cas {
            assert!(
                matches!(lire_hello(&c), Err(ErreurClient::Hello { .. })),
                "{c}"
            );
        }
    }

    #[test]
    fn choix_de_version() {
        let deux = vec![
            VersionBase::V1_0.urn().to_string(),
            VersionBase::V1_1.urn().to_string(),
        ];
        let tout = [VersionBase::V1_0, VersionBase::V1_1];
        assert_eq!(choisir_version(&tout, &deux).unwrap(), VersionBase::V1_1);
        assert_eq!(
            choisir_version(&[VersionBase::V1_0], &deux).unwrap(),
            VersionBase::V1_0
        );
        assert_eq!(
            choisir_version(&tout, &deux[..1]).unwrap(),
            VersionBase::V1_0
        );
        assert!(choisir_version(&[], &deux).is_err());
        assert!(choisir_version(&tout, &[]).is_err());
        assert!(choisir_version(&[VersionBase::V1_1], &deux[..1]).is_err());
    }

    #[test]
    fn lecture_de_reponses() {
        let ok = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"3\"><data><a/></data></rpc-reply>"
        );
        let r = lire_reponse(&ok).unwrap();
        assert!(r.ok);
        assert_eq!(r.message_id, "3");
        assert_eq!(r.donnees.unwrap().nom, "data");
        assert_eq!(r.brut, ok);
        let err = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\"><rpc-error><error-type>rpc</error-type><error-tag>in-use</error-tag><error-severity>error</error-severity></rpc-error></rpc-reply>"
        );
        let r = lire_reponse(&err).unwrap();
        assert!(!r.ok);
        assert_eq!(r.message_id, "");
        assert_eq!(r.erreurs.len(), 1);
        assert!(r.donnees.is_none());
        assert!(matches!(
            lire_reponse("<hello/>"),
            Err(ErreurClient::Trame { .. })
        ));
        assert!(matches!(
            lire_reponse("<rpc-reply"),
            Err(ErreurClient::Xml(_))
        ));
        let mauvaise = format!("<rpc-reply xmlns=\"{NS_NETCONF_BASE}\"><rpc-error/></rpc-reply>");
        assert!(matches!(lire_reponse(&mauvaise), Err(ErreurClient::Xml(_))));
    }

    #[test]
    fn filtres_et_datastores() {
        assert_eq!(nom_datastore(Datastore::Running), "running");
        assert_eq!(nom_datastore(Datastore::Candidate), "candidate");
        assert_eq!(xml_filtre(None), "");
        assert_eq!(
            xml_filtre(Some("<a/>")),
            "<filter type=\"subtree\"><a/></filter>"
        );
    }

    fn params(cle: PolitiqueCleHote) -> ParametresConnexion {
        ParametresConnexion {
            hote: "h".into(),
            port: 22,
            utilisateur: "u".into(),
            secret: Secret::MotDePasse("m".into()),
            cle_hote: cle,
            delai: Duration::from_secs(1),
            versions: vec![],
        }
    }

    #[test]
    fn empreintes() {
        let e = PolitiqueCleHote::Empreinte("SHA256:abc=".into());
        assert!(empreinte_acceptee(&e, "SHA256:abc"));
        assert!(!empreinte_acceptee(&e, "SHA256:abd"));
        assert!(empreinte_acceptee(&PolitiqueCleHote::AccepterTout, "x"));
        let err = russh::Error::Disconnect;
        let p = params(e);
        assert!(matches!(
            erreur_connexion(&p, Some("SHA256:zzz"), &err),
            ErreurClient::CleHoteRefusee { .. }
        ));
        assert!(matches!(
            erreur_connexion(&p, Some("SHA256:abc"), &err),
            ErreurClient::Connexion { .. }
        ));
        assert!(matches!(
            erreur_connexion(&p, None, &err),
            ErreurClient::Connexion { .. }
        ));
        let p = params(PolitiqueCleHote::AccepterTout);
        assert!(matches!(
            erreur_connexion(&p, Some("x"), &err),
            ErreurClient::Connexion { hote, port: 22, .. } if hote == "h"
        ));
    }

    #[test]
    fn secret_et_defauts() {
        assert_eq!(
            format!("{:?}", Secret::MotDePasse("zz".into())),
            "MotDePasse(\"***\")"
        );
        assert_eq!(
            format!("{:?}", Secret::ClePrivee("zz".into())),
            "ClePrivee(\"***\")"
        );
        let o = OptionsEdition::default();
        assert_eq!(o.operation_defaut, OperationDefaut::Merge);
        assert_eq!(o.option_erreur, OptionErreur::StopOnError);
        assert!(ms_depuis(Instant::now()) < 1000);
    }
}
