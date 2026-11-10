//! Client NETCONF de test (SSH, RFC 6242 ; opérations de RFC 6241).
//!
//! Contrat de WP017. Tous les corps sont `unimplemented!()` ici. Ce client a **son propre**
//! code de trames : il ne réutilise pas celui du simulateur, pour que l'un vérifie l'autre.
//! Une `<rpc-error>` n'est **pas** une [`ErreurClient`] : elle est dans
//! [`ReponseRpc::erreurs`].

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

use crate::sim_netconf::{MessageJournal, VersionBase};
use crate::sim_store::{Datastore, ErreurRpc, ErreurXml, NoeudXml, OperationDefaut, OptionErreur};

/// Secret de connexion. `Debug` masque les valeurs (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Secret {
    /// Mot de passe.
    MotDePasse(String),
    /// Chemin d'un fichier de clé privée.
    ClePrivee(PathBuf),
}

impl fmt::Debug for Secret {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unimplemented!()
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
        _parametres: ParametresConnexion,
    ) -> Result<SessionNetconf, ErreurClient> {
        unimplemented!()
    }
}

/// Session NETCONF ouverte. Les méthodes réseau sont `async`.
#[derive(Debug)]
pub struct SessionNetconf {
    _prive: (),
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
        unimplemented!()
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
        unimplemented!()
    }

    /// Version de base négociée.
    ///
    /// ```no_run
    /// # fn f(session: &nos_testkit::client_netconf::SessionNetconf) {
    /// let _version = session.version_base();
    /// # }
    /// ```
    pub fn version_base(&self) -> VersionBase {
        unimplemented!()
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
    pub async fn rpc(&mut self, _contenu: &str) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
    pub async fn rpc_brut(&mut self, _message: &str) -> Result<String, ErreurClient> {
        unimplemented!()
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
        _ds: Datastore,
        _filtre: Option<&str>,
    ) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
        _ds: Datastore,
        _config: &str,
        _options: OptionsEdition,
    ) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
        _cible: Datastore,
        _source: &str,
    ) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
    pub async fn delete_config(&mut self, _ds: Datastore) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
    pub async fn lock(&mut self, _ds: Datastore) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
    pub async fn unlock(&mut self, _ds: Datastore) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
    pub async fn get(&mut self, _filtre: Option<&str>) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
        unimplemented!()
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
        unimplemented!()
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
    pub async fn kill_session(&mut self, _id: u32) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
    pub async fn close_session(self) -> Result<ReponseRpc, ErreurClient> {
        unimplemented!()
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
        unimplemented!()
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
