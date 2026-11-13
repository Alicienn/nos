//! API JSON-RPC compatible NSO (contrat de WP402, J4) : une seule URL `/jsonrpc` (et
//! `/jsonrpc/<n'importe quoi>`, non interprété : `NSO-NB-JSONRPC-01`), JSON-RPC 2.0, cookie de
//! session `sessionid` (`NSO-NB-JSONRPC-23`).
//!
//! # Cycle de vie d'une session
//!
//! 1. **Connexion** : HTTPS seulement (même serveur que RESTCONF, port 8888). Aucun appel sauf `login`
//!    n'est permis sans cookie valide.
//! 2. **Authentification** : `login` (`user`, `passwd`) vérifié par l'`Authentificateur` unique ;
//!    succès : une session est ouverte dans le `RegistreSessions` (numéro unique partagé avec NETCONF
//!    et la CLI, au plus `sessions_jsonrpc_max`) et un jeton aléatoire de 256 bits (32 octets, encodé
//!    en hexadécimal) est rendu dans `Set-Cookie: sessionid=<jeton>; HttpOnly; Secure;
//!    SameSite=Strict; Path=/`. Refus : erreur d'application `rpc.method.failed`. Toute requête doit
//!    porter `Content-Type: application/json` (sinon `415`) : un formulaire d'un autre site ne peut
//!    donc pas déclencher d'appel.
//! 3. **Requêtes** : chaque requête (ou lot) porte le cookie ; la session compte ses requêtes (au plus
//!    `requetes_par_session_max`, sinon `session.overload`) et son dernier accès (inactivité 30 minutes,
//!    sinon la session est supprimée et l'erreur est `session.invalid_sessionid`).
//! 4. **Transactions** : `new_trans` ouvre une transaction logique (`th`) rattachée à la session (au
//!    plus `transactions_logiques_max` par session) ; les écritures s'accumulent, `validate_commit`
//!    puis `commit` les envoient par `Coeur::preparer_plan` et `appliquer_plan` : **une** transaction
//!    M4 (message `jsonrpc commit`), **sans passer par `candidate`**, qui reste partagé et protégé par
//!    les verrous. Le résultat porte `transaction_id`. Une transaction logique garde une base (la
//!    version de `running` vue à `new_trans`) : un `commit` est refusé si `running` a changé depuis.
//! 5. **Fermeture** : `logout`, `kick_user`, inactivité : les transactions logiques ouvertes sont
//!    abandonnées, les verrous pris par `new_trans` exclusif sont libérés, le cookie est invalidé.
//!
//! # Méthodes de J4
//!
//! [`MethodeRpc`] liste celles de J4 ; les abonnements (`subscribe_*`, `unsubscribe`, `get_subscriptions`)
//! sont en J7 (`NSO-NB-JSONRPC-19`, `-22`) et `comet` répond en J4 par un canal sans événement. Une
//! méthode inconnue : `-32601`.
//!
//! Corps : WP417.
//!
//! ```
//! use nos_north::jsonrpc::MethodeRpc;
//!
//! assert_eq!(MethodeRpc::depuis_nom("new_trans"), Some(MethodeRpc::NewTrans));
//! ```

use std::net::IpAddr;

use crate::tls::ContextePortes;

/// Une méthode JSON-RPC de J4.
///
/// ```
/// use nos_north::jsonrpc::MethodeRpc;
///
/// assert_eq!(MethodeRpc::Login.nom(), "login");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MethodeRpc {
    /// `login`.
    Login,
    /// `logout`.
    Logout,
    /// `kick_user`.
    KickUser,
    /// `new_trans`.
    NewTrans,
    /// `get_trans`.
    GetTrans,
    /// `delete_trans`.
    DeleteTrans,
    /// `set_trans_comment`.
    SetTransComment,
    /// `set_trans_label`.
    SetTransLabel,
    /// `validate_commit`.
    ValidateCommit,
    /// `clear_validate_lock`.
    ClearValidateLock,
    /// `commit`.
    Commit,
    /// `confirm_commit`.
    ConfirmCommit,
    /// `abort_commit`.
    AbortCommit,
    /// `create`.
    Create,
    /// `delete`.
    Delete,
    /// `exists`.
    Exists,
    /// `get_case`.
    GetCase,
    /// `show_config`.
    ShowConfig,
    /// `get_value`.
    GetValue,
    /// `get_values`.
    GetValues,
    /// `set_value`.
    SetValue,
    /// `get_attrs`.
    GetAttrs,
    /// `set_attrs`.
    SetAttrs,
    /// `deref`.
    Deref,
    /// `get_leafref_values`.
    GetLeafrefValues,
    /// `rename_list_entry`.
    RenameListEntry,
    /// `move_list_entry`.
    MoveListEntry,
    /// `count_list_keys`.
    CountListKeys,
    /// `get_list_keys`.
    GetListKeys,
    /// `query`.
    Query,
    /// `start_query`.
    StartQuery,
    /// `run_query`.
    RunQuery,
    /// `reset_query`.
    ResetQuery,
    /// `stop_query`.
    StopQuery,
    /// `comet`.
    Comet,
    /// `get_system_setting`.
    GetSystemSetting,
    /// `run_action`.
    RunAction,
    /// `get_schema`.
    GetSchema,
    /// `hide_schema`.
    HideSchema,
    /// `unhide_schema`.
    UnhideSchema,
}

impl MethodeRpc {
    /// Toutes les méthodes de J4, dans l'ordre de la déclaration.
    pub const TOUTES: [MethodeRpc; 40] = [
        MethodeRpc::Login,
        MethodeRpc::Logout,
        MethodeRpc::KickUser,
        MethodeRpc::NewTrans,
        MethodeRpc::GetTrans,
        MethodeRpc::DeleteTrans,
        MethodeRpc::SetTransComment,
        MethodeRpc::SetTransLabel,
        MethodeRpc::ValidateCommit,
        MethodeRpc::ClearValidateLock,
        MethodeRpc::Commit,
        MethodeRpc::ConfirmCommit,
        MethodeRpc::AbortCommit,
        MethodeRpc::Create,
        MethodeRpc::Delete,
        MethodeRpc::Exists,
        MethodeRpc::GetCase,
        MethodeRpc::ShowConfig,
        MethodeRpc::GetValue,
        MethodeRpc::GetValues,
        MethodeRpc::SetValue,
        MethodeRpc::GetAttrs,
        MethodeRpc::SetAttrs,
        MethodeRpc::Deref,
        MethodeRpc::GetLeafrefValues,
        MethodeRpc::RenameListEntry,
        MethodeRpc::MoveListEntry,
        MethodeRpc::CountListKeys,
        MethodeRpc::GetListKeys,
        MethodeRpc::Query,
        MethodeRpc::StartQuery,
        MethodeRpc::RunQuery,
        MethodeRpc::ResetQuery,
        MethodeRpc::StopQuery,
        MethodeRpc::Comet,
        MethodeRpc::GetSystemSetting,
        MethodeRpc::RunAction,
        MethodeRpc::GetSchema,
        MethodeRpc::HideSchema,
        MethodeRpc::UnhideSchema,
    ];

    /// Nom de la méthode dans la requête. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_north::jsonrpc::MethodeRpc;
    ///
    /// assert_eq!(MethodeRpc::ValidateCommit.nom(), "validate_commit");
    /// ```
    pub fn nom(self) -> &'static str {
        match self {
            MethodeRpc::Login => "login",
            MethodeRpc::Logout => "logout",
            MethodeRpc::KickUser => "kick_user",
            MethodeRpc::NewTrans => "new_trans",
            MethodeRpc::GetTrans => "get_trans",
            MethodeRpc::DeleteTrans => "delete_trans",
            MethodeRpc::SetTransComment => "set_trans_comment",
            MethodeRpc::SetTransLabel => "set_trans_label",
            MethodeRpc::ValidateCommit => "validate_commit",
            MethodeRpc::ClearValidateLock => "clear_validate_lock",
            MethodeRpc::Commit => "commit",
            MethodeRpc::ConfirmCommit => "confirm_commit",
            MethodeRpc::AbortCommit => "abort_commit",
            MethodeRpc::Create => "create",
            MethodeRpc::Delete => "delete",
            MethodeRpc::Exists => "exists",
            MethodeRpc::GetCase => "get_case",
            MethodeRpc::ShowConfig => "show_config",
            MethodeRpc::GetValue => "get_value",
            MethodeRpc::GetValues => "get_values",
            MethodeRpc::SetValue => "set_value",
            MethodeRpc::GetAttrs => "get_attrs",
            MethodeRpc::SetAttrs => "set_attrs",
            MethodeRpc::Deref => "deref",
            MethodeRpc::GetLeafrefValues => "get_leafref_values",
            MethodeRpc::RenameListEntry => "rename_list_entry",
            MethodeRpc::MoveListEntry => "move_list_entry",
            MethodeRpc::CountListKeys => "count_list_keys",
            MethodeRpc::GetListKeys => "get_list_keys",
            MethodeRpc::Query => "query",
            MethodeRpc::StartQuery => "start_query",
            MethodeRpc::RunQuery => "run_query",
            MethodeRpc::ResetQuery => "reset_query",
            MethodeRpc::StopQuery => "stop_query",
            MethodeRpc::Comet => "comet",
            MethodeRpc::GetSystemSetting => "get_system_setting",
            MethodeRpc::RunAction => "run_action",
            MethodeRpc::GetSchema => "get_schema",
            MethodeRpc::HideSchema => "hide_schema",
            MethodeRpc::UnhideSchema => "unhide_schema",
        }
    }

    /// Cherche une méthode par son nom exact. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::MethodeRpc;
    ///
    /// assert_eq!(MethodeRpc::depuis_nom("login"), Some(MethodeRpc::Login));
    /// assert_eq!(MethodeRpc::depuis_nom("inconnue"), None);
    /// ```
    pub fn depuis_nom(nom: &str) -> Option<MethodeRpc> {
        MethodeRpc::TOUTES
            .into_iter()
            .find(|methode| methode.nom() == nom)
    }
}

/// Erreur JSON-RPC rendue au client. Les erreurs standard ont les codes -32700 à -32603 ; les
/// erreurs d'application ont **toujours** le code -32000 et un champ `type` littéral à préférer au
/// code (`NSO-NB-JSONRPC-02`).
///
/// ```
/// use nos_north::jsonrpc::ErreurJsonRpc;
///
/// let e = ErreurJsonRpc::methode_inconnue("zzz");
/// assert_eq!(e.code, -32601);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct ErreurJsonRpc {
    /// Code numérique (-32700, -32600, -32601, -32602, -32603 ou -32000).
    pub code: i32,
    /// Type littéral d'une erreur d'application (`rpc.method.failed`, `session.invalid_sessionid`,
    /// `session.overload`, `db.locked`, `trans.confirmed_commit_in_progress`, `comet.duplicated_channel`...) ;
    /// vide pour une erreur standard.
    pub type_: String,
    /// Message court, sans secret.
    pub message: String,
    /// Détails (`data`) : `null` quand il n'y en a pas.
    pub data: serde_json::Value,
}

impl ErreurJsonRpc {
    /// Erreur « méthode inconnue » (-32601). Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::ErreurJsonRpc;
    ///
    /// assert_eq!(ErreurJsonRpc::methode_inconnue("x").type_, "");
    /// ```
    pub fn methode_inconnue(nom: &str) -> ErreurJsonRpc {
        ErreurJsonRpc {
            code: -32601,
            type_: String::new(),
            message: format!("méthode inconnue : {nom}"),
            data: serde_json::Value::Null,
        }
    }

    /// Erreur d'application : code -32000 et `type_` donné. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::ErreurJsonRpc;
    ///
    /// let e = ErreurJsonRpc::application("session.invalid_sessionid", "session inconnue");
    /// assert_eq!(e.code, -32000);
    /// ```
    pub fn application(type_: &str, message: &str) -> ErreurJsonRpc {
        ErreurJsonRpc {
            code: -32000,
            type_: type_.to_owned(),
            message: message.to_owned(),
            data: serde_json::Value::Null,
        }
    }
}

/// Identifiant d'une requête JSON-RPC (nombre, texte ou `null`), recopié dans la réponse.
pub type IdJsonRpc = serde_json::Value;

/// Résultat de la lecture d'un élément d'un lot : la requête, ou l'`id` lu et l'erreur à rendre.
pub type LectureRequete = Result<RequeteRpc, (IdJsonRpc, ErreurJsonRpc)>;

/// Une requête JSON-RPC lue. Le `Debug` est écrit à la main : il ne montre pas `params` (mots de
/// passe de `login`, valeurs de configuration).
///
/// ```
/// use nos_north::jsonrpc::{MethodeRpc, RequeteRpc};
///
/// let r = RequeteRpc { id: serde_json::json!(1), methode: MethodeRpc::Logout, params: serde_json::Value::Null };
/// assert_eq!(r.methode, MethodeRpc::Logout);
/// ```
#[derive(Clone, PartialEq)]
pub struct RequeteRpc {
    /// `id`.
    pub id: IdJsonRpc,
    /// Méthode.
    pub methode: MethodeRpc,
    /// `params` (objet, ou `null`).
    pub params: serde_json::Value,
}

impl std::fmt::Debug for RequeteRpc {
    /// `id` et méthode, jamais `params`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteRpc")
            .field("id", &self.id)
            .field("methode", &self.methode)
            .finish_non_exhaustive()
    }
}

/// Lit le corps d'une requête HTTP : une requête ou un lot (tableau). Chaque élément est lu à part
/// (une erreur sur un élément n'empêche pas les autres). Fonction **pure**, cible de fuzzing
/// (`BRIEF-TEST-7`). Erreurs : JSON invalide (-32700), élément qui n'est pas une requête (-32600),
/// méthode inconnue (-32601), `params` d'un mauvais type (-32602), lot vide (-32600), corps plus
/// grand que 16 Mio. Corps : WP417.
///
/// ```no_run
/// use nos_north::jsonrpc::analyser_requetes;
///
/// let lues = analyser_requetes(br#"{"jsonrpc":"2.0","id":1,"method":"logout"}"#);
/// assert!(lues.is_ok());
/// ```
pub fn analyser_requetes(_corps: &[u8]) -> Result<Vec<LectureRequete>, ErreurJsonRpc> {
    unimplemented!("WP417")
}

/// Une requête HTTP vers `/jsonrpc`, déjà bornée en taille. Le `Debug` ne montre ni en-têtes (cookie
/// `sessionid`) ni corps.
///
/// ```
/// use nos_north::jsonrpc::RequeteHttp;
///
/// let r = RequeteHttp {
///     methode: "POST".to_owned(),
///     chemin: "/jsonrpc".to_owned(),
///     en_tetes: Vec::new(),
///     corps: Vec::new(),
///     adresse: std::net::IpAddr::from([192, 0, 2, 7]),
/// };
/// assert_eq!(r.cookie("sessionid"), None);
/// ```
#[derive(Clone)]
pub struct RequeteHttp {
    /// Méthode HTTP (seule `POST` est servie ; sinon `405`).
    pub methode: String,
    /// Chemin (`/jsonrpc` ou `/jsonrpc/...`).
    pub chemin: String,
    /// En-têtes.
    pub en_tetes: Vec<(String, String)>,
    /// Corps.
    pub corps: Vec<u8>,
    /// Adresse du client.
    pub adresse: IpAddr,
}

impl std::fmt::Debug for RequeteHttp {
    /// Méthode, chemin, nombre d'en-têtes, taille du corps, adresse.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteHttp")
            .field("methode", &self.methode)
            .field("chemin", &self.chemin)
            .field("en_tetes", &self.en_tetes.len())
            .field("corps", &self.corps.len())
            .field("adresse", &self.adresse)
            .finish()
    }
}

impl RequeteHttp {
    /// Valeur d'un cookie de l'en-tête `Cookie`. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::RequeteHttp;
    ///
    /// let r = RequeteHttp {
    ///     methode: "POST".to_owned(),
    ///     chemin: "/jsonrpc".to_owned(),
    ///     en_tetes: vec![("Cookie".to_owned(), "a=1; sessionid=abc".to_owned())],
    ///     corps: Vec::new(),
    ///     adresse: std::net::IpAddr::from([127, 0, 0, 1]),
    /// };
    /// assert_eq!(r.cookie("sessionid"), Some("abc"));
    /// ```
    pub fn cookie(&self, nom: &str) -> Option<&str> {
        self.en_tetes
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, valeur)| valeur.split(';'))
            .filter_map(|paire| paire.trim().split_once('='))
            .find(|(n, _)| *n == nom)
            .map(|(_, valeur)| valeur)
    }
}

/// Une réponse HTTP de `/jsonrpc`. Le `Debug` ne montre ni en-têtes (`Set-Cookie`) ni corps.
///
/// ```
/// use nos_north::jsonrpc::ReponseHttp;
///
/// let r = ReponseHttp { statut: 200, en_tetes: Vec::new(), corps: b"{}".to_vec() };
/// assert_eq!(r.statut, 200);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ReponseHttp {
    /// Statut HTTP (200 même pour une erreur JSON-RPC ; table `statut_http` pour les refus HTTP).
    pub statut: u16,
    /// En-têtes (`Content-Type: application/json`, `Set-Cookie`).
    pub en_tetes: Vec<(String, String)>,
    /// Corps JSON.
    pub corps: Vec<u8>,
}

impl std::fmt::Debug for ReponseHttp {
    /// Statut, nombre d'en-têtes, taille du corps.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseHttp")
            .field("statut", &self.statut)
            .field("en_tetes", &self.en_tetes.len())
            .field("corps", &self.corps.len())
            .finish()
    }
}

/// L'état des sessions JSON-RPC, partagé entre les requêtes du serveur HTTPS. Il contient, par jeton
/// de cookie : le numéro de session du `RegistreSessions`, l'identité authentifiée, le nombre de
/// requêtes (borné par `requetes_par_session_max`), l'instant du dernier accès (inactivité), les
/// transactions logiques (`th`) avec leur base, leurs modifications en attente et leur commentaire,
/// les requêtes de `start_query` et les canaux `comet`. Bornes : `sessions_jsonrpc_max` sessions,
/// `transactions_logiques_max` transactions par session. Le jeton n'est jamais écrit dans un
/// journal ni un `Debug`. Les champs sont ajoutés par WP417 (aujourd'hui : jeton vers compteur de
/// requêtes).
///
/// ```
/// use nos_north::jsonrpc::EtatJsonRpc;
///
/// let etat = EtatJsonRpc::nouveau();
/// assert_eq!(etat.nombre_sessions(), 0);
/// ```
#[derive(Default)]
pub struct EtatJsonRpc {
    sessions: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl std::fmt::Debug for EtatJsonRpc {
    /// Le nombre de sessions seulement : jamais un jeton.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtatJsonRpc")
            .field("sessions", &self.nombre_sessions())
            .finish()
    }
}

impl EtatJsonRpc {
    /// État vide. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::EtatJsonRpc;
    ///
    /// let _ = EtatJsonRpc::nouveau();
    /// ```
    pub fn nouveau() -> EtatJsonRpc {
        EtatJsonRpc::default()
    }

    /// Nombre de sessions ouvertes (un verrou empoisonné compte pour zéro). Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::EtatJsonRpc;
    ///
    /// assert_eq!(EtatJsonRpc::nouveau().nombre_sessions(), 0);
    /// ```
    pub fn nombre_sessions(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }
}

/// Traite une requête HTTP vers `/jsonrpc` : vérifie la méthode (`POST`), lit le corps
/// ([`analyser_requetes`]), authentifie par le cookie (sauf `login`), exécute chaque requête, écrit la
/// réponse (un objet, ou un tableau pour un lot). Ne rend jamais d'erreur Rust. Corps : WP417.
///
/// ```no_run
/// use nos_north::jsonrpc::{traiter, EtatJsonRpc, RequeteHttp};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteHttp) {
/// let etat = EtatJsonRpc::nouveau();
/// let reponse = traiter(c, &etat, r).await;
/// println!("{}", reponse.statut);
/// # }
/// ```
pub async fn traiter(
    _contexte: &ContextePortes,
    _etat: &EtatJsonRpc,
    _requete: &RequeteHttp,
) -> ReponseHttp {
    unimplemented!("WP417")
}
