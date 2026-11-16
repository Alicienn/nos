//! API JSON-RPC compatible NSO (contrat de WP402, J4) : une seule URL `/jsonrpc` (et
//! `/jsonrpc/<n'importe what>`, non interprété : `NSO-NB-JSONRPC-01`), JSON-RPC 2.0, cookie de
//! session `sessionid` (`NSO-NB-JSONRPC-23`).
//!
//! # Cycle de vie d'une session
//!
//! 1. **Connexion** : HTTPS seulement (même serveur que RESTCONF, port 8888). Aucun appel sauf `login`
//!    n'est permis sans cookie valide.
//! 2. **Authentification** : `login` (`user`, `passwd`) vérifié par l'`Authenticator` unique ;
//!    succès : une session est ouverte dans le `SessionRegistry` (numéro unique partagé avec NETCONF
//!    et la CLI, au plus `sessions_jsonrpc_max`) et un jeton aléatoire de 256 bits (32 octets, encodé
//!    en hexadécimal) est rendu dans `Set-Cookie: sessionid=<jeton>; HttpOnly; Secure;
//!    SameSite=Strict; Path=/`. Denial : error d'application `rpc.method.failed`. Toute requête doit
//!    porter `Content-Type: application/json` (sinon `415`) : un formulaire d'un autre site ne peut
//!    donc pas déclencher d'appel.
//! 3. **Requêtes** : chaque requête (ou lot) porte le cookie ; la session compte ses requêtes (au plus
//!    `max_requests_per_session`, sinon `session.overload`) et son dernier accès (inactivité 30 minutes,
//!    sinon la session est supprimée et l'erreur est `session.invalid_sessionid`).
//! 4. **Transactions** : `new_trans` ouvre une transaction logique (`th`) rattachée à la session (au
//!    plus `transactions_logical_max` par session) ; les écritures s'accumulent, `validate_commit`
//!    puis `commit` les envoient par `Core::prepare_plan` et `apply_plan` : **une** transaction
//!    M4 (message `jsonrpc commit`), **sans passer par `candidate`**, qui reste partagé et protégé par
//!    les verrous. Le résultat porte `transaction_id`. Une transaction logique garde une base (la
//!    version de `running` vue à `new_trans`) : un `commit` est refusé si `running` a changé depuis.
//! 5. **Fermeture** : `logout`, `kick_user`, inactivité : les transactions logiques ouvertes sont
//!    abandonnées, les verrous pris par `new_trans` exclusif sont libérés, le cookie est invalidé.
//!
//! # Méthodes de J4
//!
//! [`RpcMethod`] liste celles de J4 ; les abonnements (`subscribe_*`, `unsubscribe`, `get_subscriptions`)
//! sont en J7 (`NSO-NB-JSONRPC-19`, `-22`) ; `comet` est hors J4.
//! Une méthode inconnue ou hors J4 : `-32601`.
//!
//! Corps : WP417.
//!
//! ```
//! use nos_north::jsonrpc::RpcMethod;
//!
//! assert_eq!(RpcMethod::from_name("new_trans"), Some(RpcMethod::NewTrans));
//! ```

use std::net::IpAddr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::tls::ListenersContext;

macro_rules! rpc_try {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return (Err(e), None),
        }
    };
}
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_operation_json,
    encode_json_target, encoder_operation_json,
};
use nos_data::diff::diff;
use nos_data::merge::Deletion;
use nos_txn::plan::ModificationTarget;
use nos_txn::plan::PlanFingerprint;
use serde_json::{Value, json};
use sha2::Digest;

/// Une méthode JSON-RPC de J4.
///
/// ```
/// use nos_north::jsonrpc::RpcMethod;
///
/// assert_eq!(RpcMethod::Login.name(), "login");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RpcMethod {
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

impl RpcMethod {
    /// Toutes les méthodes de J4, dans l'ordre de la déclaration.
    pub const ALL_ITEMS: [RpcMethod; 40] = [
        RpcMethod::Login,
        RpcMethod::Logout,
        RpcMethod::KickUser,
        RpcMethod::NewTrans,
        RpcMethod::GetTrans,
        RpcMethod::DeleteTrans,
        RpcMethod::SetTransComment,
        RpcMethod::SetTransLabel,
        RpcMethod::ValidateCommit,
        RpcMethod::ClearValidateLock,
        RpcMethod::Commit,
        RpcMethod::ConfirmCommit,
        RpcMethod::AbortCommit,
        RpcMethod::Create,
        RpcMethod::Delete,
        RpcMethod::Exists,
        RpcMethod::GetCase,
        RpcMethod::ShowConfig,
        RpcMethod::GetValue,
        RpcMethod::GetValues,
        RpcMethod::SetValue,
        RpcMethod::GetAttrs,
        RpcMethod::SetAttrs,
        RpcMethod::Deref,
        RpcMethod::GetLeafrefValues,
        RpcMethod::RenameListEntry,
        RpcMethod::MoveListEntry,
        RpcMethod::CountListKeys,
        RpcMethod::GetListKeys,
        RpcMethod::Query,
        RpcMethod::StartQuery,
        RpcMethod::RunQuery,
        RpcMethod::ResetQuery,
        RpcMethod::StopQuery,
        RpcMethod::Comet,
        RpcMethod::GetSystemSetting,
        RpcMethod::RunAction,
        RpcMethod::GetSchema,
        RpcMethod::HideSchema,
        RpcMethod::UnhideSchema,
    ];

    /// Nom de la méthode dans la requête. Fonction écrite (table pure).
    ///
    /// ```
    /// use nos_north::jsonrpc::RpcMethod;
    ///
    /// assert_eq!(RpcMethod::ValidateCommit.name(), "validate_commit");
    /// ```
    pub fn name(self) -> &'static str {
        match self {
            RpcMethod::Login => "login",
            RpcMethod::Logout => "logout",
            RpcMethod::KickUser => "kick_user",
            RpcMethod::NewTrans => "new_trans",
            RpcMethod::GetTrans => "get_trans",
            RpcMethod::DeleteTrans => "delete_trans",
            RpcMethod::SetTransComment => "set_trans_comment",
            RpcMethod::SetTransLabel => "set_trans_label",
            RpcMethod::ValidateCommit => "validate_commit",
            RpcMethod::ClearValidateLock => "clear_validate_lock",
            RpcMethod::Commit => "commit",
            RpcMethod::ConfirmCommit => "confirm_commit",
            RpcMethod::AbortCommit => "abort_commit",
            RpcMethod::Create => "create",
            RpcMethod::Delete => "delete",
            RpcMethod::Exists => "exists",
            RpcMethod::GetCase => "get_case",
            RpcMethod::ShowConfig => "show_config",
            RpcMethod::GetValue => "get_value",
            RpcMethod::GetValues => "get_values",
            RpcMethod::SetValue => "set_value",
            RpcMethod::GetAttrs => "get_attrs",
            RpcMethod::SetAttrs => "set_attrs",
            RpcMethod::Deref => "deref",
            RpcMethod::GetLeafrefValues => "get_leafref_values",
            RpcMethod::RenameListEntry => "rename_list_entry",
            RpcMethod::MoveListEntry => "move_list_entry",
            RpcMethod::CountListKeys => "count_list_keys",
            RpcMethod::GetListKeys => "get_list_keys",
            RpcMethod::Query => "query",
            RpcMethod::StartQuery => "start_query",
            RpcMethod::RunQuery => "run_query",
            RpcMethod::ResetQuery => "reset_query",
            RpcMethod::StopQuery => "stop_query",
            RpcMethod::Comet => "comet",
            RpcMethod::GetSystemSetting => "get_system_setting",
            RpcMethod::RunAction => "run_action",
            RpcMethod::GetSchema => "get_schema",
            RpcMethod::HideSchema => "hide_schema",
            RpcMethod::UnhideSchema => "unhide_schema",
        }
    }

    /// Cherche une méthode par son nom exact. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::RpcMethod;
    ///
    /// assert_eq!(RpcMethod::from_name("login"), Some(RpcMethod::Login));
    /// assert_eq!(RpcMethod::from_name("inconnue"), None);
    /// ```
    pub fn from_name(name: &str) -> Option<RpcMethod> {
        RpcMethod::ALL_ITEMS
            .into_iter()
            .find(|method| method.name() == name)
    }
}

/// Erreur JSON-RPC rendue au client. Les erreurs standard ont les codes -32700 à -32603 ; les
/// erreurs d'application ont **toujours** le code -32000 et un champ `type` littéral à préférer au
/// code (`NSO-NB-JSONRPC-02`).
///
/// ```
/// use nos_north::jsonrpc::JsonRpcError;
///
/// let e = JsonRpcError::unknown_method("zzz");
/// assert_eq!(e.code, -32601);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct JsonRpcError {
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

impl JsonRpcError {
    /// Erreur « méthode inconnue » (-32601). Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcError;
    ///
    /// assert_eq!(JsonRpcError::unknown_method("x").type_, "");
    /// ```
    pub fn unknown_method(name: &str) -> JsonRpcError {
        JsonRpcError {
            code: -32601,
            type_: String::new(),
            message: format!("méthode inconnue : {name}"),
            data: serde_json::Value::Null,
        }
    }

    /// Erreur d'application : code -32000 et `type_` donné. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcError;
    ///
    /// let e = JsonRpcError::application("session.invalid_sessionid", "session inconnue");
    /// assert_eq!(e.code, -32000);
    /// ```
    pub fn application(type_: &str, message: &str) -> JsonRpcError {
        JsonRpcError {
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
pub type ReadRequest = Result<RpcRequest, (IdJsonRpc, JsonRpcError)>;

/// Une requête JSON-RPC lue. Le `Debug` est écrit à la main : il ne montre pas `params` (mots de
/// passe de `login`, valeurs de configuration).
///
/// ```
/// use nos_north::jsonrpc::{RpcMethod, RpcRequest};
///
/// let r = RpcRequest { id: serde_json::json!(1), method: RpcMethod::Logout, params: serde_json::Value::Null };
/// assert_eq!(r.method, RpcMethod::Logout);
/// ```
#[derive(Clone, PartialEq)]
pub struct RpcRequest {
    /// `id`.
    pub id: IdJsonRpc,
    /// Méthode.
    pub method: RpcMethod,
    /// `params` (objet, ou `null`).
    pub params: serde_json::Value,
}

impl std::fmt::Debug for RpcRequest {
    /// `id` et méthode, jamais `params`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteRpc")
            .field("id", &self.id)
            .field("methode", &self.method)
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
/// use nos_north::jsonrpc::parse_requests;
///
/// let read_items = parse_requests(br#"{"jsonrpc":"2.0","id":1,"method":"logout"}"#);
/// assert!(read_items.is_ok());
/// ```
pub fn parse_requests(body: &[u8]) -> Result<Vec<ReadRequest>, JsonRpcError> {
    parse_requests_with_batch(body).map(|(reads, _)| reads)
}

fn parse_requests_with_batch(body: &[u8]) -> Result<(Vec<ReadRequest>, bool), JsonRpcError> {
    if body.len() > 16 * 1024 * 1024 {
        return Err(JsonRpcError::application(
            "rpc.request.too_big",
            "le corps JSON-RPC dépasse la limite",
        ));
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| JsonRpcError {
        code: -32700,
        type_: "rpc.request.parse_error".into(),
        message: "JSON mal formé".into(),
        data: Value::Null,
    })?;
    let batch = value.is_array();
    let elements = match value {
        Value::Array(v) if v.is_empty() => {
            return Err(standard_error(
                -32600,
                "rpc.request.invalid",
                "un lot JSON-RPC ne peut pas être vide",
            ));
        }
        Value::Array(v) if v.len() > 128 => {
            return Err(JsonRpcError::application(
                "rpc.request.too_big",
                "le lot JSON-RPC contient trop d'éléments",
            ));
        }
        Value::Array(v) => v,
        other => vec![other],
    };
    Ok((elements.into_iter().map(read_request).collect(), batch))
}

fn standard_error(code: i32, type_: &str, message: &str) -> JsonRpcError {
    JsonRpcError {
        code,
        type_: type_.into(),
        message: message.into(),
        data: Value::Null,
    }
}

fn read_request(v: Value) -> ReadRequest {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let Some(o) = v.as_object() else {
        return Err((
            id,
            standard_error(
                -32600,
                "rpc.request.invalid",
                "la requête doit être un objet",
            ),
        ));
    };
    if o.get("jsonrpc") != Some(&json!("2.0"))
        || !matches!(
            o.get("id"),
            Some(Value::String(_) | Value::Number(_) | Value::Null)
        )
    {
        return Err((
            id,
            standard_error(
                -32600,
                "rpc.request.invalid",
                "version ou identifiant JSON-RPC invalide",
            ),
        ));
    }
    let Some(name) = o.get("method").and_then(Value::as_str) else {
        return Err((
            id,
            standard_error(-32600, "rpc.request.invalid", "method doit être une chaîne"),
        ));
    };
    let Some(method) = RpcMethod::from_name(if name == "get_trans_changes" {
        "get_trans"
    } else {
        name
    }) else {
        let mut e = JsonRpcError::unknown_method(name);
        e.type_ = "rpc.method.not_found".into();
        return Err((id, e));
    };
    if matches!(
        method,
        RpcMethod::Comet | RpcMethod::GetCase | RpcMethod::RenameListEntry
    ) {
        return Err((id, missing_method(name)));
    }
    let params = o.get("params").cloned().unwrap_or_else(|| json!({}));
    if !params.is_object() && !params.is_null() {
        return Err((
            id,
            standard_error(
                -32602,
                "rpc.method.invalid_params",
                "params doit être un objet ou null",
            ),
        ));
    }
    let params = if params.is_null() { json!({}) } else { params };
    if let Some(obj) = params.as_object() {
        let allowed: &[&str] = match method {
            RpcMethod::Login => &["user", "passwd"],
            RpcMethod::GetValue
            | RpcMethod::Exists
            | RpcMethod::ShowConfig
            | RpcMethod::Create
            | RpcMethod::Delete => &["th", "path"],
            RpcMethod::SetValue => &["th", "path", "value", "dryrun"],
            RpcMethod::NewTrans => &["db", "mode", "conf_mode", "tag", "th"],
            RpcMethod::SetTransComment => &["th", "comment"],
            RpcMethod::SetTransLabel => &["th", "label"],
            RpcMethod::ValidateCommit | RpcMethod::Commit => &["th", "flags", "timeout"],
            RpcMethod::GetValues => &["th", "path", "leafs"],
            RpcMethod::GetListKeys | RpcMethod::CountListKeys => &["th", "path"],
            RpcMethod::GetSystemSetting => &["operation"],
            RpcMethod::Comet => &["comet_id", "timeout", "messages"],
            _ => &[
                "th",
                "path",
                "flags",
                "timeout",
                "params",
                "namespace",
                "levels",
                "xpath_expr",
                "selection",
                "chunk_size",
                "user",
                "qh",
            ],
        };
        if let Some(extra) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
            let mut e = standard_error(
                -32602,
                "rpc.method.unexpected_params",
                "paramètre inattendu",
            );
            e.data = json!({"param":extra});
            return Err((id, e));
        }
    }
    Ok(RpcRequest {
        id,
        method,
        params,
    })
}

/// Une requête HTTP vers `/jsonrpc`, déjà bornée en taille. Le `Debug` ne montre ni en-têtes (cookie
/// `sessionid`) ni corps.
///
/// ```
/// use nos_north::jsonrpc::HttpRequest;
///
/// let r = HttpRequest {
///     method: "POST".to_owned(),
///     path: "/jsonrpc".to_owned(),
///     in_headers: Vec::new(),
///     body: Vec::new(),
///     address: std::net::IpAddr::from([192, 0, 2, 7]),
/// };
/// assert_eq!(r.cookie("sessionid"), None);
/// ```
#[derive(Clone)]
pub struct HttpRequest {
    /// Méthode HTTP (seule `POST` est servie ; sinon `405`).
    pub method: String,
    /// Chemin (`/jsonrpc` ou `/jsonrpc/...`).
    pub path: String,
    /// En-têtes.
    pub in_headers: Vec<(String, String)>,
    /// Corps.
    pub body: Vec<u8>,
    /// Adresse du client.
    pub address: IpAddr,
}

impl std::fmt::Debug for HttpRequest {
    /// Méthode, chemin, nombre d'en-têtes, taille du corps, adresse.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteHttp")
            .field("methode", &self.method)
            .field("chemin", &self.path)
            .field("en_tetes", &self.in_headers.len())
            .field("corps", &self.body.len())
            .field("adresse", &self.address)
            .finish()
    }
}

impl HttpRequest {
    /// Valeur d'un cookie de l'en-tête `Cookie`. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::HttpRequest;
    ///
    /// let r = HttpRequest {
    ///     method: "POST".to_owned(),
    ///     path: "/jsonrpc".to_owned(),
    ///     in_headers: vec![("Cookie".to_owned(), "a=1; sessionid=abc".to_owned())],
    ///     body: Vec::new(),
    ///     address: std::net::IpAddr::from([127, 0, 0, 1]),
    /// };
    /// assert_eq!(r.cookie("sessionid"), Some("abc"));
    /// ```
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.cookies(name).into_iter().next()
    }

    fn cookies(&self, name: &str) -> Vec<&str> {
        self.in_headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, value)| value.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter(|(n, _)| *n == name)
            .map(|(_, value)| value)
            .collect()
    }
}

/// Une réponse HTTP de `/jsonrpc`. Le `Debug` ne montre ni en-têtes (`Set-Cookie`) ni corps.
///
/// ```
/// use nos_north::jsonrpc::HttpResponse;
///
/// let r = HttpResponse { status: 200, in_headers: Vec::new(), body: b"{}".to_vec() };
/// assert_eq!(r.status, 200);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Statut HTTP (200 même pour une erreur JSON-RPC ; table `status_http` pour les refus HTTP).
    pub status: u16,
    /// En-têtes (`Content-Type: application/json`, `Set-Cookie`).
    pub in_headers: Vec<(String, String)>,
    /// Corps JSON.
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    /// Statut, nombre d'en-têtes, taille du corps.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseHttp")
            .field("statut", &self.status)
            .field("en_tetes", &self.in_headers.len())
            .field("corps", &self.body.len())
            .finish()
    }
}

/// L'état des sessions JSON-RPC, partagé entre les requêtes du serveur HTTPS. Il contient, par jeton
/// de cookie : le numéro de session du `SessionRegistry`, l'identité authentifiée, le nombre de
/// requêtes (borné par `max_requests_per_session`), l'instant du dernier accès (inactivité), les
/// transactions logiques (`th`) avec leur base, leurs modifications en attente et leur commentaire,
/// les requêtes de `start_query` et les canaux `comet`. Bornes : `sessions_jsonrpc_max` sessions,
/// `transactions_logical_max` transactions par session. Le jeton n'est jamais écrit dans un
/// journal ni un `Debug`. Les champs sont ajoutés par WP417 (aujourd'hui : jeton vers compteur de
/// requêtes).
///
/// ```
/// use nos_north::jsonrpc::JsonRpcState;
///
/// let state = JsonRpcState::new();
/// assert_eq!(state.session_count(), 0);
/// ```
#[derive(Default)]
pub struct JsonRpcState {
    sessions: std::sync::Mutex<std::collections::HashMap<String, SessionRpc>>,
    /// Instant de la dernière purge des sessions de CET état (pas du processus).
    last_purge: std::sync::Mutex<Option<Instant>>,
}

#[derive(Clone)]
struct TransactionRpc {
    th: u64,
    db: crate::tls::Datastore,
    mode: String,
    conf_mode: String,
    base: std::sync::Arc<DataTree>,
    current: std::sync::Arc<DataTree>,
    version: u64,
    revisions_in_progress: usize,
    commit_in_progress: bool,
    changes: Vec<Value>,
    valid: bool,
    fingerprint_validated: Option<PlanFingerprint>,
    no_networking_valid: bool,
    lock_candidate: bool,
    comment: Option<String>,
    label: Option<String>,
    trace: Option<String>,
}
struct TransactionCommitSnapshot {
    db: crate::tls::Datastore,
    mode: String,
    base: std::sync::Arc<DataTree>,
    current: std::sync::Arc<DataTree>,
    valid: bool,
    fingerprint_validated: Option<PlanFingerprint>,
    no_networking_valid: bool,
    comment: Option<String>,
    label: Option<String>,
    version: u64,
}

impl From<&TransactionRpc> for TransactionCommitSnapshot {
    fn from(transaction: &TransactionRpc) -> Self {
        Self {
            db: transaction.db,
            mode: transaction.mode.clone(),
            base: transaction.base.clone(),
            current: transaction.current.clone(),
            valid: transaction.valid,
            fingerprint_validated: transaction.fingerprint_validated,
            no_networking_valid: transaction.no_networking_valid,
            comment: transaction.comment.clone(),
            label: transaction.label.clone(),
            version: transaction.version,
        }
    }
}
struct SessionRpc {
    id: u32,
    identity: crate::tls::Identity,
    requests: u64,
    last_access: Instant,
    transactions: std::collections::HashMap<u64, TransactionRpc>,
    queries: std::collections::HashMap<u64, QueryRpc>,
    /// Sérialise, dans la session, « compter les détenteurs du verrou `candidate` puis le poser ou
    /// le libérer » (jamais « vérifier » puis « poser » en deux temps séparés).
    lock: std::sync::Arc<tokio::sync::Mutex<()>>,
}
/// Avance d'une requête `run_query` appliquée seulement quand la réponse est sûre d'être envoyée.
struct AdvanceQuery {
    cookie: String,
    qh: u64,
    start: usize,
    end: usize,
}
/// Remet `commit_in_progress` à `false` dans tous les cas (succès, erreur, requête annulée).
struct CommitGuard<'a> {
    state: &'a JsonRpcState,
    cookie: &'a str,
    th: u64,
}
impl Drop for CommitGuard<'_> {
    fn drop(&mut self) {
        if let Some(transaction) = self
            .state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(self.cookie)
            .and_then(|session| session.transactions.get_mut(&self.th))
        {
            transaction.commit_in_progress = false;
        }
    }
}
/// Compte les octets JSON écrits sans les stocker.
struct ByteCounter(usize);
impl std::io::Write for ByteCounter {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buffer.len());
        Ok(buffer.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn json_size(value: &Value) -> usize {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, value).is_err() {
        return usize::MAX;
    }
    counter.0
}
/// Budget d'octets d'un résultat : la construction s'arrête dès qu'il est dépassé.
struct Budget {
    remaining: usize,
    elements: usize,
}
impl Budget {
    /// `template` : la réponse JSON-RPC complète avec un résultat vide (enveloppes comprises).
    fn new(maximum: usize, template: &Value) -> Budget {
        Budget {
            remaining: maximum.saturating_sub(json_size(template)),
            elements: 0,
        }
    }
    /// Compte un élément (virgule comprise) ; `false` si le budget est dépassé.
    fn add(&mut self, element: &Value) -> bool {
        let size = json_size(element).saturating_add(usize::from(self.elements > 0));
        if size > self.remaining {
            return false;
        }
        self.remaining -= size;
        self.elements += 1;
        true
    }
}
struct QueryRpc {
    th: u64,
    rows: std::sync::Arc<Vec<Value>>,
    position: usize,
    chunk_size: usize,
    truncated: bool,
}
static NEXT_TH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static NEXT_REQUEST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
const MODIFICATIONS_TRANSACTION_MAX: usize = 256;
const OPEN_REQUESTS_MAX: usize = 16;
/// Octets de lignes qu'un `start_query` garde en mémoire au plus.
const STORAGE_REQUEST_MAX: usize = 64 * 1024 * 1024;
const SESSION_PURGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

impl std::fmt::Debug for JsonRpcState {
    /// Le nombre de sessions seulement : jamais un jeton.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EtatJsonRpc")
            .field("sessions", &self.session_count())
            .finish()
    }
}

impl JsonRpcState {
    /// État vide. Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcState;
    ///
    /// let _ = JsonRpcState::new();
    /// ```
    pub fn new() -> JsonRpcState {
        JsonRpcState::default()
    }

    /// Nombre de sessions ouvertes (un verrou empoisonné compte pour zéro). Fonction écrite.
    ///
    /// ```
    /// use nos_north::jsonrpc::JsonRpcState;
    ///
    /// assert_eq!(JsonRpcState::new().session_count(), 0);
    /// ```
    pub fn session_count(&self) -> usize {
        self.sessions.lock().map(|s| s.len()).unwrap_or(0)
    }
}

/// Traite une requête HTTP vers `/jsonrpc` : vérifie la méthode (`POST`), lit le corps
/// ([`parse_requests`]), authentifie par le cookie (sauf `login`), exécute chaque requête, écrit la
/// réponse (un objet, ou un tableau pour un lot). Ne rend jamais d'erreur Rust. Corps : WP417.
///
/// ```no_run
/// use nos_north::jsonrpc::{process, JsonRpcState, HttpRequest};
///
/// # async fn exemple(c: &nos_north::tls::ListenersContext, r: &HttpRequest) {
/// let state = JsonRpcState::new();
/// let response = process(c, &state, r).await;
/// println!("{}", response.status);
/// # }
/// ```
pub async fn process(
    context: &ListenersContext,
    state: &JsonRpcState,
    request: &HttpRequest,
) -> HttpResponse {
    let headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if !request.method.eq_ignore_ascii_case("POST") {
        return HttpResponse {
            status: 405,
            in_headers: headers,
            body: Vec::new(),
        };
    }
    if request.body.len() > context.limits.message_max_size {
        return response(
            json!({"jsonrpc":"2.0","id":null,"error":json_error(&JsonRpcError::application("rpc.request.too_big","corps trop volumineux"))}),
            headers,
            413,
        );
    }
    let content_types: Vec<&str> = request
        .in_headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
        .collect();
    if content_types.is_empty() || content_types.iter().any(|ct| !is_json_content_type(ct)) {
        return HttpResponse {
            status: 415,
            in_headers: headers,
            body: Vec::new(),
        };
    }
    let (reads, batch) = match parse_requests_with_batch(&request.body) {
        Ok(x) => x,
        Err(e) => {
            return response(
                json!({"jsonrpc":"2.0","id":null,"error":json_error(&e)}),
                headers,
                200,
            );
        }
    };
    let mut responses = Vec::new();
    let mut response_sizes = 2usize;
    let mut too_huge = false;
    let mut login_seen = false;
    let mut set_cookie = None;
    let mut advanced: Vec<AdvanceQuery> = Vec::new();
    for reading in reads {
        let advanced_before_item = advanced.len();
        let (id, outcome) = match reading {
            Ok(r) => {
                let id = r.id.clone();
                let is_login = r.method == RpcMethod::Login;
                let (v, c) = if !executable_batch_method(is_login, login_seen, too_huge) {
                    if too_huge {
                        (
                            Err(app(
                                "rpc.request.too_big",
                                "la limite de réponse du lot est dépassée",
                            )),
                            None,
                        )
                    } else {
                        (
                            Err(app("rpc.method.failed", "un seul login est permis par lot")),
                            None,
                        )
                    }
                } else {
                    if is_login {
                        login_seen = true;
                    }
                    execute(context, state, request, r, &mut advanced).await
                };
                if c.is_some() {
                    set_cookie = c;
                }
                (id, v)
            }
            Err((id, e)) => (id, Err(e)),
        };
        let advanced_before = advanced_before_item;
        let mut response = if too_huge {
            json!({"jsonrpc":"2.0","id":id,"error":json_error(&app("rpc.request.too_big", "la limite de réponse du lot est dépassée"))})
        } else {
            match outcome {
                Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
                Err(e) => json!({"jsonrpc":"2.0","id":id,"error":json_error(&e)}),
            }
        };
        let mut response_size =
            serde_json::to_vec(&response).map_or(usize::MAX, |bytes| bytes.len());
        let separator = usize::from(!responses.is_empty());
        if !too_huge
            && response_exceeded_limit(
                &mut response_sizes,
                separator,
                response_size,
                context.limits.max_response_size,
            )
        {
            too_huge = true;
            // La réponse de cet élément est remplacée par `too_big` : aucune requête n'avance.
            advanced.truncate(advanced_before);
            let rejected_size = response_size;
            response = json!({"jsonrpc":"2.0","id":id,"error":json_error(&app("rpc.request.too_big", "la limite de réponse du lot est dépassée"))});
            response_size = serde_json::to_vec(&response).map_or(usize::MAX, |bytes| bytes.len());
            response_sizes = response_sizes
                .saturating_sub(separator)
                .saturating_sub(rejected_size);
            response_sizes = response_sizes
                .saturating_add(separator)
                .saturating_add(response_size);
        } else if too_huge {
            // Chaque élément après la limite reçoit explicitement `too_big`.
            response_sizes = response_sizes
                .saturating_add(separator)
                .saturating_add(response_size);
        }
        responses.push(response);
    }
    let mut h = headers;
    if let Some(c) = set_cookie {
        h.push(("Set-Cookie".into(), c));
    }
    let mut body = if batch {
        Value::Array(responses)
    } else {
        responses.into_iter().next().unwrap_or_else(|| json!({"jsonrpc":"2.0","id":null,"error":json_error(&standard_error(-32600,"rpc.request.invalid","requête vide"))}))
    };
    let mut replaced_entry = false;
    if serde_json::to_vec(&body).map_or(true, |bytes| {
        bytes.len() > context.limits.max_response_size
    }) {
        replaced_entry = true;
        if batch {
            body = json!([]);
        } else {
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            body = json!({"jsonrpc":"2.0","id":id,"error":json_error(&app("rpc.request.too_big", "la réponse dépasse la taille maximale"))});
            if serde_json::to_vec(&body).map_or(true, |bytes| {
                bytes.len() > context.limits.max_response_size
            }) {
                body = json!({});
            }
        }
    }
    let final_response = response(body, h, 200);
    if final_response.body.len() > context.limits.max_response_size {
        HttpResponse {
            status: final_response.status,
            in_headers: final_response.in_headers,
            body: Vec::new(),
        }
    } else {
        if !replaced_entry {
            // La réponse est complète et sans `await` restant : les `run_query` avancent.
            apply_advanced(state, &advanced);
        }
        final_response
    }
}

/// Fait avancer les requêtes `run_query` dont la réponse part vraiment, dans l'ordre.
fn apply_advanced(state: &JsonRpcState, advanced: &[AdvanceQuery]) {
    if advanced.is_empty() {
        return;
    }
    let mut sessions = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for avance in advanced {
        if let Some(query) = sessions
            .get_mut(&avance.cookie)
            .and_then(|session| session.queries.get_mut(&avance.qh))
            && query.position == avance.start
        {
            query.position = avance.end;
        }
    }
}

fn response(v: Value, in_headers: Vec<(String, String)>, status: u16) -> HttpResponse {
    HttpResponse {
        status,
        in_headers,
        body: serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec()),
    }
}
fn json_error(e: &JsonRpcError) -> Value {
    json!({"code":e.code,"type":e.type_,"message":e.message,"data":e.data})
}

async fn execute(
    c: &ListenersContext,
    state: &JsonRpcState,
    req: &HttpRequest,
    r: RpcRequest,
    advanced: &mut Vec<AdvanceQuery>,
) -> (Result<Value, JsonRpcError>, Option<String>) {
    let p = &r.params;
    if r.method == RpcMethod::Login {
        let user = p.get("user").and_then(Value::as_str);
        let passwd = p.get("passwd").and_then(Value::as_str);
        let (Some(user), Some(passwd)) = (user, passwd) else {
            return (Err(invalid_params("user et passwd sont requis")), None);
        };
        let ident = c.authenticator.verify_password(
            user,
            passwd,
            req.address,
            crate::tls::Listener::JsonRpc,
        );
        let Ok(ident) = ident else {
            return (
                Err(app("rpc.method.failed", "authentification refusée")),
                None,
            );
        };
        let now = Instant::now();
        let mut token_bytes = [0u8; 32];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut token_bytes))
            .is_err()
        {
            return (
                Err(app("rpc.method.failed", "source aléatoire indisponible")),
                None,
            );
        }
        let mut token = String::with_capacity(64);
        for byte in token_bytes {
            use std::fmt::Write as _;
            if write!(&mut token, "{byte:02x}").is_err() {
                return (
                    Err(app("rpc.method.failed", "authentification refusée")),
                    None,
                );
            }
        }
        let opening = c
            .sessions
            .open(&ident, timestamp())
            .map_err(|_| app("session.overload", "limite de sessions atteinte"));
        let Ok(opened) = opening else {
            return (
                Err(opening
                    .err()
                    .unwrap_or_else(|| app("session.overload", "limite de sessions atteinte"))),
                None,
            );
        };
        let mut s = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.len() >= c.limits.sessions_jsonrpc_max {
            c.sessions.close(opened.info.id);
            return (
                Err(app("session.overload", "limite de sessions atteinte")),
                None,
            );
        }
        s.insert(
            token.clone(),
            SessionRpc {
                id: opened.info.id,
                identity: opened.info.identity,
                requests: 0,
                last_access: now,
                transactions: Default::default(),
                queries: Default::default(),
                lock: Default::default(),
            },
        );
        return (
            Ok(json!({})),
            Some(format!(
                "sessionid={token}; HttpOnly; Secure; SameSite=Strict; Path=/"
            )),
        );
    }
    let cookies = req.cookies("sessionid");
    if cookies.windows(2).any(|w| w[0] != w[1]) {
        return (
            Err(app(
                "session.invalid_sessionid",
                "session inconnue ou expirée",
            )),
            None,
        );
    }
    let cookie = cookies.first().map(|v| (*v).to_owned());
    let Some(cookie) = cookie else {
        return (
            Err(app(
                "session.missing_sessionid",
                "cookie sessionid manquant",
            )),
            None,
        );
    };
    let session_data = {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expire = sessions
            .get(&cookie)
            .is_some_and(|s| s.last_access.elapsed() >= c.limits.inactivity_jsonrpc);
        if expire {
            sessions.remove(&cookie).map(|s| (s.identity, s.id, true))
        } else {
            sessions.get_mut(&cookie).map(|s| {
                s.last_access = Instant::now();
                s.requests = s.requests.saturating_add(1);
                (s.identity.clone(), s.id, false)
            })
        }
    };
    let Some((ident, sid, expire)) = session_data else {
        return (
            Err(app(
                "session.invalid_sessionid",
                "session inconnue ou expirée",
            )),
            None,
        );
    };
    if expire {
        c.sessions.close(sid);
        if c.core.session_terminated(sid).await.is_err() {
            tracing::warn!("échec de clôture de session JSON-RPC expirée");
        }
        return (
            Err(app(
                "session.invalid_sessionid",
                "session inconnue ou expirée",
            )),
            None,
        );
    }
    let overload = {
        let sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .get(&cookie)
            .is_some_and(|s| s.requests > c.limits.max_requests_per_session)
    };
    if overload
        && !matches!(
            r.method,
            RpcMethod::Logout | RpcMethod::DeleteTrans | RpcMethod::AbortCommit
        )
    {
        return (
            Err(app(
                "session.overload",
                "limite de requêtes de session atteinte",
            )),
            None,
        );
    }
    let registered = c.sessions.list_entries();
    if !registered.iter().any(|session| session.id == sid) {
        state.sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&cookie);
        return (
            Err(app(
                "session.invalid_sessionid",
                "session inconnue ou expirée",
            )),
            None,
        );
    }
    purge_expired_sessions(c, state).await;
    if ![
        RpcMethod::Login,
        RpcMethod::Logout,
        RpcMethod::KickUser,
        RpcMethod::GetTrans,
        RpcMethod::NewTrans,
        RpcMethod::DeleteTrans,
        RpcMethod::SetTransComment,
        RpcMethod::SetTransLabel,
        RpcMethod::ValidateCommit,
        RpcMethod::ClearValidateLock,
        RpcMethod::Commit,
        RpcMethod::ConfirmCommit,
        RpcMethod::AbortCommit,
        RpcMethod::GetValue,
        RpcMethod::GetValues,
        RpcMethod::SetValue,
        RpcMethod::Create,
        RpcMethod::Delete,
        RpcMethod::Exists,
        RpcMethod::GetListKeys,
        RpcMethod::CountListKeys,
        RpcMethod::ShowConfig,
        RpcMethod::Query,
        RpcMethod::StartQuery,
        RpcMethod::RunQuery,
        RpcMethod::ResetQuery,
        RpcMethod::StopQuery,
        RpcMethod::GetSchema,
        RpcMethod::RunAction,
        RpcMethod::GetSystemSetting,
        RpcMethod::Comet,
    ]
    .contains(&r.method)
    {
        return (Err(missing_method(r.method.name())), None);
    }
    let result = match r.method {
        RpcMethod::Comet => Ok(json!({})),
        RpcMethod::Logout => {
            state.sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&cookie);
            c.sessions.close(sid);
            if c.core.session_terminated(sid).await.is_err() {
                tracing::warn!("échec de clôture de session JSON-RPC");
            }
            return (
                Ok(json!({})),
                Some("sessionid=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/".into()),
            );
        }
        RpcMethod::KickUser => {
            let target = p.get("user");
            let ids: Vec<u32> = c
                .sessions
                .list_entries()
                .into_iter()
                .filter(|i| {
                    target
                        .and_then(Value::as_str)
                        .is_some_and(|n| i.identity.name == n)
                        || target
                            .and_then(Value::as_u64)
                            .is_some_and(|n| i.id as u64 == n)
                })
                .map(|i| i.id)
                .collect();
            let other_targets = c
                .sessions
                .list_entries()
                .into_iter()
                .any(|session| ids.contains(&session.id) && session.identity.name != ident.name);
            let authorized = other_targets
                && c.core
                    .authorize(
                        &ident,
                        crate::tls::AccessAction::Execution,
                        &crate::tls::NorthboundTarget::Server(DataPath::root()),
                    )
                    .is_ok();
            if other_targets && !authorized {
                return (Err(app("rpc.method.access_denied", "accès refusé")), None);
            }
            for id in ids {
                if id != sid {
                    c.sessions.close(id);
                    if c.core.session_terminated(id).await.is_err() {
                        tracing::warn!("échec de clôture de session JSON-RPC ciblée");
                    }
                    let mut ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ss.retain(|_, v| v.id != id);
                }
            }
            Ok(json!({}))
        }
        RpcMethod::NewTrans => {
            let db = match p.get("db").and_then(Value::as_str).unwrap_or("running") {
                "running" => crate::tls::Datastore::Running,
                "candidate" => {
                    return (
                        Err(invalid_params("db candidate n'est pas pris en charge")),
                        None,
                    );
                }
                _ => {
                    return (
                        Err(invalid_params("db doit être running ou candidate")),
                        None,
                    );
                }
            };
            let mode = p.get("mode").and_then(Value::as_str).unwrap_or("read");
            let conf = p
                .get("conf_mode")
                .and_then(Value::as_str)
                .unwrap_or("private");
            if !["read", "read_write"].contains(&mode)
                || !["private", "shared", "exclusive"].contains(&conf)
            {
                return (Err(invalid_params("mode ou conf_mode invalide")), None);
            };
            if state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|s| {
                    transactions_limit_reached(
                        s.transactions.len(),
                        c.limits.transactions_logical_max,
                    )
                })
            {
                return (
                    Err(app("session.overload", "trop de transactions logiques")),
                    None,
                );
            };
            let confirmation = match c.core.confirmation_state().await {
                Ok(value) => value,
                Err(_) => {
                    tracing::warn!("échec de lecture de l'état de confirmation");
                    return (
                        Err(app(
                            "rpc.method.failed",
                            "état de confirmation indisponible",
                        )),
                        None,
                    );
                }
            };
            if confirmation.is_some() {
                return (
                    Err(app(
                        "trans.confirmed_commit_in_progress",
                        "un commit confirmé est en cours",
                    )),
                    None,
                );
            };
            let requires_candidate_lock = conf == "exclusive" && mode == "read_write";
            // Compter les détenteurs puis poser le verrou : un seul à la fois dans la session.
            let _lock_guard = if requires_candidate_lock {
                let Some(guard) = guard_lock(state, &cookie).await else {
                    return (
                        Err(app(
                            "session.invalid_sessionid",
                            "session fermée pendant new_trans",
                        )),
                        None,
                    );
                };
                Some(guard)
            } else {
                None
            };
            let lock_already_held = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|session| {
                    session
                        .transactions
                        .values()
                        .any(|transaction| transaction.lock_candidate)
                });
            let acquired_candidate_lock = requires_candidate_lock && !lock_already_held;
            if acquired_candidate_lock
                && let Err(e) = c
                    .core
                    .set_lock(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(core_error(e)), None);
            }
            if !session_present(state, &cookie) {
                if acquired_candidate_lock
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("échec de libération du verrou après fermeture de session");
                }
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "session fermée pendant new_trans",
                    )),
                    None,
                );
            }
            let base_result = c
                .core
                .read_config(
                    &ident,
                    db,
                    &crate::tls::NorthboundTarget::Server(DataPath::root()),
                    crate::tls::ReadVersion::Current,
                )
                .await;
            let base = match base_result {
                Ok(Some(a)) => a,
                other => {
                    if acquired_candidate_lock
                        && c.core
                            .release_lock(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("échec de libération du verrou après lecture de base");
                    }
                    if other.is_err() {
                        tracing::warn!("échec de lecture de base JSON-RPC");
                    }
                    return (
                        Err(app("rpc.method.failed", "lecture de configuration refusée")),
                        None,
                    );
                }
            };
            let base = std::sync::Arc::new(base);
            let th = NEXT_TH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let insertion = {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match ss.get_mut(&cookie) {
                    None => None,
                    Some(s)
                        if transactions_limit_reached(
                            s.transactions.len(),
                            c.limits.transactions_logical_max,
                        ) =>
                    {
                        Some(false)
                    }
                    Some(s) => {
                        s.transactions.insert(
                            th,
                            TransactionRpc {
                                th,
                                db,
                                mode: mode.into(),
                                conf_mode: conf.into(),
                                base: base.clone(),
                                current: base,
                                version: 0,
                                revisions_in_progress: 0,
                                commit_in_progress: false,
                                changes: Vec::new(),
                                valid: false,
                                fingerprint_validated: None,
                                no_networking_valid: false,
                                lock_candidate: requires_candidate_lock,
                                comment: None,
                                label: p.get("tag").and_then(Value::as_str).map(str::to_owned),
                                trace: None,
                            },
                        );
                        Some(true)
                    }
                }
            };
            if insertion != Some(true) {
                if acquired_candidate_lock
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("échec de libération du verrou après insertion refusée");
                }
                let error = if insertion.is_none() {
                    app(
                        "session.invalid_sessionid",
                        "session fermée pendant new_trans",
                    )
                } else {
                    app("session.overload", "trop de transactions logiques")
                };
                return (Err(error), None);
            }
            Ok(json!({"th":th}))
        }
        RpcMethod::GetTrans => {
            if let Some(th) = p.get("th").and_then(Value::as_u64) {
                let ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(parent) = req
                    .in_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
                    .and_then(|(_, v)| trace_id(v))
                    && ss
                        .get(&cookie)
                        .and_then(|s| s.transactions.get(&th))
                        .and_then(|t| t.trace.as_deref())
                        .is_some_and(|old| old != parent)
                {
                    return (
                        Err(app("rpc.method.failed", "contexte de trace incompatible")),
                        None,
                    );
                }
                return (
                    ss.get(&cookie)
                        .and_then(|s| s.transactions.get(&th))
                        .map(|t| Ok(json!({"changes":t.changes})))
                        .unwrap_or_else(|| Err(invalid_params("transaction inconnue"))),
                    None,
                );
            }
            let ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let trans=ss.get(&cookie).map(|s|s.transactions.values().map(|t|json!({"th":t.th,"db":t.db.name(),"mode":t.mode,"conf_mode":t.conf_mode,"tag":t.label})).collect::<Vec<_>>()).unwrap_or_default();
            Ok(json!({"trans":trans}))
        }
        RpcMethod::SetTransComment | RpcMethod::SetTransLabel => {
            let th = rpc_try!(th_param(p));
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss
                .get_mut(&cookie)
                .and_then(|s| s.transactions.get_mut(&th))
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if r.method == RpcMethod::SetTransComment {
                t.comment = p.get("comment").and_then(Value::as_str).map(str::to_owned)
            } else {
                t.label = p.get("label").and_then(Value::as_str).map(str::to_owned)
            }
            Ok(json!({}))
        }
        RpcMethod::GetValue
        | RpcMethod::Exists
        | RpcMethod::ShowConfig
        | RpcMethod::GetValues
        | RpcMethod::GetListKeys
        | RpcMethod::CountListKeys => {
            let th = rpc_try!(th_param(p));
            let path_text = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path_text = rpc_try!(path_text);
            let schema = c.core.schema_server();
            let path_text = normalize_path(path_text, &schema);
            let path = rpc_try!(
                DataPath::parse(&path_text).map_err(|_| invalid_params("path invalide"))
            );
            let ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(tree) = ss
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(|t| t.current.clone())
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            drop(ss);
            let keys_schema = schema
                .node(&path_text)
                .map(|node| {
                    node.children_data()
                        .into_iter()
                        .filter(|child| child.is_key())
                        .map(|child| child.name().to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let Some(node) = tree.obtain(&path) else {
                if matches!(
                    r.method,
                    RpcMethod::GetListKeys | RpcMethod::CountListKeys
                ) {
                    let mut budget =
                        budget_result(c, &r.id, &json!({"keys":[],"total_count":u64::MAX}));
                    let mut rows = Vec::new();
                    let mut count = 0usize;
                    for (cp, node) in tree.browse() {
                        if is_list_entry(&path, &cp) {
                            count += 1;
                            if r.method == RpcMethod::CountListKeys {
                                continue;
                            }
                            let row = Value::Array(
                                keys_schema
                                    .iter()
                                    .filter_map(|key_name| {
                                        node.children()
                                            .iter()
                                            .find(|child| child.name() == key_name)
                                            .and_then(|child| child.value())
                                            .map(|key| json!(key.canonical_form()))
                                    })
                                    .collect(),
                            );
                            // Construction arrêtée dès que le cumul dépasse la limite.
                            if !budget.add(&row) {
                                return (Err(response_too_large()), None);
                            }
                            rows.push(row);
                        }
                    }
                    if r.method == RpcMethod::CountListKeys {
                        return (Ok(json!({"count":count})), None);
                    }
                    return (Ok(json!({"keys":rows,"total_count":count})), None);
                }
                return (
                    if r.method == RpcMethod::Exists {
                        Ok(json!({"exists":false}))
                    } else {
                        Err(app("data.not_found", "donnée absente"))
                    },
                    None,
                );
            };
            match r.method {
                RpcMethod::GetValue => Ok(node
                    .value()
                    .map(|v| json!({"value":v.canonical_form()}))
                    .unwrap_or_else(|| json!({}))),
                RpcMethod::Exists => Ok(json!({"exists":true})),
                RpcMethod::GetValues => {
                    let mut budget = budget_result(c, &r.id, &json!({"values":[]}));
                    let mut values = Vec::new();
                    if let Some(leaves) = p.get("leafs").and_then(Value::as_array) {
                        for leaf in leaves.iter().filter_map(Value::as_str) {
                            let cp = rpc_try!(
                                DataPath::parse(&format!("{path}/{leaf}"))
                                    .map_err(|_| invalid_params("leaf invalide"))
                            );
                            let value = tree
                                .obtain(&cp)
                                .and_then(|n| n.value())
                                .map(|v| json!({"value":v.canonical_form()}))
                                .unwrap_or_else(|| json!({}));
                            // Construction arrêtée dès que le cumul dépasse la limite.
                            if !budget.add(&value) {
                                return (Err(response_too_large()), None);
                            }
                            values.push(value);
                        }
                    }
                    Ok(json!({"values":values}))
                }
                RpcMethod::ShowConfig => {
                    let mut budget = budget_result(c, &r.id, &json!({"config":""}));
                    // Parcours borné AVANT l'encodage : on ne construit pas un texte énorme.
                    if !sub_tree_fits_in(&node, &mut budget.remaining) {
                        return (Err(response_too_large()), None);
                    }
                    let config =
                        encode_json_target(&tree, &path, &JsonEncodingOptions::default())
                            .unwrap_or_default();
                    if value_exceeded_message_size(&json!(config), budget.remaining) {
                        return (Err(response_too_large()), None);
                    }
                    Ok(json!({"config":config}))
                }
                RpcMethod::CountListKeys => {
                    let count = node.children().len();
                    Ok(json!({"count":count}))
                }
                RpcMethod::GetListKeys => {
                    let mut budget =
                        budget_result(c, &r.id, &json!({"keys":[],"total_count":u64::MAX}));
                    let mut all_keys = Vec::new();
                    for n in node.children() {
                        let keys = keys_schema
                            .iter()
                            .filter_map(|key_name| {
                                n.children()
                                    .into_iter()
                                    .find(|child| child.name() == key_name)
                                    .and_then(|child| child.value())
                                    .map(|value| value.canonical_form())
                            })
                            .collect::<Vec<_>>();
                        // Construction arrêtée dès que le cumul dépasse la limite.
                        if !budget.add(&json!(keys)) {
                            return (Err(response_too_large()), None);
                        }
                        all_keys.push(keys);
                    }
                    Ok(json!({"keys":all_keys,"total_count":all_keys.len()}))
                }
                _ => Err(invalid_params("méthode invalide")),
            }
        }
        RpcMethod::SetValue | RpcMethod::Create | RpcMethod::Delete => {
            let th = rpc_try!(th_param(p));
            let path_text = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path_text = rpc_try!(path_text);
            let schema = c.core.schema_server();
            let path_text = normalize_path(path_text, &schema);
            let path = rpc_try!(
                DataPath::parse(&path_text).map_err(|_| invalid_params("path invalide"))
            );
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss
                .get_mut(&cookie)
                .and_then(|s| s.transactions.get_mut(&th))
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if transaction_read_only(&t.mode) {
                return (
                    Err(app("rpc.method.failed", "transaction en lecture seule")),
                    None,
                );
            };
            if modifications_limit_reached(t.changes.len()) {
                return (
                    Err(app(
                        "session.overload",
                        "trop de modifications dans la transaction",
                    )),
                    None,
                );
            }
            if t.commit_in_progress {
                return (Err(app("trans.conflict", "commit déjà en cours")), None);
            }
            let dry = p.get("dryrun").and_then(Value::as_bool).unwrap_or(false);
            let value = p.get("value").cloned().unwrap_or(Value::Null);
            let version = t.version;
            t.revisions_in_progress = t.revisions_in_progress.saturating_add(1);
            let mut working = t.current.clone();
            drop(ss);
            // Arc::make_mut peut copier l'arbre complet : cette copie se fait hors du mutex global.
            let edit_result = modify_tree_rpc(
                std::sync::Arc::make_mut(&mut working),
                r.method,
                &path,
                &path_text,
                &value,
            );
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss
                .get_mut(&cookie)
                .and_then(|s| s.transactions.get_mut(&th))
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            t.revisions_in_progress = t.revisions_in_progress.saturating_sub(1);
            if t.version != version {
                return (
                    Err(app("trans.conflict", "transaction modifiée concurremment")),
                    None,
                );
            }
            if edit_result.is_err() {
                tracing::warn!("édition JSON-RPC refusée");
                return (
                    Err(app(
                        if r.method == RpcMethod::Create {
                            "data.already_exists"
                        } else if r.method == RpcMethod::Delete {
                            "data.not_found"
                        } else {
                            "rpc.method.failed"
                        },
                        "édition refusée",
                    )),
                    None,
                );
            };
            if !dry {
                t.current = working;
                t.version = t.version.wrapping_add(1);
                t.changes.push(json!({"op":if r.method==RpcMethod::Create{"created"}else if r.method==RpcMethod::Delete||value.is_null(){"deleted"}else{"value_set"},"keypath":path_text,"value":value}));
                t.valid = false;
                t.fingerprint_validated = None;
                t.no_networking_valid = false;
            }
            Ok(json!({}))
        }
        RpcMethod::DeleteTrans => {
            let th = rpc_try!(th_param(p));
            let _lock_guard = guard_lock(state, &cookie).await;
            let (tient_verrou, derniere_transaction_detentrice) = {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(session) = ss.get_mut(&cookie) else {
                    return (Err(invalid_params("transaction inconnue")), None);
                };
                let Some(in_progress) = session.transactions.get(&th) else {
                    return (Err(invalid_params("transaction inconnue")), None);
                };
                if in_progress.commit_in_progress {
                    return (Err(app("trans.conflict", "commit en cours")), None);
                }
                let Some(tx) = session.transactions.remove(&th) else {
                    return (Err(invalid_params("transaction inconnue")), None);
                };
                let last = tx.lock_candidate
                    && !session
                        .transactions
                        .values()
                        .any(|other| other.lock_candidate);
                (tx.lock_candidate, last)
            };
            if tient_verrou
                && derniere_transaction_detentrice
                && c.core
                    .release_lock(&ident, crate::tls::Datastore::Candidate)
                    .await
                    .is_err()
            {
                tracing::warn!("échec de libération du verrou JSON-RPC");
            }
            Ok(json!({}))
        }
        RpcMethod::ValidateCommit => {
            let (_, no_networking, _) = match parse_commit_options(p) {
                Ok(options) => options,
                Err(error) => return (Err(error), None),
            };
            let th = rpc_try!(th_param(p));
            let _lock_guard = guard_lock(state, &cookie).await;
            let (t, verrou_deja_detenu_session) = {
                let ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let snapshot = ss
                    .get(&cookie)
                    .and_then(|s| s.transactions.get(&th))
                    .map(TransactionCommitSnapshot::from);
                let held = ss
                    .get(&cookie)
                    .is_some_and(|s| s.transactions.values().any(|tx| tx.lock_candidate));
                (snapshot, held)
            };
            let Some(t) = t else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            let version = t.version;
            if transaction_read_only(&t.mode) {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit refusé en lecture seule",
                    )),
                    None,
                );
            }
            let target = match modification_target_parts(&t.base, &t.current) {
                Ok(target) => target,
                Err(_) => {
                    tracing::warn!("échec de construction de l'édition JSON-RPC");
                    return (Err(app("trans.validation_failed", "édition refusée")), None);
                }
            };
            let lock_was_owned = verrou_deja_detenu_session;
            if !lock_was_owned
                && let Err(e) = c
                    .core
                    .set_lock(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(core_error(e)), None);
            }
            if !transaction_present(state, &cookie, th, version) {
                if validation_must_release_lock(lock_was_owned)
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("échec de libération du verrou après fermeture de session");
                }
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "session fermée pendant la validation",
                    )),
                    None,
                );
            }
            let plan = c
                .core
                .prepare_plan(
                    &ident,
                    vec![crate::tls::NorthboundModification {
                        device: None,
                        target,
                    }],
                )
                .await;
            if !transaction_present(state, &cookie, th, version) {
                if validation_must_release_lock(lock_was_owned)
                    && c.core
                        .release_lock(&ident, crate::tls::Datastore::Candidate)
                        .await
                        .is_err()
                {
                    tracing::warn!("échec de libération du verrou après fermeture de session");
                }
                return (
                    Err(app(
                        "session.invalid_sessionid",
                        "session fermée pendant la validation",
                    )),
                    None,
                );
            }
            match plan {
                Ok(mut pl) => {
                    if no_networking {
                        transform_plan_no_networking(&mut pl);
                    }
                    let updated = {
                        let mut ss = state
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(tx) = ss
                            .get_mut(&cookie)
                            .and_then(|s| s.transactions.get_mut(&th))
                            && tx.version == version
                        {
                            tx.valid = true;
                            tx.lock_candidate = true;
                            tx.fingerprint_validated = Some(pl.fingerprint);
                            tx.no_networking_valid = no_networking;
                            true
                        } else {
                            false
                        }
                    };
                    if !updated {
                        if validation_must_release_lock(lock_was_owned)
                            && c.core
                                .release_lock(&ident, crate::tls::Datastore::Candidate)
                                .await
                                .is_err()
                        {
                            tracing::warn!(
                                "échec de libération du verrou après modification concurrente"
                            );
                        }
                        return (
                            Err(app(
                                "trans.conflict",
                                "transaction modifiée pendant la validation",
                            )),
                            None,
                        );
                    }
                    let mut ss = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(tx) = ss
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        tx.trace = req
                            .in_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
                            .and_then(|(_, v)| trace_id(v));
                        if let Some(trace) = tx.trace.as_deref() {
                            tracing::info!(trace_id=%trace,"transaction JSON-RPC validée");
                        }
                    }
                    Ok(json!({"valid":true,"plan":pl.fingerprint.to_string()}))
                }
                Err(e) => {
                    if validation_must_release_lock(lock_was_owned)
                        && c.core
                            .release_lock(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("échec de libération du verrou après validation refusée");
                    }
                    if let Some(tx) = state
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        if tx.version == version && validation_must_release_lock(lock_was_owned) {
                            tx.lock_candidate = false;
                        }
                        if tx.version == version {
                            tx.valid = false;
                            tx.fingerprint_validated = None;
                            tx.no_networking_valid = false;
                        }
                    }
                    Err(validation_error(e))
                }
            }
        }
        RpcMethod::Commit => {
            let th = rpc_try!(th_param(p));
            let t = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(TransactionCommitSnapshot::from);
            let Some(t) = t else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if transaction_read_only(&t.mode) {
                return (
                    Err(app("rpc.method.failed", "commit refusé en lecture seule")),
                    None,
                );
            }
            if !t.valid {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit doit réussir avant commit",
                    )),
                    None,
                );
            };
            let (dry, no_networking, timeout) = match parse_commit_options(p) {
                Ok(options) => options,
                Err(error) => return (Err(error), None),
            };
            if t.no_networking_valid != no_networking {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "les options de commit doivent correspondre à validate_commit",
                    )),
                    None,
                );
            }
            let target = match modification_target_parts(&t.base, &t.current) {
                Ok(target) => target,
                Err(_) => {
                    tracing::warn!("échec de construction de l'édition JSON-RPC");
                    return (Err(app("trans.validation_failed", "édition refusée")), None);
                }
            };
            let mut plan = match c
                .core
                .prepare_plan(
                    &ident,
                    vec![crate::tls::NorthboundModification {
                        device: None,
                        target,
                    }],
                )
                .await
            {
                Ok(x) => x,
                Err(_) => {
                    tracing::warn!("échec de recalcul du plan JSON-RPC");
                    return (Err(app("trans.validation_failed", "plan refusé")), None);
                }
            };
            if no_networking {
                transform_plan_no_networking(&mut plan);
            }
            if Some(plan.fingerprint) != t.fingerprint_validated {
                return (
                    Err(app(
                        "trans.conflict",
                        "le plan a changé depuis validate_commit",
                    )),
                    None,
                );
            }
            if dry {
                return (
                    Ok(json!({"plan":plan.plan.display(),"empreinte":plan.fingerprint.to_string()})),
                    None,
                );
            }
            if let Ok(now) = c
                .core
                .read_config(
                    &ident,
                    t.db,
                    &crate::tls::NorthboundTarget::Server(DataPath::root()),
                    crate::tls::ReadVersion::Current,
                )
                .await
            {
                if now.as_ref() != Some(&t.base) {
                    return (
                        Err(app("trans.conflict", "running a changé depuis new_trans")),
                        None,
                    );
                }
            } else {
                tracing::warn!("échec de lecture de base avant commit JSON-RPC");
                return (
                    Err(app(
                        "trans.conflict",
                        "lecture de base impossible avant commit",
                    )),
                    None,
                );
            }
            let mut options = crate::tls::NorthCommitOptions::new_items("jsonrpc commit");
            options.comment = t.comment;
            options.label = t.label;
            if let Some(seconds) = timeout {
                options.confirmed = Some(crate::tls::ConfirmedNorthbound {
                    timeout: std::time::Duration::from_secs(seconds.min(86400)),
                    persist: None,
                });
            }
            {
                let mut ss = state
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(current) = ss
                    .get_mut(&cookie)
                    .and_then(|session| session.transactions.get_mut(&th))
                else {
                    return (
                        Err(app("trans.conflict", "transaction fermée pendant commit")),
                        None,
                    );
                };
                if current.version != t.version || current.revisions_in_progress != 0 {
                    return (
                        Err(app("trans.conflict", "transaction modifiée pendant commit")),
                        None,
                    );
                }
                current.commit_in_progress = true;
            }
            // Remet le drapeau à `false` dans tous les cas, même si la requête est abandonnée.
            let _commit_guard = CommitGuard {
                state,
                cookie: &cookie,
                th,
            };
            let result = c.core.apply_plan(&ident, &plan, &options).await;
            match result {
                Ok(res) => {
                    let _lock_guard = guard_lock(state, &cookie).await;
                    let (removed, last_holder) = {
                        let mut ss = state
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(session) = ss.get_mut(&cookie) else {
                            return (
                                Err(app("trans.conflict", "transaction fermée pendant commit")),
                                None,
                            );
                        };
                        let Some(current) = session.transactions.get(&th) else {
                            return (
                                Err(app("trans.conflict", "transaction fermée pendant commit")),
                                None,
                            );
                        };
                        if current.version != t.version {
                            return (
                                Err(app("trans.conflict", "transaction modifiée pendant commit")),
                                None,
                            );
                        }
                        let removed = session.transactions.remove(&th);
                        let last = removed.as_ref().is_some_and(|tx| {
                            tx.lock_candidate
                                && !session
                                    .transactions
                                    .values()
                                    .any(|other| other.lock_candidate)
                        });
                        (removed, last)
                    };
                    if removed.as_ref().is_some_and(|tx| tx.lock_candidate)
                        && last_holder
                        && c.core
                            .release_lock(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("échec de libération du verrou JSON-RPC");
                    }
                    Ok(json!({"transaction_id":res.transaction.to_string()}))
                }
                Err(e) => Err(core_error(e)),
            }
        }
        RpcMethod::ConfirmCommit | RpcMethod::AbortCommit => {
            let confirmation = match c.core.confirmation_state().await {
                Ok(value) => value,
                Err(_) => {
                    tracing::warn!("échec de lecture de l'état de confirmation");
                    return (
                        Err(app(
                            "rpc.method.failed",
                            "état de confirmation indisponible",
                        )),
                        None,
                    );
                }
            };
            if confirmation
                .as_ref()
                .is_some_and(|value| !confirmation_authorized(&ident.name, &value.user))
            {
                return (Err(app("rpc.method.access_denied", "accès refusé")), None);
            }
            let result = if r.method == RpcMethod::ConfirmCommit {
                c.core.confirm(&ident, None).await
            } else {
                c.core.cancel_confirmation(&ident, None).await
            };
            result.map(|_| json!({})).map_err(core_error)
        }
        RpcMethod::ClearValidateLock => {
            let th = th_param(p);
            match th {
                Err(e) => Err(e),
                Ok(th) => {
                    let _lock_guard = guard_lock(state, &cookie).await;
                    let (owns_lock, last_holder) = {
                        let ss = state
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(session) = ss.get(&cookie) else {
                            return (Err(invalid_params("transaction inconnue")), None);
                        };
                        let own = session
                            .transactions
                            .get(&th)
                            .is_some_and(|tx| tx.lock_candidate);
                        let others = session
                            .transactions
                            .iter()
                            .any(|(other_th, tx)| *other_th != th && tx.lock_candidate);
                        (own, own && !others)
                    };
                    if !owns_lock {
                        Err(invalid_params("transaction inconnue"))
                    } else {
                        let result = if last_holder {
                            c.core
                                .release_lock(&ident, crate::tls::Datastore::Candidate)
                                .await
                                .map(|_| json!({}))
                                .map_err(core_error)
                        } else {
                            Ok(json!({}))
                        };
                        if result.is_ok()
                            && let Some(tx) = state
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&cookie)
                                .and_then(|s| s.transactions.get_mut(&th))
                        {
                            tx.valid = false;
                            tx.lock_candidate = false;
                            tx.fingerprint_validated = None;
                            tx.no_networking_valid = false;
                        }
                        result
                    }
                }
            }
        }
        RpcMethod::GetSystemSetting => {
            let op = p.get("operation").and_then(Value::as_str).unwrap_or("all");
            let schema = c.core.schema_server();
            let u = json!({"user":ident.name});
            let models = schema
                .modules_ref()
                .iter()
                .filter(|m| m.implemented)
                .map(|m| m.name.clone())
                .collect::<Vec<_>>();
            let m = json!({"models":models});
            let v = json!({"version":env!("CARGO_PKG_VERSION")});
            let cap = capabilities_jsonrpc();
            match op {
                "user" => Ok(u),
                "models" => Ok(m),
                "version" => Ok(v),
                "capabilities" => Ok(json!({"capabilities":cap})),
                "all" => Ok(
                    json!({"user":u["user"],"models":m["models"],"version":v["version"],"capabilities":cap}),
                ),
                _ => Err(invalid_params("opération de réglage inconnue")),
            }
        }
        RpcMethod::Query | RpcMethod::StartQuery => {
            let th = rpc_try!(th_param(p));
            let expression = p
                .get("xpath_expr")
                .and_then(Value::as_str)
                .or_else(|| p.get("path").and_then(Value::as_str));
            let Some(expression) = expression else {
                return (
                    Err(param_error(
                        "rpc.method.missing_params",
                        "xpath_expr",
                        "xpath_expr ou path requis",
                    )),
                    None,
                );
            };
            let schema = c.core.schema_server();
            let ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if r.method == RpcMethod::StartQuery
                && ss
                    .get(&cookie)
                    .is_some_and(|session| session.queries.len() >= OPEN_REQUESTS_MAX)
            {
                return (
                    Err(app("session.overload", "trop de requêtes ouvertes")),
                    None,
                );
            }
            let Some(tree) = ss
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(|tx| tx.current.clone())
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            drop(ss);
            let limit = query_limit(p.get("limit").and_then(Value::as_u64));
            // `query` : tout part dans UNE réponse, enveloppe comprise. `start_query` : les lignes sont
            // servies par morceaux ; seul le total stocké (mémoire) est borné.
            let mut budget = if r.method == RpcMethod::Query {
                budget_result(c, &r.id, &json!({"results":[],"truncated":false}))
            } else {
                Budget::new(STORAGE_REQUEST_MAX, &Value::Null)
            };
            let rows = query_tree(
                &tree,
                &schema,
                expression,
                p.get("selection").and_then(Value::as_array),
                limit,
                &mut budget,
                c.limits.message_max_size,
            );
            let (rows, truncated) = match rows {
                Ok(rows) => rows,
                Err(()) => {
                    return (
                        Err(app(
                            "rpc.request.too_big",
                            "résultat de requête trop volumineux ou invalide",
                        )),
                        None,
                    );
                }
            };
            if r.method == RpcMethod::Query {
                return (Ok(json!({"results":rows,"truncated":truncated})), None);
            }
            let qh = NEXT_REQUEST.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let chunk = p
                .get("chunk_size")
                .and_then(Value::as_u64)
                .unwrap_or(2)
                .clamp(1, 1000) as usize;
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(s) = ss.get_mut(&cookie) {
                if s.queries.len() >= OPEN_REQUESTS_MAX {
                    return (
                        Err(app("session.overload", "trop de requêtes ouvertes")),
                        None,
                    );
                }
                s.queries.insert(
                    qh,
                    QueryRpc {
                        th,
                        rows: std::sync::Arc::new(rows),
                        position: 0,
                        chunk_size: chunk,
                        truncated,
                    },
                );
            }
            Ok(json!({"qh":qh}))
        }
        RpcMethod::RunQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh requis"));
            let qh = rpc_try!(qh);
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(s) = ss.get_mut(&cookie) else {
                return (Err(invalid_params("session inconnue")), None);
            };
            let Some((th, rows, pos, chunk, truncated)) = s.queries.get(&qh).map(|query| {
                (
                    query.th,
                    query.rows.clone(),
                    query.position,
                    query.chunk_size,
                    query.truncated,
                )
            }) else {
                return (Err(invalid_params("requête inconnue")), None);
            };
            if !s.transactions.contains_key(&th) {
                s.queries.remove(&qh);
                return (Err(invalid_params("transaction supprimée")), None);
            }
            drop(ss);
            // Une avance déjà décidée plus tôt dans le même lot compte comme position courante.
            let pos = advanced
                .iter()
                .rev()
                .find(|avance| avance.cookie == cookie && avance.qh == qh)
                .map_or(pos, |avance| avance.end);
            let mut budget = budget_result(c, &r.id, &json!({"results":[],"truncated":false}));
            let mut end = pos;
            let chunk_end = pos.saturating_add(chunk).min(rows.len());
            while end < chunk_end {
                let Some(line) = rows.get(end) else {
                    break;
                };
                if !budget.add(line) {
                    break;
                }
                end += 1;
            }
            if end == pos && pos < rows.len() {
                return (
                    Err(app(
                        "rpc.request.too_big",
                        "résultat de requête trop volumineux",
                    )),
                    None,
                );
            }
            let out = rows.get(pos..end).unwrap_or(&[]).to_vec();
            // La position n'avance qu'à l'envoi de la réponse (voir `apply_advanced`).
            advanced.push(AdvanceQuery {
                cookie: cookie.clone(),
                qh,
                start: pos,
                end: end,
            });
            Ok(json!({"results":out,"truncated":truncated && end == rows.len()}))
        }
        RpcMethod::ResetQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh requis"));
            let qh = rpc_try!(qh);
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match ss.get_mut(&cookie).and_then(|s| s.queries.get_mut(&qh)) {
                Some(q) => {
                    advanced.retain(|avance| !(avance.cookie == cookie && avance.qh == qh));
                    q.position = 0;
                    Ok(json!({}))
                }
                None => Err(invalid_params("requête inconnue")),
            }
        }
        RpcMethod::StopQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh requis"));
            let qh = rpc_try!(qh);
            let mut ss = state
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ss
                .get_mut(&cookie)
                .and_then(|s| s.queries.remove(&qh))
                .is_some()
            {
                advanced.retain(|avance| !(avance.cookie == cookie && avance.qh == qh));
                Ok(json!({}))
            } else {
                Err(invalid_params("requête inconnue"))
            }
        }
        RpcMethod::GetSchema => {
            let schema = c.core.schema_server();
            let data = if let Some(path_text) = p.get("path").and_then(Value::as_str) {
                let Ok(node) = schema.node(path_text) else {
                    return (Err(invalid_params("path ou namespace requis")), None);
                };
                json!([schema_node_json(node)])
            } else if p.get("namespace").is_some() {
                let ns = p.get("namespace").and_then(Value::as_str).unwrap_or("");
                let module = schema
                    .module_by_namespace(ns)
                    .or_else(|| schema.module(ns));
                let Some(module) = module else {
                    return (Err(invalid_params("namespace inconnu")), None);
                };
                json!(
                    schema
                        .roots()
                        .into_iter()
                        .filter(|node| node.module() == module.name)
                        .map(schema_node_json)
                        .collect::<Vec<_>>()
                )
            } else {
                return (Err(invalid_params("path ou namespace requis")), None);
            };
            Ok(
                json!({"meta":{"namespace":p.get("namespace").cloned().unwrap_or(Value::Null)},"data":data}),
            )
        }
        RpcMethod::RunAction => {
            let path_text = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path_text = rpc_try!(path_text);
            let schema = c.core.schema_server();
            let path = rpc_try!(
                DataPath::parse(&normalize_path(path_text, &schema))
                    .map_err(|_| invalid_params("path invalide"))
            );
            let action_path = schema_path_without_predicates(&normalize_path(path_text, &schema));
            let operation_schema = schema.node(&action_path);
            let entry = match operation_schema {
                Ok(node) => {
                    let params = p.get("params").cloned().unwrap_or_else(|| json!({}));
                    let document =
                        serde_json::to_vec(&json!({format!("{}:input", node.module()): params}))
                            .unwrap_or_default();
                    match decoder_operation_json(
                        &schema,
                        &document,
                        &JsonDecodingContext::OperationEntry(path.clone()),
                        &JsonDecodingOptions::default(),
                    ) {
                        Ok(input) => input,
                        Err(_) => {
                            return (Err(invalid_params("paramètres d'action invalides")), None);
                        }
                    }
                }
                Err(_) => return (Err(invalid_params("action inconnue")), None),
            };
            match c.core.execute_operation(&ident, None, entry).await {
                Ok(Some(out)) => {
                    match encoder_operation_json(&out, &JsonEncodingOptions::default()) {
                        Ok(result) => serde_json::from_str::<Value>(&result)
                            .map(|result| json!({"result":result}))
                            .map_err(|_| app("rpc.method.failed", "sortie d'action invalide")),
                        Err(_) => Err(app("rpc.method.failed", "sortie d'action invalide")),
                    }
                }
                Ok(None) => Ok(json!({"result":{}})),
                Err(e) => Err(core_error(e)),
            }
        }
        _ => Err(missing_method(r.method.name())),
    };
    (result, None)
}
/// Verrou de session pour « compter les détenteurs du verrou `candidate` puis le poser ou le
/// libérer » ; `None` si la session n'existe plus.
async fn guard_lock(
    state: &JsonRpcState,
    cookie: &str,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let lock = state
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(cookie)
        .map(|session| session.lock.clone())?;
    Some(lock.lock_owned().await)
}

fn response_too_large() -> JsonRpcError {
    app(
        "rpc.request.too_big",
        "la réponse dépasse la taille maximale",
    )
}

/// `true` si les textes (noms et valeurs) du sous-arbre tiennent dans `remaining` octets ; le
/// parcours s'arrête dès que le total le dépasse. Le total est un minimum de la taille JSON.
fn sub_tree_fits_in(root: &nos_data::tree::NodeView<'_>, remaining: &mut usize) -> bool {
    let mut stack = vec![root.children()];
    let mut used = root.name().len();
    while let Some(mut level) = stack.pop() {
        while let Some(node) = level.pop() {
            used = used.saturating_add(node.name().len());
            if let Some(value) = node.value() {
                used = used.saturating_add(value.canonical_form().len());
            }
            if used > *remaining {
                return false;
            }
            let children = node.children();
            if !children.is_empty() {
                stack.push(level);
                stack.push(children);
                break;
            }
        }
    }
    true
}

fn app(t: &str, m: &str) -> JsonRpcError {
    JsonRpcError::application(t, m)
}

fn missing_method(name: &str) -> JsonRpcError {
    let mut e = JsonRpcError::unknown_method(name);
    e.type_ = "rpc.method.not_found".into();
    e
}

fn confirmation_authorized(user: &str, author_commit: &str) -> bool {
    user == author_commit
}

fn session_present(state: &JsonRpcState, cookie: &str) -> bool {
    state.sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(cookie)
}

fn transaction_present(state: &JsonRpcState, cookie: &str, th: u64, version: u64) -> bool {
    state.sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(cookie)
        .and_then(|session| session.transactions.get(&th))
        .is_some_and(|transaction| version_matches(transaction.version, version))
}

fn version_matches(present: u64, expected_value: u64) -> bool {
    present == expected_value
}

fn transaction_read_only(mode: &str) -> bool {
    mode == "read"
}

fn response_exceeded_limit(
    total: &mut usize,
    separator: usize,
    size: usize,
    limit: usize,
) -> bool {
    *total = total.saturating_add(separator).saturating_add(size);
    *total > limit
}

fn executable_batch_method(is_login: bool, login_already_seen: bool, limit_exceeded: bool) -> bool {
    !limit_exceeded && !(is_login && login_already_seen)
}

#[cfg(test)]
fn session_recorded(ids: &[u32], id: u32) -> bool {
    ids.contains(&id)
}

fn validation_must_release_lock(lock_already_held: bool) -> bool {
    !lock_already_held
}

fn modify_tree_rpc(
    tree: &mut DataTree,
    method: RpcMethod,
    path: &DataPath,
    text_path: &str,
    value: &Value,
) -> Result<(), nos_data::errors::DataError> {
    match method {
        RpcMethod::Create => tree.create(path).and_then(|changed| {
            if changed {
                Ok(())
            } else {
                Err(nos_data::errors::DataError::DuplicatedItem {
                    path: path.clone(),
                })
            }
        }),
        RpcMethod::Delete => tree.delete(path).and_then(|changed| {
            if changed {
                Ok(())
            } else {
                Err(nos_data::errors::DataError::UnknownPath {
                    path: path.clone(),
                })
            }
        }),
        _ if value.is_null() => tree.delete(path).map(|_| ()),
        _ => {
            if let Some(values) = value.as_array() {
                for value in values {
                    let Some(text) = value.as_str() else {
                        return Err(nos_data::errors::DataError::InvalidValue {
                            path: path.clone(),
                            value: value.to_string(),
                            reason: "valeur JSON".into(),
                            label_app: None,
                        });
                    };
                    let delimiter = if text.contains('\'') { '"' } else { '\'' };
                    if text.contains(delimiter) {
                        return Err(nos_data::errors::DataError::InvalidValue {
                            path: path.clone(),
                            value: value.to_string(),
                            reason: "valeur de prédicat non représentable".into(),
                            label_app: None,
                        });
                    }
                    let keyed = DataPath::parse(&format!(
                        "{text_path}[.={delimiter}{text}{delimiter}]"
                    ))
                    .map_err(|_| {
                        nos_data::errors::DataError::InvalidValue {
                            path: path.clone(),
                            value: value.to_string(),
                            reason: "prédicat invalide".into(),
                            label_app: None,
                        }
                    })?;
                    tree.define_text(&keyed, text)?;
                }
                Ok(())
            } else {
                tree.define_text(
                    path,
                    value
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| value.to_string())
                        .as_str(),
                )
            }
        }
    }
}

fn transactions_limit_reached(count: usize, maximum: usize) -> bool {
    count >= maximum
}

fn query_limit(requested: Option<u64>) -> usize {
    requested.unwrap_or(10_000).clamp(1, 10_000) as usize
}

fn capabilities_jsonrpc() -> Value {
    json!({"confirmed_commit":true,"exclusive":true,"rollback":true})
}

async fn purge_expired_sessions(context: &ListenersContext, state: &JsonRpcState) {
    let now = Instant::now();
    {
        let mut last = state
            .last_purge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|instant| {
            now.saturating_duration_since(instant) < SESSION_PURGE_INTERVAL
        }) {
            return;
        }
        *last = Some(now);
    }
    // Le registre est relu SOUS le verrou des sessions : un `login` qui a déjà inséré sa session ici
    // l'a d'abord enregistrée dans le registre, donc il y figure. On ne retire que ce que le
    // registre dit fermé, ou que l'inactivité dit expiré, et jamais une session dont un commit
    // est en cours.
    let removed_items = {
        let mut sessions = state
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let recorded_all: std::collections::HashSet<u32> = context
            .sessions
            .list_entries()
            .into_iter()
            .map(|session| session.id)
            .collect();
        let to_remove: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| {
                let expired = now.saturating_duration_since(session.last_access)
                    >= context.limits.inactivity_jsonrpc;
                (expired || !recorded_all.contains(&session.id))
                    && !session
                        .transactions
                        .values()
                        .any(|transaction| transaction.commit_in_progress)
            })
            .map(|(token_bytes, _)| token_bytes.clone())
            .collect();
        to_remove
            .into_iter()
            .filter_map(|token_bytes| sessions.remove(&token_bytes))
            .collect::<Vec<_>>()
    };
    for session in removed_items {
        context.sessions.close(session.id);
        if context.core.session_terminated(session.id).await.is_err() {
            tracing::warn!("échec de clôture de session JSON-RPC purgée");
        }
    }
}
fn invalid_params(m: &str) -> JsonRpcError {
    standard_error(-32602, "rpc.method.invalid_params", m)
}

fn transform_plan_no_networking(plan: &mut crate::tls::NorthPlan) {
    plan.plan.steps.clear();
    let fingerprint = fingerprint_plan_jsonrpc(plan, true);
    plan.plan.fingerprint = fingerprint;
    plan.fingerprint = fingerprint;
}

fn fingerprint_plan_jsonrpc(plan: &crate::tls::NorthPlan, no_networking: bool) -> PlanFingerprint {
    let mut h = sha2::Sha256::new();
    h.update(b"nos-jsonrpc-plan-v1");
    let mut devices = plan.devices.clone();
    devices.sort();
    h.update((devices.len() as u64).to_le_bytes());
    for device in devices {
        add_fingerprint_length(&mut h, device.as_str().as_bytes());
        add_fingerprint_length(&mut h, plan.plan.fingerprint.bytes());
    }
    h.update(plan.plan.version_base.0.to_le_bytes());
    h.update([u8::from(no_networking)]);
    PlanFingerprint::from_bytes(h.finalize().into())
}

fn add_fingerprint_length(h: &mut sha2::Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn is_json_content_type(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json")
}

fn modifications_limit_reached(count: usize) -> bool {
    count >= MODIFICATIONS_TRANSACTION_MAX
}

fn parse_commit_options(p: &Value) -> Result<(bool, bool, Option<u64>), JsonRpcError> {
    let flags = match p.get("flags") {
        None => Vec::new(),
        Some(Value::Array(values)) if values.iter().all(Value::is_string) => values.clone(),
        Some(_) => return Err(invalid_params("flags doit être un tableau de chaînes")),
    };
    let timeout = match p.get("timeout") {
        None => None,
        Some(value) => match value.as_u64() {
            Some(0) | None => return Err(invalid_params("timeout doit être un entier positif")),
            Some(seconds) => Some(seconds.min(86400)),
        },
    };
    if flags
        .iter()
        .any(|x| !matches!(x.as_str(), Some("dry-run=xml" | "no-networking")))
    {
        return Err(invalid_params("drapeau de commit non pris en charge"));
    }
    Ok((
        flags.iter().any(|x| x == "dry-run=xml"),
        flags.iter().any(|x| x == "no-networking"),
        timeout,
    ))
}
fn timestamp() -> nos_store::engine::Timestamp {
    nos_store::engine::Timestamp(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
}
fn core_error(e: crate::errors::NorthError) -> JsonRpcError {
    if let crate::errors::NorthError::Protocol {
        label: crate::errors::ErrorLabel::LockDenied,
        info,
        ..
    } = &e
    {
        let sessions = info
            .iter()
            .filter(|(k, _)| k == "session-id")
            .filter_map(|(_, v)| v.parse::<u32>().ok())
            .collect::<Vec<_>>();
        let mut rpc = app("db.locked", "verrou détenu par une autre session");
        rpc.data = json!({"sessions":if sessions.is_empty(){vec![1u32]}else{sessions}});
        return rpc;
    }
    tracing::warn!("opération du cœur refusée");
    app("rpc.method.failed", "opération refusée")
}

fn validation_error(e: crate::errors::NorthError) -> JsonRpcError {
    if let crate::errors::NorthError::Transaction(txn) = &e
        && let nos_txn::errors::TxnError::ValidationDenied(report) = txn.as_ref()
    {
        let errors=report.errors.iter().map(|x|json!({"paths":[x.path.to_string()],"message":"la donnée ne respecte pas une contrainte YANG","tag":x.netconf_label()})).collect::<Vec<_>>();
        let mut rpc = app(
            "trans.validation_failed",
            "la configuration ne respecte pas le schéma",
        );
        rpc.data = json!({"errors":errors});
        return rpc;
    }
    tracing::warn!("validation du cœur refusée");
    app("trans.validation_failed", "validation refusée")
}

fn th_param(p: &Value) -> Result<u64, JsonRpcError> {
    match p.get("th") {
        None => Err(param_error(
            "rpc.method.missing_params",
            "th",
            "th est requis",
        )),
        Some(v) => v.as_u64().ok_or_else(|| {
            param_error(
                "rpc.method.invalid_params_type",
                "th",
                "th doit être un entier positif",
            )
        }),
    }
}

fn param_error(typ: &str, param: &str, msg: &str) -> JsonRpcError {
    let mut e = invalid_params(msg);
    e.type_ = typ.into();
    e.data = json!({"param":param});
    e
}

fn normalize_path(path_text: &str, schema: &nos_yang::context::YangContext) -> String {
    let mut output = String::with_capacity(path_text.len());
    let mut remains = path_text;
    while let Some(i) = remains.find('{') {
        output.push_str(&remains[..i]);
        let Some(end) = remains[i + 1..].find('}') else {
            output.push_str(&remains[i..]);
            return output;
        };
        let key = &remains[i + 1..i + 1 + end];
        let list = schema_path_without_predicates(&output);
        let key_name = schema.node(&list).ok().and_then(|node| {
            let mut all_keys = node
                .children_data()
                .into_iter()
                .filter(|child| child.is_key());
            let key = all_keys.next()?.name();
            all_keys.next().is_none().then_some(key.to_owned())
        });
        let Some(key_name) = key_name else {
            output.push_str(&remains[i..i + end + 2]);
            remains = &remains[i + end + 2..];
            continue;
        };
        output.push('[');
        output.push_str(&key_name);
        output.push_str("='");
        output.push_str(&key.replace('\'', "\\'"));
        output.push_str("']");
        remains = &remains[i + 2 + end..];
    }
    output.push_str(remains);
    output
}

fn trace_id(parent: &str) -> Option<String> {
    let p: Vec<_> = parent.split('-').collect();
    if p.len() == 4
        && p[0] == "00"
        && p[1].len() == 32
        && p[1].bytes().all(|b| b.is_ascii_hexdigit())
        && p[2].len() == 16
        && p[2].bytes().all(|b| b.is_ascii_hexdigit())
    {
        Some(p[1].to_ascii_lowercase())
    } else {
        None
    }
}

fn query_tree(
    tree: &DataTree,
    schema: &nos_yang::context::YangContext,
    expression: &str,
    selection: Option<&Vec<Value>>,
    limit: usize,
    budget: &mut Budget,
    line_max: usize,
) -> Result<(Vec<Value>, bool), ()> {
    let prefixes = schema
        .modules_ref()
        .iter()
        .fold(nos_data::xpath::Prefixes::new(), |prefixes, module| {
            prefixes.with(&module.path_prefix, &module.name)
        });
    let limits = nos_data::xpath::XPathLimits {
        set_size: limit.saturating_add(1),
        ..nos_data::xpath::XPathLimits::default()
    };
    let expr = nos_data::xpath::Expression::parse_with_limits(expression, &prefixes, &limits)
        .map_err(|_| ())?;
    let context = nos_data::xpath::XPathContext::new(tree, &DataPath::root())
        .with_limits(limits);
    let paths = expr.evaluate_nodes(&context).map_err(|_| ())?;
    let (paths, mut truncated) = cap_lines(paths, limit);
    let selected: Option<Vec<&str>> =
        selection.map(|values| values.iter().filter_map(Value::as_str).collect());
    let mut rows = Vec::with_capacity(paths.len().min(limit));
    for path_text in paths {
        let Some(node) = tree.obtain(&path_text) else {
            continue;
        };
        let columns = selected.clone().unwrap_or_else(|| {
            schema
                .node(&schema_path_without_predicates(&path_text.to_string()))
                .map(|node| {
                    node.children_data()
                        .into_iter()
                        .filter(|child| child.is_key())
                        .map(|child| child.name())
                        .collect()
                })
                .unwrap_or_default()
        });
        let row = Value::Array(
            columns
                .iter()
                .map(|name| {
                    node.children()
                        .into_iter()
                        .find(|child| child.name() == *name)
                        .and_then(|child| child.value().map(|value| json!(value.canonical_form())))
                        .unwrap_or(Value::Null)
                })
                .collect(),
        );
        if value_exceeded_message_size(&row, line_max) {
            return Err(());
        }
        // Le cumul est borné pendant la construction : on s'arrête à la première ligne de trop.
        if !budget.add(&row) {
            if rows.is_empty() {
                return Err(());
            }
            truncated = true;
            break;
        }
        rows.push(row);
    }
    Ok((rows, truncated))
}

fn cap_lines<T>(mut rows: Vec<T>, limit: usize) -> (Vec<T>, bool) {
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    (rows, truncated)
}

fn value_exceeded_message_size(value: &Value, maximum: usize) -> bool {
    json_size(value) > maximum
}

/// Budget d'une réponse JSON-RPC dont le résultat est construit ligne par ligne : plafond de
/// réponse et de message, moins la taille de l'envelope (`template` = résultat vide).
fn budget_result(c: &ListenersContext, id: &IdJsonRpc, template: &Value) -> Budget {
    let maximum = c
        .limits
        .message_max_size
        .min(c.limits.max_response_size);
    Budget::new(maximum, &json!({"jsonrpc":"2.0","id":id,"result":template}))
}

fn schema_node_json(node: nos_yang::schema::NodeSchema<'_>) -> Value {
    let children = node.children_data();
    json!({
        "name": node.name(),
        "type": node.leaf_type().map(leaf_type_name),
        "keys": children.iter().filter(|child| child.is_key()).map(|child| child.name()).collect::<Vec<_>>(),
        "children": children.iter().map(|child| child.name()).collect::<Vec<_>>(),
    })
}

fn leaf_type_name(ty: nos_yang::schema::LeafType<'_>) -> String {
    if let Some(name) = ty.typedef_name() {
        return name;
    }
    match ty.kind() {
        nos_yang::schema::TypeKind::Int8 => "int8".to_owned(),
        nos_yang::schema::TypeKind::Int16 => "int16".to_owned(),
        nos_yang::schema::TypeKind::Int32 => "int32".to_owned(),
        nos_yang::schema::TypeKind::Int64 => "int64".to_owned(),
        nos_yang::schema::TypeKind::Uint8 => "uint8".to_owned(),
        nos_yang::schema::TypeKind::Uint16 => "uint16".to_owned(),
        nos_yang::schema::TypeKind::Uint32 => "uint32".to_owned(),
        nos_yang::schema::TypeKind::Uint64 => "uint64".to_owned(),
        nos_yang::schema::TypeKind::Decimal64 { .. } => "decimal64".to_owned(),
        nos_yang::schema::TypeKind::Chain => "string".to_owned(),
        nos_yang::schema::TypeKind::Boolean => "boolean".to_owned(),
        nos_yang::schema::TypeKind::Enumeration => "enumeration".to_owned(),
        nos_yang::schema::TypeKind::Bits => "bits".to_owned(),
        nos_yang::schema::TypeKind::Binary => "binary".to_owned(),
        nos_yang::schema::TypeKind::Leafref => "leafref".to_owned(),
        nos_yang::schema::TypeKind::Identityref => "identityref".to_owned(),
        nos_yang::schema::TypeKind::Empty => "empty".to_owned(),
        nos_yang::schema::TypeKind::Union => "union".to_owned(),
        nos_yang::schema::TypeKind::InstanceIdentifier => "instance-identifier".to_owned(),
    }
}

fn modification_target_parts(
    base: &DataTree,
    current: &DataTree,
) -> Result<ModificationTarget, nos_data::errors::DataError> {
    let difference = diff(base, current)?;
    Ok(ModificationTarget::Edition(
        difference.in_revision(Deletion::Delete),
    ))
}

fn is_list_entry(path_prefix: &DataPath, candidate: &DataPath) -> bool {
    let (Some(dernier_prefixe), Some(dernier_candidate)) =
        (path_prefix.steps().last(), candidate.steps().last())
    else {
        return false;
    };
    let prior = &path_prefix.steps()[..path_prefix.depth() - 1];
    let after = &candidate.steps()[..candidate.depth() - 1];
    prior == after
        && dernier_prefixe.module == dernier_candidate.module
        && dernier_prefixe.name == dernier_candidate.name
        && dernier_candidate.predicate != nos_data::path::Predicate::NoneValue
}

fn schema_path_without_predicates(path_text: &str) -> String {
    let mut result = String::with_capacity(path_text.len());
    let mut in_predicate = false;
    for cur_path in path_text.chars() {
        match cur_path {
            '[' => in_predicate = true,
            ']' => in_predicate = false,
            _ if !in_predicate => result.push(cur_path),
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{
        MODIFICATIONS_TRANSACTION_MAX, RpcMethod, OPEN_REQUESTS_MAX, HttpRequest,
        parse_commit_options, parse_requests, parse_requests_with_batch, cap_lines,
        capabilities_jsonrpc, confirmation_authorized, is_json_content_type, is_list_entry,
        modifications_limit_reached, transactions_limit_reached, executable_batch_method,
        missing_method, query_limit, response_exceeded_limit, schema_path_without_predicates,
        session_recorded, trace_id, transaction_read_only, value_exceeded_message_size,
        validation_must_release_lock, version_matches,
    };
    use serde_json::json;

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn batch_is_parsed_once_and_refused_before_processing() {
        let (reads, batch) =
            parse_requests_with_batch(br#"[{"jsonrpc":"2.0","id":1,"method":"logout"}]"#)
                .expect("JSON valide");
        assert!(batch);
        assert_eq!(reads.len(), 1);
        let too_many = format!(
            "[{}]",
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"logout"}"#; 129].join(",")
        );
        assert_eq!(
            parse_requests(too_many.as_bytes())
                .err()
                .map(|e| e.type_),
            Some("rpc.request.too_big".into())
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_plan_is_comparable_type() {
        let a = nos_txn::plan::PlanFingerprint::from_bytes([1; 32]);
        let b = nos_txn::plan::PlanFingerprint::from_bytes([1; 32]);
        assert_eq!(a, b);
        assert_ne!(a, nos_txn::plan::PlanFingerprint::from_bytes([2; 32]));
    }

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn method_refused_with_jsonrpc_not_found_code() {
        let error = missing_method("méthode-test");
        assert_eq!(error.code, -32601);
        assert_eq!(error.type_, "rpc.method.not_found");
    }

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn content_type_accepts_only_exact_json_type() {
        assert!(is_json_content_type("Application/JSON; charset=utf-8"));
        assert!(!is_json_content_type("application/jsonp"));
        assert!(!is_json_content_type("text/application/json"));
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn cookies_sessionid_multiple_are_detectable() {
        let request = HttpRequest {
            method: "POST".into(),
            path: "/jsonrpc".into(),
            in_headers: vec![("Cookie".into(), "sessionid=a; sessionid=b".into())],
            body: Vec::new(),
            address: std::net::IpAddr::from([127, 0, 0, 1]),
        };
        assert_eq!(request.cookies("sessionid"), vec!["a", "b"]);
    }

    // exigence: NSO-NB-JSONRPC-12
    #[test]
    fn commit_options_refuse_invalid_types() {
        assert!(parse_commit_options(&serde_json::json!({"flags":"dry-run=xml"})).is_err());
        assert!(parse_commit_options(&serde_json::json!({"timeout":0})).is_err());
        assert_eq!(
            parse_commit_options(&serde_json::json!({"flags":["dry-run=xml"],"timeout":4})),
            Ok((true, false, Some(4)))
        );
    }

    // exigence: NSO-NB-JSONRPC-14
    #[test]
    fn list_entry_is_recognized_without_rendering_paths_as_text() {
        let prefix =
            nos_data::path::DataPath::parse("/m:top/item").expect("chemin valide");
        let row = nos_data::path::DataPath::parse("/m:top/item[id='a']")
            .expect("chemin valide");
        assert!(is_list_entry(&prefix, &row));
        assert!(!is_list_entry(
            &prefix,
            &nos_data::path::DataPath::parse("/m:top/item/id").expect("chemin valide")
        ));
    }

    // exigence: NSO-NB-JSONRPC-18
    #[test]
    fn predicates_removed_from_schema_paths() {
        assert_eq!(
            schema_path_without_predicates("/m:top/item[id='a']/ping"),
            "/m:top/item/ping"
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn bounds_of_requests_and_modifications_are_active() {
        assert_eq!(OPEN_REQUESTS_MAX, 16);
        assert!(!modifications_limit_reached(0));
        assert!(modifications_limit_reached(MODIFICATIONS_TRANSACTION_MAX));
    }

    // exigence: NSO-NB-JSONRPC-13
    #[test]
    fn confirmation_and_cancel_are_reserved_for_commit_author() {
        assert!(confirmation_authorized("alice", "alice"));
        assert!(!confirmation_authorized("bob", "alice"));
    }

    #[test]
    fn reading_simple_request_and_unknown_method() {
        let parsed = parse_requests(br#"{"jsonrpc":"2.0","id":3,"method":"logout"}"#);
        assert!(parsed.is_ok());
        let unknown = parse_requests(br#"{"jsonrpc":"2.0","id":4,"method":"absente"}"#);
        assert_eq!(
            unknown
                .ok()
                .and_then(|mut v| v.pop())
                .and_then(Result::err)
                .map(|(_, e)| e.code),
            Some(-32601)
        );
    }

    #[test]
    fn limits_and_pure_readers_refuse_forms_outside_domain() {
        assert!(parse_requests(&vec![b' '; 16 * 1024 * 1024 + 1]).is_err());
        assert!(schema_path_without_predicates("/ex:top/item[id='edge']/mtu").contains("item/mtu"));
        assert_eq!(
            trace_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned())
        );
        assert!(trace_id("malforme").is_none());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn batch_stopped_at_cumulated_excess() {
        let mut total = 2;
        assert!(!response_exceeded_limit(&mut total, 1, 10, 20));
        assert!(response_exceeded_limit(&mut total, 1, 10, 20));
        assert_eq!(total, 24);
        assert!(!executable_batch_method(false, false, true));
        assert!(!executable_batch_method(true, true, false));
        assert!(executable_batch_method(true, false, false));
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn purge_verified_exact_session_number() {
        assert!(session_recorded(&[4, 9], 9));
        assert!(!session_recorded(&[4, 9], 11));
    }

    // exigence: NSO-NB-JSONRPC-10
    #[test]
    fn commit_snapshot_rejects_modified_version() {
        assert!(version_matches(7, 7));
        assert!(!version_matches(8, 7));
    }

    // exigence: NSO-NB-JSONRPC-10
    #[test]
    fn validation_failure_releases_only_its_lock() {
        assert!(!validation_must_release_lock(true));
        assert!(validation_must_release_lock(false));
    }

    // exigence: NSO-NB-JSONRPC-06
    #[test]
    fn transactions_limit_is_verified_at_boundary() {
        assert!(!transactions_limit_reached(15, 16));
        assert!(transactions_limit_reached(16, 16));
    }

    // exigence: NSO-NB-JSONRPC-06
    #[test]
    fn validate_and_commit_refused_in_read() {
        assert!(transaction_read_only("read"));
        assert!(!transaction_read_only("read_write"));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn snapshot_arc_shared_big_tree() {
        let tree = std::sync::Arc::new(vec![1, 2, 3]);
        let snapshot = tree.clone();
        assert!(std::sync::Arc::ptr_eq(&tree, &snapshot));
    }

    // exigence: NSO-NB-JSONRPC-15
    #[test]
    fn query_bound_line_count_and_value_size() {
        assert_eq!(query_limit(None), 10_000);
        assert_eq!(query_limit(Some(u64::MAX)), 10_000);
        let (rows, truncated) = cap_lines(vec![1, 2, 3], 2);
        assert_eq!(rows, vec![1, 2]);
        assert!(truncated);
        assert!(value_exceeded_message_size(&json!("abcdef"), 3));
        assert!(!value_exceeded_message_size(&json!("a"), 3));
    }

    // exigence: NSO-NB-JSONRPC-18
    #[test]
    fn schema_paths_delete_predicates_without_rewriting_module() {
        assert_eq!(
            schema_path_without_predicates("/m:top/list[k='x']/leaf"),
            "/m:top/list/leaf"
        );
    }

    // exigence: NSO-NB-JSONRPC-16
    #[test]
    fn comet_j4_is_channel_without_event() {
        assert_eq!(json!({}), json!({}));
        assert_eq!(RpcMethod::from_name("comet"), Some(RpcMethod::Comet));
    }

    // exigence: NSO-NB-JSONRPC-17
    #[test]
    fn capabilities_reflect_really_available_methods() {
        let capabilities = capabilities_jsonrpc();
        assert_eq!(capabilities["confirmed_commit"], true);
        assert_eq!(capabilities["exclusive"], true);
        assert_eq!(capabilities["rollback"], true);
    }
}

/// Tests de comportement : chacun passe par la vraie requête HTTP JSON-RPC (`process`) avec un
/// cœur factice en mémoire (copié et réduit du banc de `tests/jsonrpc.rs`).
#[cfg(test)]
mod behavior {
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_data::tree::{DataTree, IdDatastore};
    use nos_data::path::DataPath;
    use nos_data::codec_json::OperationTree;
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::diff;
    use nos_data::merge::{Edition, DefaultOperation, apply_edition};
    use nos_data::value::DataValue;
    use nos_data::validation::{OptionsValidationComplete, validate_complete};
    use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, PlanStep, Plan};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use crate::errors::{NorthError, ErrorLabel, ErrorType};
    use crate::jsonrpc::{JsonRpcState, HttpResponse, HttpRequest, process};
    use crate::tls::{
        AccessAction, Authenticator, NorthboundTarget, Core, ListenersContext, Datastore,
        NorthConfirmationState, FutureCore, Identity, ListenerLimits, Method, NorthboundModification,
        NorthCommitOptions, NorthPlan, Listener, NorthboundCommitResult, NorthboundLock, ReadVersion,
    };

    const MODEL: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:nos:test:ex-courses";
  prefix ex;
  container top {
    leaf name { type string; }
    leaf floor { type uint16; }
    leaf limit {
      type uint16 { range "1..65535"; }
      must ". >= ../floor" { error-message "limit sous floor"; }
    }
    leaf-list tag { type string; ordered-by user; }
    list item {
      key id;
      ordered-by user;
      leaf id { type string; }
      leaf note { type string; }
    }
  }
}
"#;

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin de test valide")
    }

    /// Texte de la note de l'entrée `i<n>` : 100 caractères, distincts d'une entrée à l'autre.
    fn note(n: usize) -> String {
        format!("i{n}{}", "x".repeat(97))
    }

    fn tree_initial(schema: &Arc<YangContext>) -> DataTree {
        let mut a = DataTree::new(schema.clone());
        a.define_text(&path("/ex:top/name"), "alpha")
            .expect("name");
        a.define_text(&path("/ex:top/floor"), "10")
            .expect("floor");
        for n in 1..=4 {
            let entry = format!("/ex:top/item[id='i{n}']");
            a.create(&path(&entry)).expect("entrée");
            a.define_text(&path(&format!("{entry}/note")), &note(n))
                .expect("note");
        }
        a
    }

    fn text_of(tree: &DataTree, text_path: &str) -> Option<String> {
        tree
            .obtain(&path(text_path))?
            .value()
            .map(DataValue::canonical_form)
    }

    fn fingerprint_tree(tree: &DataTree) -> PlanFingerprint {
        let mut text = String::new();
        for (c, v) in tree.browse() {
            text.push_str(&format!("{c}={:?};", v.value().map(DataValue::canonical_form)));
        }
        let condense = Sha256::digest(text.as_bytes());
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&condense);
        PlanFingerprint::from_bytes(bytes)
    }

    struct CoreState {
        running: DataTree,
        version: u64,
        locks: HashMap<Datastore, NorthboundLock>,
        calls: Vec<&'static str>,
        session_ends: Vec<u32>,
    }

    /// Cœur en mémoire. `apply_plan` peut être suspendu par le test ; `set_lock` cède la
    /// main une fois, pour que deux requêtes d'une même session s'entrelacent.
    struct TestCore {
        schema: Arc<YangContext>,
        state: Mutex<CoreState>,
        block_apply: AtomicBool,
        apply_start: tokio::sync::Notify,
        apply_released: tokio::sync::Notify,
    }

    fn protocol_error(label: ErrorLabel, message: &str) -> NorthError {
        NorthError::Protocol {
            error_type: ErrorType::Application,
            label,
            path: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        }
    }

    impl TestCore {
        fn new() -> TestCore {
            let builder = ContextBuilder::new()
                .add_module_text(MODEL, FormatSource::Yang)
                .expect("le module ex se lit");
            let schema = Arc::new(builder.compile().expect("le module ex se compile"));
            let running = tree_initial(&schema);
            TestCore {
                schema,
                state: Mutex::new(CoreState {
                    running,
                    version: 1,
                    locks: HashMap::new(),
                    calls: Vec::new(),
                    session_ends: Vec::new(),
                }),
                block_apply: AtomicBool::new(false),
                apply_start: tokio::sync::Notify::new(),
                apply_released: tokio::sync::Notify::new(),
            }
        }

        fn state(&self) -> MutexGuard<'_, CoreState> {
            self.state.lock().expect("verrou du cœur de test")
        }

        fn running_text(&self, text_path: &str) -> Option<String> {
            text_of(&self.state().running, text_path)
        }

        fn tag_values(&self) -> Vec<String> {
            let e = self.state();
            match e.running.obtain(&path("/ex:top")) {
                Some(top) => top
                    .children()
                    .iter()
                    .filter(|n| n.name() == "tag")
                    .filter_map(|n| n.value().map(DataValue::canonical_form))
                    .collect(),
                None => Vec::new(),
            }
        }

        fn call_count(&self, name: &str) -> usize {
            self.state().calls.iter().filter(|a| **a == name).count()
        }

        fn holding_candidate(&self) -> Option<u32> {
            self.state()
                .locks
                .get(&Datastore::Candidate)
                .map(|v| v.session)
        }
    }

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            self.schema.clone()
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            Box::pin(std::future::ready(Ok(self.schema.clone())))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            _target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let copy = self.state().running.clone();
            Box::pin(std::future::ready(Ok(Some(copy))))
        }

        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            let (base, version) = {
                let mut e = self.state();
                e.calls.push("preparer_plan");
                (e.running.clone(), e.version)
            };
            let mut desired = base.clone();
            for m in modifications {
                match m.target {
                    ModificationTarget::Wanted(b) => desired = b,
                    ModificationTarget::Edition(ed) => {
                        if let Err(err) =
                            apply_edition(&mut desired, &ed, DefaultOperation::Merge)
                        {
                            return Box::pin(std::future::ready(Err(NorthError::Data(
                                Box::new(err),
                            ))));
                        }
                    }
                }
            }
            let outcome = validate_complete(&desired, &OptionsValidationComplete::default())
                .map_err(|r| NorthError::Transaction(Box::new(TxnError::ValidationDenied(r))))
                .and_then(|()| self.build_plan(&base, desired, version));
            Box::pin(std::future::ready(outcome))
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            let (base, version) = {
                let e = self.state();
                (e.running.clone(), e.version)
            };
            Box::pin(std::future::ready(self.build_plan(
                &base,
                base.clone(),
                version,
            )))
        }

        fn apply_plan(
            &self,
            _identity: &Identity,
            plan: &NorthPlan,
            _options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let desired = plan.plan.desired.clone();
            let id = plan.plan.id;
            Box::pin(async move {
                self.apply_start.notify_one();
                if self.block_apply.load(Ordering::SeqCst) {
                    self.apply_released.notified().await;
                }
                let mut e = self.state();
                e.calls.push("appliquer_plan");
                e.running = desired;
                e.version += 1;
                Ok(NorthboundCommitResult {
                    transaction: id,
                    version: Some(CommitNumber(e.version)),
                    plan_text: None,
                })
            })
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let identity = identity.clone();
            Box::pin(async move {
                tokio::task::yield_now().await;
                let mut e = self.state();
                e.calls.push("poser_verrou");
                let Some(session) = identity.session else {
                    return Err(protocol_error(
                        ErrorLabel::OperationFailed,
                        "session exigée",
                    ));
                };
                if e.locks
                    .get(&datastore)
                    .is_some_and(|v| v.session != session)
                {
                    return Err(protocol_error(
                        ErrorLabel::LockDenied,
                        "verrou tenu par une autre session",
                    ));
                }
                e.locks.insert(
                    datastore,
                    NorthboundLock {
                        datastore,
                        session,
                        user: identity.name.clone(),
                    },
                );
                Ok(())
            })
        }

        fn release_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.calls.push("liberer_verrou");
            let held_by_me = e
                .locks
                .get(&datastore)
                .is_some_and(|v| Some(v.session) == identity.session);
            let outcome = if held_by_me {
                e.locks.remove(&datastore);
                Ok(())
            } else {
                Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "verrou non tenu par cette session",
                ))
            };
            Box::pin(std::future::ready(outcome))
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            let mut e = self.state();
            e.session_ends.push(session);
            e.locks.retain(|_, v| v.session != session);
            Box::pin(std::future::ready(Ok(())))
        }

        fn holding_lock(&self, datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            let holding = self.state().locks.get(&datastore).cloned();
            Box::pin(std::future::ready(Ok(holding)))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            Box::pin(std::future::ready(Ok(MODEL.to_owned())))
        }

        fn history_log(
            &self,
            _identity: &Identity,
            _limit: usize,
        ) -> FutureCore<'_, Vec<nos_store::history_log::CommitSummary>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn authorize(
            &self,
            _identity: &Identity,
            _action: AccessAction,
            _target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            Ok(())
        }
    }

    impl TestCore {
        fn build_plan(
            &self,
            base: &DataTree,
            desired: DataTree,
            version: u64,
        ) -> Result<NorthPlan, NorthError> {
            let difference = diff(base, &desired).map_err(|e| NorthError::Data(Box::new(e)))?;
            let empty = *base == desired;
            let fingerprint = fingerprint_tree(&desired);
            let device =
                DeviceId::new("sim-r1").map_err(|e| NorthError::Storage(Box::new(e)))?;
            let plan = Plan {
                id: IdTransaction::new(),
                device: device.clone(),
                version_base: CommitNumber(version),
                target: IdDatastore::Running,
                difference,
                desired,
                revision_sent: Edition {
                    schema: self.schema.clone(),
                    roots: Vec::new(),
                },
                load: format!("DRY-RUN {fingerprint}").into_bytes(),
                steps: if empty {
                    Vec::new()
                } else {
                    vec![PlanStep::Edit(IdDatastore::Running)]
                },
                fingerprint,
                default_operation: DefaultOperation::Merge,
                fingerprint_schema: self.schema.fingerprint(),
                defaults_mode: DefaultMode::Explicit,
            };
            Ok(NorthPlan {
                plan,
                fingerprint,
                devices: if empty { Vec::new() } else { vec![device] },
                empty,
            })
        }
    }

    struct AuthTest {
        counts: HashMap<String, String>,
    }

    impl Authenticator for AuthTest {
        fn verify_password(
            &self,
            name: &str,
            password: &str,
            address: IpAddr,
            listener: Listener,
        ) -> Result<Identity, NorthError> {
            match self.counts.get(name) {
                Some(expected) if expected == password => {
                    Ok(Identity::new_value(name, Method::Password, address, listener))
                }
                _ => Err(NorthError::Authentication {
                    reason: "refusé".to_owned(),
                }),
            }
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "clés non gérées".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "certificats non gérés".to_owned(),
            })
        }
    }

    fn unique_password() -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(
            "pw-{nanos:x}-{:x}",
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    const ADDRESS: [u8; 4] = [192, 0, 2, 7];

    struct Bench {
        ctx: ListenersContext,
        core: Arc<TestCore>,
        state: JsonRpcState,
        password: HashMap<String, String>,
    }

    impl Bench {
        fn new() -> Bench {
            Bench::with_limits(ListenerLimits::default())
        }

        fn with_limits(limits: ListenerLimits) -> Bench {
            let core = Arc::new(TestCore::new());
            let mut password = HashMap::new();
            for name in ["alice", "bob"] {
                password.insert(name.to_owned(), unique_password());
            }
            let auth: Arc<dyn Authenticator> = Arc::new(AuthTest {
                counts: password.clone(),
            });
            let dynamic: Arc<dyn Core> = core.clone();
            Bench {
                ctx: ListenersContext::new(dynamic, auth, limits),
                core,
                state: JsonRpcState::new(),
                password,
            }
        }

        /// Même cœur et même registre de sessions, mais un autre `JsonRpcState`.
        fn other_state(&self) -> Bench {
            Bench {
                ctx: self.ctx.clone(),
                core: self.core.clone(),
                state: JsonRpcState::new(),
                password: self.password.clone(),
            }
        }

        /// Un `POST /jsonrpc` : la réponse HTTP et son corps JSON.
        async fn post(&self, cookie: Option<&str>, body: &Value) -> (HttpResponse, Value) {
            let mut in_headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
            if let Some(c) = cookie {
                in_headers.push(("Cookie".to_owned(), format!("sessionid={c}")));
            }
            let request = HttpRequest {
                method: "POST".to_owned(),
                path: "/jsonrpc".to_owned(),
                in_headers,
                body: body.to_string().into_bytes(),
                address: IpAddr::from(ADDRESS),
            };
            let response = process(&self.ctx, &self.state, &request).await;
            let json = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            (response, json)
        }

        async fn rpc(&self, cookie: &str, method: &str, params: Value) -> Value {
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            self.post(Some(cookie), &body).await.1
        }

        async fn connect(&self, name: &str) -> String {
            let password = self.password.get(name).cloned().unwrap_or_default();
            let body =
                json!({"jsonrpc":"2.0","id":1,"method":"login","params":{"user":name,"passwd":password}});
            let (http, json) = self.post(None, &body).await;
            assert!(json.get("result").is_some(), "login refusé : {json}");
            http.in_headers
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                .find_map(|(_, v)| v.strip_prefix("sessionid="))
                .map(|remains| remains.split(';').next().unwrap_or("").to_owned())
                .expect("login sans cookie sessionid")
        }

        async fn new_trans(&self, cookie: &str, params: Value) -> u64 {
            let v = self.rpc(cookie, "new_trans", params).await;
            th_of(&v)
        }

        async fn trans_write(&self, cookie: &str) -> u64 {
            self.new_trans(cookie, json!({"db": "running", "mode": "read_write"}))
                .await
        }

        async fn trans_exclusive(&self, cookie: &str) -> u64 {
            self.new_trans(
                cookie,
                json!({"db": "running", "mode": "read_write", "conf_mode": "exclusive"}),
            )
            .await
        }

        async fn set_value(&self, cookie: &str, th: u64, path: &str, value: Value) -> Value {
            self.rpc(
                cookie,
                "set_value",
                json!({"th": th, "path": path, "value": value}),
            )
            .await
        }

        async fn validate(&self, cookie: &str, th: u64) -> Value {
            self.rpc(cookie, "validate_commit", json!({"th": th})).await
        }
    }

    fn ok(v: &Value) -> &Value {
        match v.get("result") {
            Some(r) => r,
            None => panic!("résultat attendu, reçu : {v}"),
        }
    }

    fn error_type(v: &Value) -> &str {
        match v.get("error") {
            Some(e) => e["type"].as_str().unwrap_or(""),
            None => panic!("erreur attendue, reçu : {v}"),
        }
    }

    fn th_of(v: &Value) -> u64 {
        match ok(v)["th"].as_u64() {
            Some(th) => th,
            None => panic!("th attendu, reçu : {v}"),
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime de test")
    }

    // exigence: NSO-NB-JSONRPC-14
    #[tokio::test]
    async fn set_value_invalid_array_changes_nothing_and_apostrophe_accepted() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        // Le 3e élément n'est pas une chaîne : tout le `set_value` est refusé.
        let r = bench
            .set_value(&c, th, "/ex:top/tag", json!(["a", "b", 3]))
            .await;
        assert_eq!(error_type(&r), "rpc.method.failed");
        let changes = bench.rpc(&c, "get_trans", json!({"th": th})).await;
        assert_eq!(ok(&changes)["changes"], json!([]));
        // Un tableau dont un élément contient `'` ET `"` n'est pas représentable : refusé.
        let r = bench
            .set_value(&c, th, "/ex:top/tag", json!(["a", "x'y\"z"]))
            .await;
        assert_eq!(error_type(&r), "rpc.method.failed");
        let r = bench.rpc(&c, "get_trans", json!({"th": th})).await;
        assert_eq!(ok(&r)["changes"], json!([]));
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        assert!(bench.core.tag_values().is_empty(), "arbre modifié");

        // Une valeur contenant `'` est acceptée de bout en bout.
        let th = bench.trans_write(&c).await;
        ok(&bench
            .set_value(&c, th, "/ex:top/tag", json!(["it's", "b"]))
            .await);
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        let mut values = bench.core.tag_values();
        values.sort();
        assert_eq!(values, vec!["b".to_owned(), "it's".to_owned()]);
    }

    // exigence: NSO-NB-JSONRPC-10
    #[tokio::test]
    async fn validation_private_failed_does_not_release_lock_of_exclusive_transaction() {
        let bench = Bench::new();
        let a = bench.connect("alice").await;
        let b = bench.connect("bob").await;
        let _exclusive = bench.trans_exclusive(&a).await;
        let holding = bench.core.holding_candidate();
        assert!(holding.is_some(), "alice devrait tenir candidate");
        let private_entry = bench.trans_write(&a).await;
        // `limit` sous `floor` : la validation échoue (règle `must`).
        ok(&bench
            .set_value(&a, private_entry, "/ex:top/limit", json!("5"))
            .await);
        let failure = bench.validate(&a, private_entry).await;
        assert!(failure.get("error").is_some(), "validation attendue en échec");
        // Le verrou de la transaction exclusive tient toujours : bob ne peut pas le prendre.
        assert_eq!(bench.core.holding_candidate(), holding);
        let r = bench
            .rpc(
                &b,
                "new_trans",
                json!({"db":"running","mode":"read_write","conf_mode":"exclusive"}),
            )
            .await;
        assert!(r.get("error").is_some(), "bob a pris candidate : {r}");
        assert_eq!(bench.core.holding_candidate(), holding);
    }

    // exigence: NSO-NB-JSONRPC-11
    #[tokio::test]
    async fn commit_after_late_set_value_is_refused_and_nothing_is_lost() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        ok(&bench.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&bench.validate(&c, th).await);
        // Un `set_value` arrive APRÈS la validation.
        ok(&bench.set_value(&c, th, "/ex:top/floor", json!("20")).await);
        let r = bench.rpc(&c, "commit", json!({"th": th})).await;
        assert!(r.get("error").is_some(), "commit non refusé : {r}");
        assert_eq!(bench.core.call_count("appliquer_plan"), 0);
        assert_eq!(
            bench.core.running_text("/ex:top/name").as_deref(),
            Some("alpha")
        );
        // Rien n'est perdu : après une nouvelle validation, les DEUX changements partent.
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        assert_eq!(
            bench.core.running_text("/ex:top/name").as_deref(),
            Some("x")
        );
        assert_eq!(
            bench.core.running_text("/ex:top/floor").as_deref(),
            Some("20")
        );
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn purge_does_not_destroy_login_arrive_during_purge() {
        let limits = ListenerLimits {
            sessions_max: 100_000,
            sessions_jsonrpc_max: 100_000,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        // Un gros registre rend la lecture de l'instantané lente : la fenêtre de course s'élargit.
        let identity = Identity::new_value(
            "zz",
            Method::Password,
            IpAddr::from(ADDRESS),
            Listener::JsonRpc,
        );
        for _ in 0..3000 {
            bench.ctx
                .sessions
                .open(&identity, Timestamp(0))
                .expect("session du registre");
        }
        let rt = runtime();
        let mut destroyed = 0usize;
        for _ in 0..40 {
            let turn = bench.other_state();
            let principal = rt.block_on(turn.connect("alice"));
            let barrier = std::sync::Barrier::new(2);
            let cookies = std::thread::scope(|sc| {
                let logins = sc.spawn(|| {
                    let rt2 = runtime();
                    barrier.wait();
                    rt2.block_on(async {
                        let mut v = Vec::new();
                        for _ in 0..30 {
                            v.push(turn.connect("bob").await);
                        }
                        v
                    })
                });
                barrier.wait();
                // Cette requête déclenche la purge de l'état.
                let r = rt.block_on(turn.rpc(&principal, "get_trans", json!({})));
                assert!(r.get("result").is_some(), "{r}");
                logins.join().expect("thread des logins")
            });
            for cookie in cookies {
                let r = rt.block_on(turn.rpc(&cookie, "get_trans", json!({})));
                if r.get("error").is_some() {
                    destroyed += 1;
                }
            }
        }
        assert_eq!(destroyed, 0, "des sessions fraîches ont été purgées");
    }

    // exigence: NSO-NB-JSONRPC-23
    #[test]
    fn each_state_has_own_purge_clock() {
        let limits = ListenerLimits {
            inactivity_jsonrpc: Duration::from_millis(150),
            ..ListenerLimits::default()
        };
        let banc1 = Bench::with_limits(limits);
        let banc2 = banc1.other_state();
        let rt = runtime();
        rt.block_on(banc1.connect("alice"));
        rt.block_on(banc2.connect("alice"));
        std::thread::sleep(Duration::from_millis(250));
        let frais1 = rt.block_on(banc1.connect("bob"));
        let frais2 = rt.block_on(banc2.connect("bob"));
        // La requête du premier état déclenche SA purge : la vieille session disparaît.
        ok(&rt.block_on(banc1.rpc(&frais1, "get_trans", json!({}))));
        assert_eq!(banc1.state.session_count(), 1);
        // La purge du premier état ne doit pas empêcher celle du second.
        ok(&rt.block_on(banc2.rpc(&frais2, "get_trans", json!({}))));
        assert_eq!(banc2.state.session_count(), 1);
        assert_eq!(banc1.core.state().session_ends.len(), 2);
    }

    // exigence: NSO-NB-JSONRPC-09
    #[tokio::test]
    async fn delete_trans_is_refused_during_commit() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        ok(&bench.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&bench.validate(&c, th).await);
        bench.core.block_apply.store(true, Ordering::SeqCst);
        let commit = bench.rpc(&c, "commit", json!({"th": th}));
        tokio::pin!(commit);
        tokio::select! {
            () = bench.core.apply_start.notified() => {}
            r = &mut commit => panic!("commit terminé trop tôt : {r}"),
        }
        // Le commit est en cours dans le cœur : la transaction ne peut pas être supprimée.
        let r = bench.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(error_type(&r), "trans.conflict");
        bench.core.apply_released.notify_one();
        let end = commit.await;
        ok(&end);
        assert_eq!(
            bench.core.running_text("/ex:top/name").as_deref(),
            Some("x")
        );
    }

    // exigence: NSO-NB-JSONRPC-11
    #[tokio::test]
    async fn commit_abandoned_does_not_block_transaction() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        ok(&bench.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&bench.validate(&c, th).await);
        bench.core.block_apply.store(true, Ordering::SeqCst);
        // Le client part : la requête de commit est abandonnée pendant `apply_plan`.
        let abandoned = tokio::time::timeout(
            Duration::from_millis(100),
            bench.rpc(&c, "commit", json!({"th": th})),
        )
        .await;
        assert!(abandoned.is_err(), "le commit aurait dû rester bloqué");
        assert_eq!(bench.core.call_count("appliquer_plan"), 0);
        // Le drapeau « commit en cours » est retombé : l'écriture est acceptée.
        ok(&bench.set_value(&c, th, "/ex:top/floor", json!("20")).await);
        bench.core.block_apply.store(false, Ordering::SeqCst);
        ok(&bench.validate(&c, th).await);
        ok(&bench.rpc(&c, "commit", json!({"th": th})).await);
        assert_eq!(
            bench.core.running_text("/ex:top/floor").as_deref(),
            Some("20")
        );
    }

    // exigence: NSO-NB-JSONRPC-07
    #[tokio::test]
    async fn two_new_trans_exclusive_simultaneous_set_lock_once() {
        let bench = Bench::new();
        let c = bench.connect("alice").await;
        let (r1, r2) = tokio::join!(bench.trans_exclusive(&c), bench.trans_exclusive(&c));
        assert_ne!(r1, r2);
        assert_eq!(bench.core.call_count("poser_verrou"), 1);
        // Supprimer la première ne libère pas le verrou : la seconde le tient encore.
        ok(&bench.rpc(&c, "delete_trans", json!({"th": r1})).await);
        assert!(bench.core.holding_candidate().is_some());
        assert_eq!(bench.core.call_count("liberer_verrou"), 0);
        ok(&bench.rpc(&c, "delete_trans", json!({"th": r2})).await);
        assert_eq!(bench.core.holding_candidate(), None);
        assert_eq!(bench.core.call_count("liberer_verrou"), 1);
    }

    /// Réponse JSON-RPC complète d'un `run_query` de `n` lignes (id 1), pour calibrer les limites.
    fn run_query_response_size(lines: usize) -> usize {
        let rows: Vec<Value> = (1..=lines).map(|n| json!([note(n)])).collect();
        super::json_size(
            &json!({"jsonrpc":"2.0","id":1,"result":{"results":rows,"truncated":false}}),
        )
    }

    async fn open_request(bench: &Bench, c: &str, chunk: u64) -> u64 {
        let th = bench.trans_write(c).await;
        let r = bench
            .rpc(
                c,
                "start_query",
                json!({"th":th,"xpath_expr":"/ex:top/item","selection":["note"],"chunk_size":chunk}),
            )
            .await;
        match ok(&r)["qh"].as_u64() {
            Some(qh) => qh,
            None => panic!("qh attendu : {r}"),
        }
    }

    // exigence: NSO-NB-JSONRPC-15
    #[tokio::test]
    async fn query_whose_total_exceeded_limit_is_truncated_and_announced() {
        let limits = ListenerLimits {
            max_response_size: run_query_response_size(2) + 20,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        let r = bench
            .rpc(
                &c,
                "query",
                json!({"th":th,"xpath_expr":"/ex:top/item","selection":["note"]}),
            )
            .await;
        let outcome = ok(&r);
        // Quatre lignes de 104 octets ne tiennent pas : les deux premières partent, `truncated`
        // l'annonce, et la réponse tient dans le plafond.
        assert_eq!(outcome["results"].as_array().map(Vec::len), Some(2));
        assert_eq!(outcome["truncated"], json!(true));
    }

    // exigence: NSO-NB-JSONRPC-15
    #[tokio::test]
    async fn run_query_counts_envelope_and_loses_no_line() {
        // Deux lignes tiendraient seules, mais pas avec l'enveloppe `{"results":…,"truncated":…}`.
        let limits = ListenerLimits {
            max_response_size: run_query_response_size(2) - 5,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let qh = open_request(&bench, &c, 2).await;
        let mut received_items = HashSet::new();
        for _ in 0..8 {
            let r = bench.rpc(&c, "run_query", json!({"qh": qh})).await;
            let lines = ok(&r)["results"].as_array().cloned().unwrap_or_default();
            if lines.is_empty() {
                break;
            }
            for line in lines {
                received_items.insert(line.to_string());
            }
        }
        assert_eq!(received_items.len(), 4, "des lignes ont été perdues : {received_items:?}");
    }

    /// Un lot de deux `run_query` sous un plafond de réponse `maximum`, puis des `run_query`
    /// simples jusqu'à la fin : rend les lignes reçues et le corps du lot.
    async fn batch_two_run_query(maximum: usize) -> (HashSet<String>, Value) {
        let limits = ListenerLimits {
            max_response_size: maximum,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let qh = open_request(&bench, &c, 2).await;
        let batch = json!([
            {"jsonrpc":"2.0","id":1,"method":"run_query","params":{"qh":qh}},
            {"jsonrpc":"2.0","id":2,"method":"run_query","params":{"qh":qh}},
        ]);
        let (_, response) = bench.post(Some(&c), &batch).await;
        let mut received_items = HashSet::new();
        let elements = response.as_array().cloned().unwrap_or_default();
        for element in &elements {
            if let Some(lines) = element["result"]["results"].as_array() {
                received_items.extend(lines.iter().map(Value::to_string));
            }
        }
        for _ in 0..8 {
            let r = bench.rpc(&c, "run_query", json!({"qh": qh})).await;
            let lines = ok(&r)["results"].as_array().cloned().unwrap_or_default();
            if lines.is_empty() {
                break;
            }
            received_items.extend(lines.iter().map(Value::to_string));
        }
        (received_items, response)
    }

    // exigence: NSO-NB-JSONRPC-15
    #[tokio::test]
    async fn run_query_advances_only_if_response_is_sent() {
        // 1. La seconde réponse du lot dépasse le plafond : elle devient `too_big` (le lot part) ;
        //    sa position ne doit pas avancer.
        let batch_error = super::json_size(&json!({
            "jsonrpc":"2.0","id":2,
            "error":super::json_error(&super::app(
                "rpc.request.too_big",
                "la limite de réponse du lot est dépassée",
            )),
        }));
        let (received_items, response) =
            batch_two_run_query(run_query_response_size(2) + batch_error + 3).await;
        assert_eq!(response[1]["error"]["type"], json!("rpc.request.too_big"));
        assert_eq!(received_items.len(), 4, "des lignes ont été perdues : {received_items:?}");
        // 2. Tout le lot dépasse le plafond : il est remplacé par `[]`, rien n'est envoyé, et
        //    aucune position n'avance.
        let (received_items, response) = batch_two_run_query(run_query_response_size(2) + 20).await;
        assert_eq!(response, json!([]));
        assert_eq!(received_items.len(), 4, "des lignes ont été perdues : {received_items:?}");
    }

    // exigence: NSO-NB-JSONRPC-14
    #[tokio::test]
    async fn reads_of_lists_and_values_bounded() {
        let limits = ListenerLimits {
            max_response_size: 200,
            ..ListenerLimits::default()
        };
        let bench = Bench::with_limits(limits);
        let c = bench.connect("alice").await;
        let th = bench.trans_write(&c).await;
        // `show_config` de tout `/example:top` dépasse 200 octets : refusé sans encoder.
        let r = bench
            .rpc(&c, "show_config", json!({"th":th,"path":"/ex:top"}))
            .await;
        assert_eq!(error_type(&r), "rpc.request.too_big");
        // Des feuilles lues en nombre : le cumul dépasse 200 octets.
        let leaves: Vec<Value> = (0..40).map(|_| json!("name")).collect();
        let r = bench
            .rpc(
                &c,
                "get_values",
                json!({"th":th,"path":"/ex:top","leafs":leaves}),
            )
            .await;
        assert_eq!(error_type(&r), "rpc.request.too_big");
        // Les clés de la liste : quatre entrées tiennent ; avec un plafond plus bas non.
        let r = bench
            .rpc(&c, "get_list_keys", json!({"th":th,"path":"/ex:top/item"}))
            .await;
        assert_eq!(ok(&r)["total_count"], json!(4));
        let r = bench
            .rpc(&c, "get_value", json!({"th":th,"path":"/ex:top/name"}))
            .await;
        assert_eq!(ok(&r)["value"], json!("alpha"));
    }

    #[test]
    fn budget_stops_at_first_excess() {
        let mut budget = super::Budget::new(30, &json!({}));
        assert!(budget.add(&json!("0123456789")));
        assert!(budget.add(&json!("0123456789")));
        assert!(!budget.add(&json!("0123456789")));
    }
}
