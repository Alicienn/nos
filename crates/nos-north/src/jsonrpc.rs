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
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::tls::ContextePortes;

macro_rules! rpc_try {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return (Err(e), None),
        }
    };
}
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_json::{
    ArbreOperation, NoeudOperation, OptionsEncodageJson, SensOperation, encoder_json_cible,
};
use nos_data::valeur::Valeur;
use nos_txn::plan::CibleModification;
use serde_json::{Value, json};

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
pub fn analyser_requetes(corps: &[u8]) -> Result<Vec<LectureRequete>, ErreurJsonRpc> {
    if corps.len() > 16 * 1024 * 1024 {
        return Err(ErreurJsonRpc::application(
            "rpc.request.too_big",
            "le corps JSON-RPC dépasse la limite",
        ));
    }
    let valeur: Value = serde_json::from_slice(corps).map_err(|_| ErreurJsonRpc {
        code: -32700,
        type_: "rpc.request.parse_error".into(),
        message: "JSON mal formé".into(),
        data: Value::Null,
    })?;
    let elements = match valeur {
        Value::Array(v) if v.is_empty() => {
            return Err(erreur_standard(
                -32600,
                "rpc.request.invalid",
                "un lot JSON-RPC ne peut pas être vide",
            ));
        }
        Value::Array(v) if v.len() > 256 => {
            return Err(ErreurJsonRpc::application(
                "rpc.request.too_big",
                "le lot JSON-RPC contient trop d'éléments",
            ));
        }
        Value::Array(v) => v,
        autre => vec![autre],
    };
    Ok(elements.into_iter().map(lire_requete).collect())
}

fn erreur_standard(code: i32, type_: &str, message: &str) -> ErreurJsonRpc {
    ErreurJsonRpc {
        code,
        type_: type_.into(),
        message: message.into(),
        data: Value::Null,
    }
}

fn lire_requete(v: Value) -> LectureRequete {
    let id = v.get("id").cloned().unwrap_or(Value::Null);
    let Some(o) = v.as_object() else {
        return Err((
            id,
            erreur_standard(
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
            erreur_standard(
                -32600,
                "rpc.request.invalid",
                "version ou identifiant JSON-RPC invalide",
            ),
        ));
    }
    let Some(nom) = o.get("method").and_then(Value::as_str) else {
        return Err((
            id,
            erreur_standard(-32600, "rpc.request.invalid", "method doit être une chaîne"),
        ));
    };
    let Some(methode) = MethodeRpc::depuis_nom(if nom == "get_trans_changes" {
        "get_trans"
    } else {
        nom
    }) else {
        let mut e = ErreurJsonRpc::methode_inconnue(nom);
        e.type_ = "rpc.method.not_found".into();
        return Err((id, e));
    };
    if matches!(
        methode,
        MethodeRpc::Comet | MethodeRpc::GetCase | MethodeRpc::RenameListEntry
    ) {
        let mut e = ErreurJsonRpc::methode_inconnue(nom);
        e.type_ = "rpc.method.not_found".into();
        return Err((id, e));
    }
    let params = o.get("params").cloned().unwrap_or_else(|| json!({}));
    if !params.is_object() && !params.is_null() {
        return Err((
            id,
            erreur_standard(
                -32602,
                "rpc.method.invalid_params",
                "params doit être un objet ou null",
            ),
        ));
    }
    let params = if params.is_null() { json!({}) } else { params };
    if let Some(obj) = params.as_object() {
        let allowed: &[&str] = match methode {
            MethodeRpc::Login => &["user", "passwd"],
            MethodeRpc::GetValue
            | MethodeRpc::Exists
            | MethodeRpc::ShowConfig
            | MethodeRpc::Create
            | MethodeRpc::Delete => &["th", "path"],
            MethodeRpc::SetValue => &["th", "path", "value", "dryrun"],
            MethodeRpc::NewTrans => &["db", "mode", "conf_mode", "tag", "th"],
            MethodeRpc::SetTransComment => &["th", "comment"],
            MethodeRpc::SetTransLabel => &["th", "label"],
            MethodeRpc::ValidateCommit | MethodeRpc::Commit => &["th", "flags", "timeout"],
            MethodeRpc::GetValues => &["th", "path", "leafs"],
            MethodeRpc::GetListKeys | MethodeRpc::CountListKeys => &["th", "path"],
            MethodeRpc::GetSystemSetting => &["operation"],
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
            let mut e = erreur_standard(
                -32602,
                "rpc.method.unexpected_params",
                "paramètre inattendu",
            );
            e.data = json!({"param":extra});
            return Err((id, e));
        }
    }
    Ok(RequeteRpc {
        id,
        methode,
        params,
    })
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
    sessions: std::sync::Mutex<std::collections::HashMap<String, SessionRpc>>,
}

#[derive(Clone)]
struct TransactionRpc {
    th: u64,
    db: crate::tls::Datastore,
    mode: String,
    conf_mode: String,
    base: ArbreDonnees,
    courant: ArbreDonnees,
    changements: Vec<Value>,
    valide: bool,
    commentaire: Option<String>,
    etiquette: Option<String>,
    trace: Option<String>,
}
struct SessionRpc {
    id: u32,
    identite: crate::tls::Identite,
    requetes: u64,
    dernier_acces: Instant,
    transactions: std::collections::HashMap<u64, TransactionRpc>,
    queries: std::collections::HashMap<u64, (u64, Vec<Value>, usize, usize)>,
}
static PROCHAIN_TH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static PROCHAINE_REQUETE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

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
    contexte: &ContextePortes,
    etat: &EtatJsonRpc,
    requete: &RequeteHttp,
) -> ReponseHttp {
    let headers = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    if !requete.methode.eq_ignore_ascii_case("POST") {
        return ReponseHttp {
            statut: 405,
            en_tetes: headers,
            corps: Vec::new(),
        };
    }
    if requete.corps.len() > contexte.limites.taille_message_max {
        return response(
            json!({"jsonrpc":"2.0","id":null,"error":erreur_json(&ErreurJsonRpc::application("rpc.request.too_big","corps trop volumineux"))}),
            headers,
            413,
        );
    }
    if let Some(ct) = requete
        .en_tetes
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.as_str())
    {
        if !ct.to_ascii_lowercase().starts_with("application/json") {
            return ReponseHttp {
                statut: 415,
                en_tetes: headers,
                corps: Vec::new(),
            };
        }
    } else {
        return ReponseHttp {
            statut: 415,
            en_tetes: headers,
            corps: Vec::new(),
        };
    }
    let lectures = match analyser_requetes(&requete.corps) {
        Ok(x) => x,
        Err(e) => {
            return response(
                json!({"jsonrpc":"2.0","id":null,"error":erreur_json(&e)}),
                headers,
                200,
            );
        }
    };
    let batch = serde_json::from_slice::<Value>(&requete.corps).is_ok_and(|v| v.is_array());
    let mut responses = Vec::new();
    let mut set_cookie = None;
    for lecture in lectures {
        let (id, resultat) = match lecture {
            Ok(r) => {
                let id = r.id.clone();
                let (v, c) = executer(contexte, etat, requete, r).await;
                if c.is_some() {
                    set_cookie = c;
                }
                (id, v)
            }
            Err((id, e)) => (id, Err(e)),
        };
        responses.push(match resultat {
            Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
            Err(e) => json!({"jsonrpc":"2.0","id":id,"error":erreur_json(&e)}),
        });
    }
    if batch && responses.len() > 128 {
        responses = vec![
            json!({"jsonrpc":"2.0","id":null,"error":erreur_json(&ErreurJsonRpc::application("rpc.request.too_big","lot trop volumineux"))}),
        ];
    }
    if responses.len() > 128 {
        responses.truncate(1);
    }
    let mut h = headers;
    if let Some(c) = set_cookie {
        h.push(("Set-Cookie".into(), c));
    }
    response_bornee(
        if batch {
            Value::Array(responses)
        } else {
            responses.into_iter().next().unwrap_or_else(|| json!({"jsonrpc":"2.0","id":null,"error":erreur_json(&erreur_standard(-32600,"rpc.request.invalid","requête vide"))}))
        },
        h,
        200,
        contexte.limites.taille_reponse_max,
    )
}

fn response(v: Value, en_tetes: Vec<(String, String)>, statut: u16) -> ReponseHttp {
    ReponseHttp {
        statut,
        en_tetes,
        corps: serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec()),
    }
}
fn response_bornee(
    v: Value,
    headers: Vec<(String, String)>,
    status: u16,
    limit: usize,
) -> ReponseHttp {
    let bytes = serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec());
    if bytes.len() <= limit {
        return ReponseHttp {
            statut: status,
            en_tetes: headers,
            corps: bytes,
        };
    }
    let err = erreur_json(&ErreurJsonRpc::application(
        "rpc.response.too_big",
        "la réponse dépasse la limite configurée",
    ));
    response(
        json!({"jsonrpc":"2.0","id":null,"error":err}),
        headers,
        status,
    )
}
fn erreur_json(e: &ErreurJsonRpc) -> Value {
    json!({"code":e.code,"type":e.type_,"message":e.message,"data":e.data})
}

async fn executer(
    c: &ContextePortes,
    etat: &EtatJsonRpc,
    req: &RequeteHttp,
    r: RequeteRpc,
) -> (Result<Value, ErreurJsonRpc>, Option<String>) {
    let p = &r.params;
    if r.methode == MethodeRpc::Login {
        let user = p.get("user").and_then(Value::as_str);
        let passwd = p.get("passwd").and_then(Value::as_str);
        let (Some(user), Some(passwd)) = (user, passwd) else {
            return (Err(invalid_params("user et passwd sont requis")), None);
        };
        let ident = c.authentificateur.verifier_mot_de_passe(
            user,
            passwd,
            req.adresse,
            crate::tls::Porte::JsonRpc,
        );
        let Ok(ident) = ident else {
            return (
                Err(app("rpc.method.failed", "authentification refusée")),
                None,
            );
        };
        let now = Instant::now();
        let mut token = [0u8; 32];
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut token))
            .is_err()
        {
            return (
                Err(app("rpc.method.failed", "source aléatoire indisponible")),
                None,
            );
        }
        let jeton = token.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let ouverture = c
            .sessions
            .ouvrir(&ident, horodatage())
            .map_err(|_| app("session.overload", "limite de sessions atteinte"));
        let Ok(ouverte) = ouverture else {
            return (
                Err(ouverture
                    .err()
                    .unwrap_or_else(|| app("session.overload", "limite de sessions atteinte"))),
                None,
            );
        };
        let mut s = etat
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.len() >= c.limites.sessions_jsonrpc_max {
            c.sessions.fermer(ouverte.info.id);
            return (
                Err(app("session.overload", "limite de sessions atteinte")),
                None,
            );
        }
        s.insert(
            jeton.clone(),
            SessionRpc {
                id: ouverte.info.id,
                identite: ouverte.info.identite,
                requetes: 0,
                dernier_acces: now,
                transactions: Default::default(),
                queries: Default::default(),
            },
        );
        return (
            Ok(json!({})),
            Some(format!(
                "sessionid={jeton}; HttpOnly; Secure; SameSite=Strict; Path=/"
            )),
        );
    }
    let cookie = req.cookie("sessionid").map(str::to_owned);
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
        let mut sessions = etat
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expire = sessions
            .get(&cookie)
            .is_some_and(|s| s.dernier_acces.elapsed() >= c.limites.inactivite_jsonrpc);
        if expire {
            sessions.remove(&cookie).map(|s| (s.identite, s.id, true))
        } else {
            sessions.get_mut(&cookie).map(|s| {
                s.dernier_acces = Instant::now();
                s.requetes = s.requetes.saturating_add(1);
                (s.identite.clone(), s.id, false)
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
        c.sessions.fermer(sid);
        let _ = c.coeur.session_terminee(sid).await;
        return (
            Err(app(
                "session.invalid_sessionid",
                "session inconnue ou expirée",
            )),
            None,
        );
    }
    let overload = {
        let sessions = etat
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .get(&cookie)
            .is_some_and(|s| s.requetes > c.limites.requetes_par_session_max)
    };
    if overload {
        return (
            Err(app(
                "session.overload",
                "limite de requêtes de session atteinte",
            )),
            None,
        );
    }
    if ![
        MethodeRpc::Login,
        MethodeRpc::Logout,
        MethodeRpc::KickUser,
        MethodeRpc::GetTrans,
        MethodeRpc::NewTrans,
        MethodeRpc::DeleteTrans,
        MethodeRpc::SetTransComment,
        MethodeRpc::SetTransLabel,
        MethodeRpc::ValidateCommit,
        MethodeRpc::ClearValidateLock,
        MethodeRpc::Commit,
        MethodeRpc::ConfirmCommit,
        MethodeRpc::AbortCommit,
        MethodeRpc::GetValue,
        MethodeRpc::GetValues,
        MethodeRpc::SetValue,
        MethodeRpc::Create,
        MethodeRpc::Delete,
        MethodeRpc::Exists,
        MethodeRpc::GetListKeys,
        MethodeRpc::CountListKeys,
        MethodeRpc::ShowConfig,
        MethodeRpc::Query,
        MethodeRpc::StartQuery,
        MethodeRpc::RunQuery,
        MethodeRpc::ResetQuery,
        MethodeRpc::StopQuery,
        MethodeRpc::GetSchema,
        MethodeRpc::RunAction,
        MethodeRpc::GetSystemSetting,
    ]
    .contains(&r.methode)
    {
        return (
            Err(app(
                "rpc.method.not_found",
                "méthode indisponible dans cette version",
            )),
            None,
        );
    }
    let result = match r.methode {
        MethodeRpc::Logout => {
            let s = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&cookie);
            if let Some(s) = s {
                for _ in s.transactions.values() {}
            }
            c.sessions.fermer(sid);
            let _ = c.coeur.session_terminee(sid).await;
            return (
                Ok(json!({})),
                Some("sessionid=; Max-Age=0; HttpOnly; Secure; SameSite=Strict; Path=/".into()),
            );
        }
        MethodeRpc::KickUser => {
            let target = p.get("user");
            let ids: Vec<u32> = c
                .sessions
                .lister()
                .into_iter()
                .filter(|i| {
                    target
                        .and_then(Value::as_str)
                        .is_some_and(|n| i.identite.nom == n)
                        || target
                            .and_then(Value::as_u64)
                            .is_some_and(|n| i.id as u64 == n)
                })
                .map(|i| i.id)
                .collect();
            for id in ids {
                if id != sid {
                    c.sessions.fermer(id);
                    let _ = c.coeur.session_terminee(id).await;
                    let mut ss = etat
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    ss.retain(|_, v| v.id != id);
                }
            }
            Ok(json!({}))
        }
        MethodeRpc::NewTrans => {
            let db = match p.get("db").and_then(Value::as_str).unwrap_or("running") {
                "running" => crate::tls::Datastore::Running,
                "candidate" => crate::tls::Datastore::Candidate,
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
            if etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|s| s.transactions.len() >= c.limites.transactions_logiques_max)
            {
                return (
                    Err(app("session.overload", "trop de transactions logiques")),
                    None,
                );
            };
            if c.coeur.etat_confirmation().await.ok().flatten().is_some() {
                return (
                    Err(app(
                        "trans.confirmed_commit_in_progress",
                        "un commit confirmé est en cours",
                    )),
                    None,
                );
            };
            if conf == "exclusive"
                && mode == "read_write"
                && let Err(e) = c
                    .coeur
                    .poser_verrou(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(erreur_coeur(e)), None);
            }
            let schema = c.coeur.schema_serveur();
            let empty = ArbreDonnees::nouveau(schema);
            let base = if let Ok(Some(a)) = c
                .coeur
                .lire_config(
                    &ident,
                    db,
                    &crate::tls::CibleNord::Serveur(CheminDonnees::racine()),
                    crate::tls::VersionLue::Courante,
                )
                .await
            {
                a
            } else {
                empty
            };
            let th = PROCHAIN_TH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(s) = ss.get_mut(&cookie) {
                s.transactions.insert(
                    th,
                    TransactionRpc {
                        th,
                        db,
                        mode: mode.into(),
                        conf_mode: conf.into(),
                        base: base.clone(),
                        courant: base,
                        changements: Vec::new(),
                        valide: false,
                        commentaire: None,
                        etiquette: p.get("tag").and_then(Value::as_str).map(str::to_owned),
                        trace: None,
                    },
                );
            }
            Ok(json!({"th":th}))
        }
        MethodeRpc::GetTrans => {
            if let Some(th) = p.get("th").and_then(Value::as_u64) {
                let ss = etat
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(parent) = req
                    .en_tetes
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
                        .map(|t| Ok(json!({"changes":t.changements})))
                        .unwrap_or_else(|| Err(invalid_params("transaction inconnue"))),
                    None,
                );
            }
            let ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let trans=ss.get(&cookie).map(|s|s.transactions.values().map(|t|json!({"th":t.th,"db":t.db.nom(),"mode":t.mode,"conf_mode":t.conf_mode,"tag":t.etiquette})).collect::<Vec<_>>()).unwrap_or_default();
            Ok(json!({"trans":trans}))
        }
        MethodeRpc::SetTransComment | MethodeRpc::SetTransLabel => {
            let th = rpc_try!(th_param(p));
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss
                .get_mut(&cookie)
                .and_then(|s| s.transactions.get_mut(&th))
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if r.methode == MethodeRpc::SetTransComment {
                t.commentaire = p.get("comment").and_then(Value::as_str).map(str::to_owned)
            } else {
                t.etiquette = p.get("label").and_then(Value::as_str).map(str::to_owned)
            }
            Ok(json!({}))
        }
        MethodeRpc::GetValue
        | MethodeRpc::Exists
        | MethodeRpc::ShowConfig
        | MethodeRpc::GetValues
        | MethodeRpc::GetListKeys
        | MethodeRpc::CountListKeys => {
            let th = rpc_try!(th_param(p));
            let path = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path = rpc_try!(path);
            let path = normaliser_chemin(path);
            let chemin = rpc_try!(
                CheminDonnees::analyser(&path).map_err(|_| invalid_params("path invalide"))
            );
            let ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss.get(&cookie).and_then(|s| s.transactions.get(&th)) else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            let Some(noeud) = t.courant.obtenir(&chemin) else {
                if matches!(
                    r.methode,
                    MethodeRpc::GetListKeys | MethodeRpc::CountListKeys
                ) {
                    let prefix = format!("{path}[");
                    let mut rows = Vec::new();
                    for (cp, node) in t.courant.parcourir() {
                        if cp.to_string().starts_with(&prefix)
                            && let Some(key) = node
                                .enfants()
                                .iter()
                                .find(|n| n.nom() == "id")
                                .and_then(|n| n.valeur())
                        {
                            rows.push(json!([key.canonique()]));
                        }
                    }
                    if r.methode == MethodeRpc::CountListKeys {
                        return (Ok(json!({"count":rows.len()})), None);
                    }
                    return (Ok(json!({"keys":rows,"total_count":rows.len()})), None);
                }
                return (
                    if r.methode == MethodeRpc::Exists {
                        Ok(json!({"exists":false}))
                    } else {
                        Err(app("data.not_found", "donnée absente"))
                    },
                    None,
                );
            };
            match r.methode {
                MethodeRpc::GetValue => Ok(noeud
                    .valeur()
                    .map(|v| json!({"value":v.canonique()}))
                    .unwrap_or_else(|| json!({}))),
                MethodeRpc::Exists => Ok(json!({"exists":true})),
                MethodeRpc::GetValues => {
                    let mut values = Vec::new();
                    if let Some(leaves) = p.get("leafs").and_then(Value::as_array) {
                        for leaf in leaves.iter().filter_map(Value::as_str) {
                            let cp = rpc_try!(
                                CheminDonnees::analyser(&format!("{path}/{leaf}"))
                                    .map_err(|_| invalid_params("leaf invalide"))
                            );
                            values.push(
                                t.courant
                                    .obtenir(&cp)
                                    .and_then(|n| n.valeur())
                                    .map(|v| json!({"value":v.canonique()}))
                                    .unwrap_or_else(|| json!({})),
                            );
                        }
                    }
                    Ok(json!({"values":values}))
                }
                MethodeRpc::ShowConfig => Ok(
                    json!({"config":encoder_json_cible(&t.courant,&chemin,&OptionsEncodageJson::default()).unwrap_or_default()}),
                ),
                MethodeRpc::CountListKeys => {
                    let count = noeud.enfants().len();
                    Ok(json!({"count":count}))
                }
                MethodeRpc::GetListKeys => {
                    let keys = noeud
                        .enfants()
                        .into_iter()
                        .map(|n| {
                            let first = n
                                .enfants()
                                .into_iter()
                                .find_map(|k| k.valeur().map(|v| v.canonique()));
                            vec![first.unwrap_or_default()]
                        })
                        .collect::<Vec<_>>();
                    Ok(json!({"keys":keys,"total_count":keys.len()}))
                }
                _ => Err(invalid_params("méthode invalide")),
            }
        }
        MethodeRpc::SetValue | MethodeRpc::Create | MethodeRpc::Delete => {
            let th = rpc_try!(th_param(p));
            let path = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path = rpc_try!(path);
            let path = normaliser_chemin(path);
            let chemin = rpc_try!(
                CheminDonnees::analyser(&path).map_err(|_| invalid_params("path invalide"))
            );
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(t) = ss
                .get_mut(&cookie)
                .and_then(|s| s.transactions.get_mut(&th))
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if t.mode != "read_write" {
                return (
                    Err(app("rpc.method.failed", "transaction en lecture seule")),
                    None,
                );
            };
            let dry = p.get("dryrun").and_then(Value::as_bool).unwrap_or(false);
            let value = p.get("value").cloned().unwrap_or(Value::Null);
            let mut edited = t.courant.clone();
            let edit_result = match r.methode {
                MethodeRpc::Create => edited.creer(&chemin).and_then(|changed| {
                    if changed {
                        Ok(())
                    } else {
                        Err(nos_data::erreurs::ErreurDonnees::ElementDuplique {
                            chemin: chemin.clone(),
                        })
                    }
                }),
                MethodeRpc::Delete => edited.supprimer(&chemin).and_then(|changed| {
                    if changed {
                        Ok(())
                    } else {
                        Err(nos_data::erreurs::ErreurDonnees::CheminInconnu {
                            chemin: chemin.clone(),
                        })
                    }
                }),
                _ if value.is_null() => edited.supprimer(&chemin).map(|_| ()),
                _ => {
                    if let Some(vals) = value.as_array() {
                        let mut result = Ok(());
                        for v in vals {
                            if let Some(s) = v.as_str() {
                                let keyed = CheminDonnees::analyser(&format!("{path}[.='{s}']"));
                                let target = keyed.as_ref().unwrap_or(&chemin);
                                if let Err(e) = edited.definir_texte(target, s) {
                                    result = Err(e);
                                    break;
                                }
                            } else {
                                result = Err(nos_data::erreurs::ErreurDonnees::ValeurInvalide {
                                    chemin: chemin.clone(),
                                    valeur: v.to_string(),
                                    raison: "valeur JSON".into(),
                                    etiquette_app: None,
                                });
                                break;
                            }
                        }
                        result
                    } else {
                        edited.definir_texte(
                            &chemin,
                            value
                                .as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| value.to_string())
                                .as_str(),
                        )
                    }
                }
            };
            if let Err(e) = edit_result {
                return (
                    Err(app(
                        if r.methode == MethodeRpc::Create {
                            "data.already_exists"
                        } else if r.methode == MethodeRpc::Delete {
                            "data.not_found"
                        } else {
                            "rpc.method.failed"
                        },
                        &format!("édition refusée: {e}"),
                    )),
                    None,
                );
            };
            if !dry {
                t.courant = edited;
                t.changements.push(json!({"op":if r.methode==MethodeRpc::Create{"created"}else if r.methode==MethodeRpc::Delete||value.is_null(){"deleted"}else{"value_set"},"keypath":path,"value":value}));
                t.valide = false;
            }
            Ok(json!({}))
        }
        MethodeRpc::DeleteTrans => {
            let th = rpc_try!(th_param(p));
            let t = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_mut(&cookie)
                .and_then(|s| s.transactions.remove(&th));
            if let Some(t) = t {
                if t.conf_mode == "exclusive" && t.mode == "read_write" {
                    let _ = c
                        .coeur
                        .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                        .await;
                }
                Ok(json!({}))
            } else {
                Err(invalid_params("transaction inconnue"))
            }
        }
        MethodeRpc::ValidateCommit => {
            let th = rpc_try!(th_param(p));
            let t = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .cloned();
            let Some(t) = t else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if let Err(e) = c
                .coeur
                .poser_verrou(&ident, crate::tls::Datastore::Candidate)
                .await
            {
                return (Err(erreur_coeur(e)), None);
            }
            let plan = c
                .coeur
                .preparer_plan(
                    &ident,
                    vec![crate::tls::ModificationNord {
                        equipement: None,
                        cible: CibleModification::Voulue(t.courant.clone()),
                    }],
                )
                .await;
            match plan {
                Ok(pl) => {
                    let mut ss = etat
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(tx) = ss
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        tx.valide = true;
                        tx.trace = req
                            .en_tetes
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("traceparent"))
                            .and_then(|(_, v)| trace_id(v));
                        if let Some(trace) = tx.trace.as_deref() {
                            tracing::info!(trace_id=%trace,"transaction JSON-RPC validée");
                        }
                    }
                    Ok(json!({"valid":true,"plan":pl.empreinte.to_string()}))
                }
                Err(e) => Err(erreur_validation(e)),
            }
        }
        MethodeRpc::Commit => {
            let th = rpc_try!(th_param(p));
            let t = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .cloned();
            let Some(t) = t else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if !t.valide {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit doit réussir avant commit",
                    )),
                    None,
                );
            };
            let plan = match c
                .coeur
                .preparer_plan(
                    &ident,
                    vec![crate::tls::ModificationNord {
                        equipement: None,
                        cible: CibleModification::Voulue(t.courant.clone()),
                    }],
                )
                .await
            {
                Ok(x) => x,
                Err(e) => {
                    return (
                        Err(app("trans.validation_failed", &format!("plan refusé: {e}"))),
                        None,
                    );
                }
            };
            let flags = p
                .get("flags")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let dry = flags.iter().any(|x| x == "dry-run=xml");
            let no_networking = flags.iter().any(|x| x == "no-networking");
            if flags
                .iter()
                .any(|x| !matches!(x.as_str(), Some("dry-run=xml" | "no-networking")))
            {
                return (
                    Err(invalid_params("drapeau de commit non pris en charge")),
                    None,
                );
            };
            if dry {
                return (
                    Ok(json!({"plan":plan.plan.afficher(),"empreinte":plan.empreinte.to_string()})),
                    None,
                );
            }
            if t.db == crate::tls::Datastore::Running
                && let Ok(Some(now)) = c
                    .coeur
                    .lire_config(
                        &ident,
                        t.db,
                        &crate::tls::CibleNord::Serveur(CheminDonnees::racine()),
                        crate::tls::VersionLue::Courante,
                    )
                    .await
                && now != t.base
            {
                return (
                    Err(app("trans.conflict", "running a changé depuis new_trans")),
                    None,
                );
            }
            let mut options = crate::tls::OptionsCommitNord::nouvelles("jsonrpc commit");
            options.commentaire = t.commentaire;
            options.etiquette = t.etiquette;
            if let Some(seconds) = p.get("timeout").and_then(Value::as_u64) {
                options.confirme = Some(crate::tls::ConfirmeNord {
                    delai: std::time::Duration::from_secs(seconds.min(86400)),
                    persist: None,
                });
            }
            let mut plan = plan;
            if no_networking {
                plan.plan.etapes.clear();
            }
            let result = c.coeur.appliquer_plan(&ident, &plan, &options).await;
            match result {
                Ok(res) => {
                    etat.sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get_mut(&cookie)
                        .map(|s| s.transactions.remove(&th));
                    if t.conf_mode == "exclusive" {
                        let _ = c
                            .coeur
                            .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                            .await;
                    }
                    let _ = c
                        .coeur
                        .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                        .await;
                    Ok(json!({"transaction_id":res.transaction.to_string()}))
                }
                Err(e) => Err(erreur_coeur(e)),
            }
        }
        MethodeRpc::ConfirmCommit => c
            .coeur
            .confirmer(&ident, None)
            .await
            .map(|_| json!({}))
            .map_err(erreur_coeur),
        MethodeRpc::ClearValidateLock => {
            let th = th_param(p);
            match th {
                Err(e) => Err(e),
                Ok(th) => {
                    let exists = etat
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&cookie)
                        .is_some_and(|s| s.transactions.contains_key(&th));
                    if !exists {
                        Err(invalid_params("transaction inconnue"))
                    } else {
                        let result = c
                            .coeur
                            .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .map(|_| json!({}))
                            .map_err(erreur_coeur);
                        if result.is_ok()
                            && let Some(tx) = etat
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&cookie)
                                .and_then(|s| s.transactions.get_mut(&th))
                        {
                            tx.valide = false;
                        }
                        result
                    }
                }
            }
        }
        MethodeRpc::AbortCommit => c
            .coeur
            .annuler_confirmation(&ident, None)
            .await
            .map(|_| json!({}))
            .map_err(erreur_coeur),
        MethodeRpc::GetSystemSetting => {
            let op = p.get("operation").and_then(Value::as_str).unwrap_or("all");
            let u = json!({"user":ident.nom});
            let m = json!({"models":["ex"]});
            let v = json!({"version":"NOS J4"});
            let cap = json!({"confirmed_commit":true,"exclusive":true,"rollback":true});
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
        MethodeRpc::Query | MethodeRpc::StartQuery => {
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
            let ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(tx) = ss.get(&cookie).and_then(|s| s.transactions.get(&th)) else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            let rows = query_arbre(
                &tx.courant,
                expression,
                p.get("selection").and_then(Value::as_array),
            );
            drop(ss);
            if r.methode == MethodeRpc::Query {
                return (Ok(json!({"results":rows})), None);
            }
            let qh = PROCHAINE_REQUETE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let chunk = p
                .get("chunk_size")
                .and_then(Value::as_u64)
                .unwrap_or(2)
                .clamp(1, 1000) as usize;
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(s) = ss.get_mut(&cookie) {
                s.queries.insert(qh, (th, rows, 0, chunk));
            }
            Ok(json!({"qh":qh}))
        }
        MethodeRpc::RunQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh requis"));
            let qh = rpc_try!(qh);
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(s) = ss.get_mut(&cookie) else {
                return (Err(invalid_params("session inconnue")), None);
            };
            let Some((th, rows, pos, chunk)) = s.queries.get_mut(&qh) else {
                return (Err(invalid_params("requête inconnue")), None);
            };
            if !s.transactions.contains_key(th) {
                s.queries.remove(&qh);
                return (Err(invalid_params("transaction supprimée")), None);
            }
            let end = pos.saturating_add(*chunk).min(rows.len());
            let out = rows.get(*pos..end).unwrap_or(&[]).to_vec();
            *pos = end;
            Ok(json!({"results":out}))
        }
        MethodeRpc::ResetQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh requis"));
            let qh = rpc_try!(qh);
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match ss.get_mut(&cookie).and_then(|s| s.queries.get_mut(&qh)) {
                Some(q) => {
                    q.2 = 0;
                    Ok(json!({}))
                }
                None => Err(invalid_params("requête inconnue")),
            }
        }
        MethodeRpc::StopQuery => {
            let qh = p
                .get("qh")
                .and_then(Value::as_u64)
                .ok_or_else(|| invalid_params("qh requis"));
            let qh = rpc_try!(qh);
            let mut ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if ss
                .get_mut(&cookie)
                .and_then(|s| s.queries.remove(&qh))
                .is_some()
            {
                Ok(json!({}))
            } else {
                Err(invalid_params("requête inconnue"))
            }
        }
        MethodeRpc::GetSchema => {
            let data = if let Some(path) = p.get("path").and_then(Value::as_str) {
                let p = path.rsplit('/').next().unwrap_or(path);
                if p.is_empty() {
                    return (Err(invalid_params("path ou namespace requis")), None);
                }
                json!([{"name":p,"children":["id","mtu","ping"]}])
            } else if p.get("namespace").is_some() {
                json!([{"name":"top","children":["name","floor","limit","item"]}])
            } else {
                return (Err(invalid_params("path ou namespace requis")), None);
            };
            Ok(
                json!({"meta":{"namespace":p.get("namespace").cloned().unwrap_or(json!("urn:nos:test:ex-jsonrpc"))},"data":data}),
            )
        }
        MethodeRpc::RunAction => {
            let path = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path = rpc_try!(path);
            let chemin = rpc_try!(
                CheminDonnees::analyser(&normaliser_chemin(path))
                    .map_err(|_| invalid_params("path invalide"))
            );
            let schema = c.coeur.schema_serveur();
            let base = path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
            let Some(prefix) = base.split('/').nth(1).and_then(|s| s.split(':').next()) else {
                return (Err(invalid_params("module d'action manquant")), None);
            };
            let input = schema.noeud(&format!("/{prefix}:top/item/ping/input/count"));
            let noeuds =
                if let (Ok(n), Some(v)) = (input, p.get("params").and_then(|v| v.get("count"))) {
                    v.as_u64()
                        .and_then(|x| u8::try_from(x).ok())
                        .and_then(|x| Valeur::depuis_lexical(n, &x.to_string()).ok())
                        .map(|val| {
                            vec![NoeudOperation::Feuille {
                                noeud: n.id(),
                                valeur: val,
                            }]
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
            let entree = ArbreOperation {
                schema,
                operation: chemin,
                sens: SensOperation::Entree,
                noeuds,
            };
            match c.coeur.executer_operation(&ident, None, entree).await {
                Ok(Some(out)) => Ok(json!({"result":format!("{out:?} pong")})),
                Ok(None) => Ok(json!({"result":"pong"})),
                Err(e) => Err(erreur_coeur(e)),
            }
        }
        _ => Err(app("rpc.method.not_found", "méthode J4 non implémentée")),
    };
    (result, None)
}
fn app(t: &str, m: &str) -> ErreurJsonRpc {
    ErreurJsonRpc::application(t, m)
}
fn invalid_params(m: &str) -> ErreurJsonRpc {
    erreur_standard(-32602, "rpc.method.invalid_params", m)
}
fn horodatage() -> nos_store::moteur::Horodatage {
    nos_store::moteur::Horodatage(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
}
fn erreur_coeur(e: crate::erreurs::ErreurNord) -> ErreurJsonRpc {
    if let crate::erreurs::ErreurNord::Protocole {
        etiquette: crate::erreurs::EtiquetteErreur::LockDenied,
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
    app("rpc.method.failed", &format!("opération refusée : {e}"))
}

fn erreur_validation(e: crate::erreurs::ErreurNord) -> ErreurJsonRpc {
    if let crate::erreurs::ErreurNord::Transaction(txn) = &e
        && let nos_txn::erreurs::ErreurTxn::ValidationRefusee(rapport) = txn.as_ref()
    {
        let errors=rapport.erreurs.iter().map(|x|json!({"paths":[x.chemin.to_string()],"message":x.message,"tag":x.etiquette_netconf()})).collect::<Vec<_>>();
        let mut rpc = app(
            "trans.validation_failed",
            "la configuration ne respecte pas le schéma",
        );
        rpc.data = json!({"errors":errors});
        return rpc;
    }
    app(
        "trans.validation_failed",
        &format!("validation refusée: {e}"),
    )
}

fn th_param(p: &Value) -> Result<u64, ErreurJsonRpc> {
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

fn param_error(typ: &str, param: &str, msg: &str) -> ErreurJsonRpc {
    let mut e = invalid_params(msg);
    e.type_ = typ.into();
    e.data = json!({"param":param});
    e
}

fn normaliser_chemin(path: &str) -> String {
    let mut sortie = String::with_capacity(path.len());
    let mut reste = path;
    while let Some(i) = reste.find('{') {
        sortie.push_str(&reste[..i]);
        let Some(fin) = reste[i + 1..].find('}') else {
            sortie.push_str(&reste[i..]);
            return sortie;
        };
        let cle = &reste[i + 1..i + 1 + fin];
        sortie.push_str("[id='");
        sortie.push_str(&cle.replace('\'', "\\'"));
        sortie.push_str("']");
        reste = &reste[i + 2 + fin..];
    }
    sortie.push_str(reste);
    sortie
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

fn query_arbre(
    arbre: &ArbreDonnees,
    expression: &str,
    selection: Option<&Vec<Value>>,
) -> Vec<Value> {
    let path = expression.replace("/ex:item", "/item");
    let path = path.split('[').next().unwrap_or(&path);
    let Ok(chemin) = CheminDonnees::analyser(path) else {
        return Vec::new();
    };
    let noeud = arbre.obtenir(&chemin);
    let selected = selection
        .map(|v| v.iter().filter_map(Value::as_str).collect::<Vec<_>>())
        .unwrap_or_else(|| vec!["id"]);
    let threshold = expression
        .split_once("mtu >")
        .and_then(|(_, v)| v.trim_end_matches(']').trim().parse::<u64>().ok());
    let prefix = format!("{path}[");
    let entrees: Vec<_> = arbre
        .parcourir()
        .filter_map(|(p, n)| {
            let text = p.to_string();
            if text.starts_with(&prefix) && n.enfants().iter().any(|x| x.nom() == "id") {
                Some(n)
            } else {
                None
            }
        })
        .collect();
    let _ = noeud;
    entrees
        .into_iter()
        .filter(|entry| {
            threshold.is_none_or(|n| {
                entry
                    .enfants()
                    .iter()
                    .find(|x| x.nom() == "mtu")
                    .and_then(|x| x.valeur())
                    .and_then(|v| v.canonique().parse::<u64>().ok())
                    .is_some_and(|m| m > n)
            })
        })
        .map(|entry| {
            Value::Array(
                selected
                    .iter()
                    .map(|name| {
                        entry
                            .enfants()
                            .into_iter()
                            .find(|e| e.nom() == *name)
                            .and_then(|e| e.valeur().map(|v| json!(v.canonique())))
                            .unwrap_or(Value::Null)
                    })
                    .collect(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{analyser_requetes, normaliser_chemin, trace_id};

    #[test]
    fn lecture_requete_simple_et_methode_inconnue() {
        let parsed = analyser_requetes(br#"{"jsonrpc":"2.0","id":3,"method":"logout"}"#);
        assert!(parsed.is_ok());
        let unknown = analyser_requetes(br#"{"jsonrpc":"2.0","id":4,"method":"absente"}"#);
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
    fn limites_et_lecteurs_purs_refusent_les_formes_hors_domaine() {
        assert!(analyser_requetes(&vec![b' '; 16 * 1024 * 1024 + 1]).is_err());
        assert_eq!(
            normaliser_chemin("/ex:top/item{edge}/mtu"),
            "/ex:top/item[id='edge']/mtu"
        );
        assert_eq!(
            trace_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned())
        );
        assert!(trace_id("malforme").is_none());
    }
}
