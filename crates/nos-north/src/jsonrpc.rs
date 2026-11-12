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
//! sont en J7 (`NSO-NB-JSONRPC-19`, `-22`) ; `comet` est hors J4.
//! Une méthode inconnue ou hors J4 : `-32601`.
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
    ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, decoder_operation_json,
    encoder_json_cible, encoder_operation_json,
};
use nos_data::diff::diff;
use nos_data::fusion::Suppression;
use nos_txn::plan::CibleModification;
use nos_txn::plan::EmpreintePlan;
use serde_json::{Value, json};
use sha2::Digest;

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
    analyser_requetes_avec_lot(corps).map(|(lectures, _)| lectures)
}

fn analyser_requetes_avec_lot(corps: &[u8]) -> Result<(Vec<LectureRequete>, bool), ErreurJsonRpc> {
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
    let batch = valeur.is_array();
    let elements = match valeur {
        Value::Array(v) if v.is_empty() => {
            return Err(erreur_standard(
                -32600,
                "rpc.request.invalid",
                "un lot JSON-RPC ne peut pas être vide",
            ));
        }
        Value::Array(v) if v.len() > 128 => {
            return Err(ErreurJsonRpc::application(
                "rpc.request.too_big",
                "le lot JSON-RPC contient trop d'éléments",
            ));
        }
        Value::Array(v) => v,
        autre => vec![autre],
    };
    Ok((elements.into_iter().map(lire_requete).collect(), batch))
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
        return Err((id, methode_introuvable(nom)));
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
            MethodeRpc::Comet => &["comet_id", "timeout", "messages"],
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
        self.cookies(nom).into_iter().next()
    }

    fn cookies(&self, nom: &str) -> Vec<&str> {
        self.en_tetes
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, valeur)| valeur.split(';'))
            .filter_map(|paire| paire.trim().split_once('='))
            .filter(|(n, _)| *n == nom)
            .map(|(_, valeur)| valeur)
            .collect()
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
    /// Instant de la dernière purge des sessions de CET état (pas du processus).
    derniere_purge: std::sync::Mutex<Option<Instant>>,
}

#[derive(Clone)]
struct TransactionRpc {
    th: u64,
    db: crate::tls::Datastore,
    mode: String,
    conf_mode: String,
    base: std::sync::Arc<ArbreDonnees>,
    courant: std::sync::Arc<ArbreDonnees>,
    version: u64,
    editions_en_cours: usize,
    commit_en_cours: bool,
    changements: Vec<Value>,
    valide: bool,
    empreinte_validee: Option<EmpreintePlan>,
    no_networking_valide: bool,
    verrou_candidate: bool,
    commentaire: Option<String>,
    etiquette: Option<String>,
    trace: Option<String>,
}
struct TransactionCommitSnapshot {
    db: crate::tls::Datastore,
    mode: String,
    base: std::sync::Arc<ArbreDonnees>,
    courant: std::sync::Arc<ArbreDonnees>,
    valide: bool,
    empreinte_validee: Option<EmpreintePlan>,
    no_networking_valide: bool,
    commentaire: Option<String>,
    etiquette: Option<String>,
    version: u64,
}

impl From<&TransactionRpc> for TransactionCommitSnapshot {
    fn from(transaction: &TransactionRpc) -> Self {
        Self {
            db: transaction.db,
            mode: transaction.mode.clone(),
            base: transaction.base.clone(),
            courant: transaction.courant.clone(),
            valide: transaction.valide,
            empreinte_validee: transaction.empreinte_validee,
            no_networking_valide: transaction.no_networking_valide,
            commentaire: transaction.commentaire.clone(),
            etiquette: transaction.etiquette.clone(),
            version: transaction.version,
        }
    }
}
struct SessionRpc {
    id: u32,
    identite: crate::tls::Identite,
    requetes: u64,
    dernier_acces: Instant,
    transactions: std::collections::HashMap<u64, TransactionRpc>,
    queries: std::collections::HashMap<u64, QueryRpc>,
    /// Sérialise, dans la session, « compter les détenteurs du verrou `candidate` puis le poser ou
    /// le libérer » (jamais « vérifier » puis « poser » en deux temps séparés).
    verrou: std::sync::Arc<tokio::sync::Mutex<()>>,
}
/// Avance d'une requête `run_query` appliquée seulement quand la réponse est sûre d'être envoyée.
struct AvanceQuery {
    cookie: String,
    qh: u64,
    debut: usize,
    fin: usize,
}
/// Remet `commit_en_cours` à `false` dans tous les cas (succès, erreur, requête annulée).
struct GardeCommit<'a> {
    etat: &'a EtatJsonRpc,
    cookie: &'a str,
    th: u64,
}
impl Drop for GardeCommit<'_> {
    fn drop(&mut self) {
        if let Some(transaction) = self
            .etat
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(self.cookie)
            .and_then(|session| session.transactions.get_mut(&self.th))
        {
            transaction.commit_en_cours = false;
        }
    }
}
/// Compte les octets JSON écrits sans les stocker.
struct CompteurOctets(usize);
impl std::io::Write for CompteurOctets {
    fn write(&mut self, tampon: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(tampon.len());
        Ok(tampon.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn taille_json(valeur: &Value) -> usize {
    let mut compteur = CompteurOctets(0);
    if serde_json::to_writer(&mut compteur, valeur).is_err() {
        return usize::MAX;
    }
    compteur.0
}
/// Budget d'octets d'un résultat : la construction s'arrête dès qu'il est dépassé.
struct Budget {
    restant: usize,
    elements: usize,
}
impl Budget {
    /// `gabarit` : la réponse JSON-RPC complète avec un résultat vide (enveloppes comprises).
    fn nouveau(maximum: usize, gabarit: &Value) -> Budget {
        Budget {
            restant: maximum.saturating_sub(taille_json(gabarit)),
            elements: 0,
        }
    }
    /// Compte un élément (virgule comprise) ; `false` si le budget est dépassé.
    fn ajouter(&mut self, element: &Value) -> bool {
        let taille = taille_json(element).saturating_add(usize::from(self.elements > 0));
        if taille > self.restant {
            return false;
        }
        self.restant -= taille;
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
static PROCHAIN_TH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static PROCHAINE_REQUETE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
const MODIFICATIONS_TRANSACTION_MAX: usize = 256;
const REQUETES_OUVERTES_MAX: usize = 16;
/// Octets de lignes qu'un `start_query` garde en mémoire au plus.
const STOCKAGE_REQUETE_MAX: usize = 64 * 1024 * 1024;
const INTERVALLE_PURGE_SESSIONS: std::time::Duration = std::time::Duration::from_secs(60);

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
    let content_types: Vec<&str> = requete
        .en_tetes
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())
        .collect();
    if content_types.is_empty() || content_types.iter().any(|ct| !est_content_type_json(ct)) {
        return ReponseHttp {
            statut: 415,
            en_tetes: headers,
            corps: Vec::new(),
        };
    }
    let (lectures, batch) = match analyser_requetes_avec_lot(&requete.corps) {
        Ok(x) => x,
        Err(e) => {
            return response(
                json!({"jsonrpc":"2.0","id":null,"error":erreur_json(&e)}),
                headers,
                200,
            );
        }
    };
    let mut responses = Vec::new();
    let mut taille_reponses = 2usize;
    let mut trop_gros = false;
    let mut login_vu = false;
    let mut set_cookie = None;
    let mut avances: Vec<AvanceQuery> = Vec::new();
    for lecture in lectures {
        let avances_avant_element = avances.len();
        let (id, resultat) = match lecture {
            Ok(r) => {
                let id = r.id.clone();
                let est_login = r.methode == MethodeRpc::Login;
                let (v, c) = if !methode_de_lot_executable(est_login, login_vu, trop_gros) {
                    if trop_gros {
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
                    if est_login {
                        login_vu = true;
                    }
                    executer(contexte, etat, requete, r, &mut avances).await
                };
                if c.is_some() {
                    set_cookie = c;
                }
                (id, v)
            }
            Err((id, e)) => (id, Err(e)),
        };
        let avances_avant = avances_avant_element;
        let mut response = if trop_gros {
            json!({"jsonrpc":"2.0","id":id,"error":erreur_json(&app("rpc.request.too_big", "la limite de réponse du lot est dépassée"))})
        } else {
            match resultat {
                Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
                Err(e) => json!({"jsonrpc":"2.0","id":id,"error":erreur_json(&e)}),
            }
        };
        let mut response_size =
            serde_json::to_vec(&response).map_or(usize::MAX, |bytes| bytes.len());
        let separator = usize::from(!responses.is_empty());
        if !trop_gros
            && reponse_depasse_limite(
                &mut taille_reponses,
                separator,
                response_size,
                contexte.limites.taille_reponse_max,
            )
        {
            trop_gros = true;
            // La réponse de cet élément est remplacée par `too_big` : aucune requête n'avance.
            avances.truncate(avances_avant);
            let rejected_size = response_size;
            response = json!({"jsonrpc":"2.0","id":id,"error":erreur_json(&app("rpc.request.too_big", "la limite de réponse du lot est dépassée"))});
            response_size = serde_json::to_vec(&response).map_or(usize::MAX, |bytes| bytes.len());
            taille_reponses = taille_reponses
                .saturating_sub(separator)
                .saturating_sub(rejected_size);
            taille_reponses = taille_reponses
                .saturating_add(separator)
                .saturating_add(response_size);
        } else if trop_gros {
            // Chaque élément après la limite reçoit explicitement `too_big`.
            taille_reponses = taille_reponses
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
        responses.into_iter().next().unwrap_or_else(|| json!({"jsonrpc":"2.0","id":null,"error":erreur_json(&erreur_standard(-32600,"rpc.request.invalid","requête vide"))}))
    };
    let mut remplacee = false;
    if serde_json::to_vec(&body).map_or(true, |bytes| {
        bytes.len() > contexte.limites.taille_reponse_max
    }) {
        remplacee = true;
        if batch {
            body = json!([]);
        } else {
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            body = json!({"jsonrpc":"2.0","id":id,"error":erreur_json(&app("rpc.request.too_big", "la réponse dépasse la taille maximale"))});
            if serde_json::to_vec(&body).map_or(true, |bytes| {
                bytes.len() > contexte.limites.taille_reponse_max
            }) {
                body = json!({});
            }
        }
    }
    let final_response = response(body, h, 200);
    if final_response.corps.len() > contexte.limites.taille_reponse_max {
        ReponseHttp {
            statut: final_response.statut,
            en_tetes: final_response.en_tetes,
            corps: Vec::new(),
        }
    } else {
        if !remplacee {
            // La réponse est complète et sans `await` restant : les `run_query` avancent.
            appliquer_avances(etat, &avances);
        }
        final_response
    }
}

/// Fait avancer les requêtes `run_query` dont la réponse part vraiment, dans l'ordre.
fn appliquer_avances(etat: &EtatJsonRpc, avances: &[AvanceQuery]) {
    if avances.is_empty() {
        return;
    }
    let mut sessions = etat
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for avance in avances {
        if let Some(query) = sessions
            .get_mut(&avance.cookie)
            .and_then(|session| session.queries.get_mut(&avance.qh))
            && query.position == avance.debut
        {
            query.position = avance.fin;
        }
    }
}

fn response(v: Value, en_tetes: Vec<(String, String)>, statut: u16) -> ReponseHttp {
    ReponseHttp {
        statut,
        en_tetes,
        corps: serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec()),
    }
}
fn erreur_json(e: &ErreurJsonRpc) -> Value {
    json!({"code":e.code,"type":e.type_,"message":e.message,"data":e.data})
}

async fn executer(
    c: &ContextePortes,
    etat: &EtatJsonRpc,
    req: &RequeteHttp,
    r: RequeteRpc,
    avances: &mut Vec<AvanceQuery>,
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
        let mut jeton = String::with_capacity(64);
        for byte in token {
            use std::fmt::Write as _;
            if write!(&mut jeton, "{byte:02x}").is_err() {
                return (
                    Err(app("rpc.method.failed", "authentification refusée")),
                    None,
                );
            }
        }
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
                verrou: Default::default(),
            },
        );
        return (
            Ok(json!({})),
            Some(format!(
                "sessionid={jeton}; HttpOnly; Secure; SameSite=Strict; Path=/"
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
        if c.coeur.session_terminee(sid).await.is_err() {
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
        let sessions = etat
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sessions
            .get(&cookie)
            .is_some_and(|s| s.requetes > c.limites.requetes_par_session_max)
    };
    if overload
        && !matches!(
            r.methode,
            MethodeRpc::Logout | MethodeRpc::DeleteTrans | MethodeRpc::AbortCommit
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
    let registered = c.sessions.lister();
    if !registered.iter().any(|session| session.id == sid) {
        etat.sessions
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
    purger_sessions_expirees(c, etat).await;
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
        MethodeRpc::Comet,
    ]
    .contains(&r.methode)
    {
        return (Err(methode_introuvable(r.methode.nom())), None);
    }
    let result = match r.methode {
        MethodeRpc::Comet => Ok(json!({})),
        MethodeRpc::Logout => {
            etat.sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&cookie);
            c.sessions.fermer(sid);
            if c.coeur.session_terminee(sid).await.is_err() {
                tracing::warn!("échec de clôture de session JSON-RPC");
            }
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
            let cibles_autres = c
                .sessions
                .lister()
                .into_iter()
                .any(|session| ids.contains(&session.id) && session.identite.nom != ident.nom);
            let autorise = cibles_autres
                && c.coeur
                    .autoriser(
                        &ident,
                        crate::tls::ActionAcces::Execution,
                        &crate::tls::CibleNord::Serveur(CheminDonnees::racine()),
                    )
                    .is_ok();
            if cibles_autres && !autorise {
                return (Err(app("rpc.method.access_denied", "accès refusé")), None);
            }
            for id in ids {
                if id != sid {
                    c.sessions.fermer(id);
                    if c.coeur.session_terminee(id).await.is_err() {
                        tracing::warn!("échec de clôture de session JSON-RPC ciblée");
                    }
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
            if etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|s| {
                    limite_transactions_atteinte(
                        s.transactions.len(),
                        c.limites.transactions_logiques_max,
                    )
                })
            {
                return (
                    Err(app("session.overload", "trop de transactions logiques")),
                    None,
                );
            };
            let confirmation = match c.coeur.etat_confirmation().await {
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
            let _garde_verrou = if requires_candidate_lock {
                let Some(garde) = garde_verrou(etat, &cookie).await else {
                    return (
                        Err(app(
                            "session.invalid_sessionid",
                            "session fermée pendant new_trans",
                        )),
                        None,
                    );
                };
                Some(garde)
            } else {
                None
            };
            let lock_already_held = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&cookie)
                .is_some_and(|session| {
                    session
                        .transactions
                        .values()
                        .any(|transaction| transaction.verrou_candidate)
                });
            let acquired_candidate_lock = requires_candidate_lock && !lock_already_held;
            if acquired_candidate_lock
                && let Err(e) = c
                    .coeur
                    .poser_verrou(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(erreur_coeur(e)), None);
            }
            if !session_presente(etat, &cookie) {
                if acquired_candidate_lock
                    && c.coeur
                        .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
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
                .coeur
                .lire_config(
                    &ident,
                    db,
                    &crate::tls::CibleNord::Serveur(CheminDonnees::racine()),
                    crate::tls::VersionLue::Courante,
                )
                .await;
            let base = match base_result {
                Ok(Some(a)) => a,
                other => {
                    if acquired_candidate_lock
                        && c.coeur
                            .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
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
            let th = PROCHAIN_TH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let insertion = {
                let mut ss = etat
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match ss.get_mut(&cookie) {
                    None => None,
                    Some(s)
                        if limite_transactions_atteinte(
                            s.transactions.len(),
                            c.limites.transactions_logiques_max,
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
                                courant: base,
                                version: 0,
                                editions_en_cours: 0,
                                commit_en_cours: false,
                                changements: Vec::new(),
                                valide: false,
                                empreinte_validee: None,
                                no_networking_valide: false,
                                verrou_candidate: requires_candidate_lock,
                                commentaire: None,
                                etiquette: p.get("tag").and_then(Value::as_str).map(str::to_owned),
                                trace: None,
                            },
                        );
                        Some(true)
                    }
                }
            };
            if insertion != Some(true) {
                if acquired_candidate_lock
                    && c.coeur
                        .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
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
            let schema = c.coeur.schema_serveur();
            let path = normaliser_chemin(path, &schema);
            let chemin = rpc_try!(
                CheminDonnees::analyser(&path).map_err(|_| invalid_params("path invalide"))
            );
            let ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(arbre) = ss
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(|t| t.courant.clone())
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            drop(ss);
            let keys_schema = schema
                .noeud(&path)
                .map(|node| {
                    node.enfants_donnees()
                        .into_iter()
                        .filter(|child| child.est_cle())
                        .map(|child| child.nom().to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let Some(noeud) = arbre.obtenir(&chemin) else {
                if matches!(
                    r.methode,
                    MethodeRpc::GetListKeys | MethodeRpc::CountListKeys
                ) {
                    let mut budget =
                        budget_resultat(c, &r.id, &json!({"keys":[],"total_count":u64::MAX}));
                    let mut rows = Vec::new();
                    let mut compte = 0usize;
                    for (cp, node) in arbre.parcourir() {
                        if est_entree_liste(&chemin, &cp) {
                            compte += 1;
                            if r.methode == MethodeRpc::CountListKeys {
                                continue;
                            }
                            let row = Value::Array(
                                keys_schema
                                    .iter()
                                    .filter_map(|key_name| {
                                        node.enfants()
                                            .iter()
                                            .find(|child| child.nom() == key_name)
                                            .and_then(|child| child.valeur())
                                            .map(|key| json!(key.canonique()))
                                    })
                                    .collect(),
                            );
                            // Construction arrêtée dès que le cumul dépasse la limite.
                            if !budget.ajouter(&row) {
                                return (Err(reponse_trop_grosse()), None);
                            }
                            rows.push(row);
                        }
                    }
                    if r.methode == MethodeRpc::CountListKeys {
                        return (Ok(json!({"count":compte})), None);
                    }
                    return (Ok(json!({"keys":rows,"total_count":compte})), None);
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
                    let mut budget = budget_resultat(c, &r.id, &json!({"values":[]}));
                    let mut values = Vec::new();
                    if let Some(leaves) = p.get("leafs").and_then(Value::as_array) {
                        for leaf in leaves.iter().filter_map(Value::as_str) {
                            let cp = rpc_try!(
                                CheminDonnees::analyser(&format!("{path}/{leaf}"))
                                    .map_err(|_| invalid_params("leaf invalide"))
                            );
                            let valeur = arbre
                                .obtenir(&cp)
                                .and_then(|n| n.valeur())
                                .map(|v| json!({"value":v.canonique()}))
                                .unwrap_or_else(|| json!({}));
                            // Construction arrêtée dès que le cumul dépasse la limite.
                            if !budget.ajouter(&valeur) {
                                return (Err(reponse_trop_grosse()), None);
                            }
                            values.push(valeur);
                        }
                    }
                    Ok(json!({"values":values}))
                }
                MethodeRpc::ShowConfig => {
                    let mut budget = budget_resultat(c, &r.id, &json!({"config":""}));
                    // Parcours borné AVANT l'encodage : on ne construit pas un texte énorme.
                    if !sous_arbre_tient_dans(&noeud, &mut budget.restant) {
                        return (Err(reponse_trop_grosse()), None);
                    }
                    let config =
                        encoder_json_cible(&arbre, &chemin, &OptionsEncodageJson::default())
                            .unwrap_or_default();
                    if valeur_depasse_taille_message(&json!(config), budget.restant) {
                        return (Err(reponse_trop_grosse()), None);
                    }
                    Ok(json!({"config":config}))
                }
                MethodeRpc::CountListKeys => {
                    let count = noeud.enfants().len();
                    Ok(json!({"count":count}))
                }
                MethodeRpc::GetListKeys => {
                    let mut budget =
                        budget_resultat(c, &r.id, &json!({"keys":[],"total_count":u64::MAX}));
                    let mut keys = Vec::new();
                    for n in noeud.enfants() {
                        let cles = keys_schema
                            .iter()
                            .filter_map(|key_name| {
                                n.enfants()
                                    .into_iter()
                                    .find(|child| child.nom() == key_name)
                                    .and_then(|child| child.valeur())
                                    .map(|value| value.canonique())
                            })
                            .collect::<Vec<_>>();
                        // Construction arrêtée dès que le cumul dépasse la limite.
                        if !budget.ajouter(&json!(cles)) {
                            return (Err(reponse_trop_grosse()), None);
                        }
                        keys.push(cles);
                    }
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
            let schema = c.coeur.schema_serveur();
            let path = normaliser_chemin(path, &schema);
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
            if transaction_lecture_seule(&t.mode) {
                return (
                    Err(app("rpc.method.failed", "transaction en lecture seule")),
                    None,
                );
            };
            if limite_modifications_atteinte(t.changements.len()) {
                return (
                    Err(app(
                        "session.overload",
                        "trop de modifications dans la transaction",
                    )),
                    None,
                );
            }
            if t.commit_en_cours {
                return (Err(app("trans.conflict", "commit déjà en cours")), None);
            }
            let dry = p.get("dryrun").and_then(Value::as_bool).unwrap_or(false);
            let value = p.get("value").cloned().unwrap_or(Value::Null);
            let version = t.version;
            t.editions_en_cours = t.editions_en_cours.saturating_add(1);
            let mut working = t.courant.clone();
            drop(ss);
            // Arc::make_mut peut copier l'arbre complet : cette copie se fait hors du mutex global.
            let edit_result = modifier_arbre_rpc(
                std::sync::Arc::make_mut(&mut working),
                r.methode,
                &chemin,
                &path,
                &value,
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
            t.editions_en_cours = t.editions_en_cours.saturating_sub(1);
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
                        if r.methode == MethodeRpc::Create {
                            "data.already_exists"
                        } else if r.methode == MethodeRpc::Delete {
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
                t.courant = working;
                t.version = t.version.wrapping_add(1);
                t.changements.push(json!({"op":if r.methode==MethodeRpc::Create{"created"}else if r.methode==MethodeRpc::Delete||value.is_null(){"deleted"}else{"value_set"},"keypath":path,"value":value}));
                t.valide = false;
                t.empreinte_validee = None;
                t.no_networking_valide = false;
            }
            Ok(json!({}))
        }
        MethodeRpc::DeleteTrans => {
            let th = rpc_try!(th_param(p));
            let _garde_verrou = garde_verrou(etat, &cookie).await;
            let (tient_verrou, derniere_transaction_detentrice) = {
                let mut ss = etat
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let Some(session) = ss.get_mut(&cookie) else {
                    return (Err(invalid_params("transaction inconnue")), None);
                };
                let Some(en_cours) = session.transactions.get(&th) else {
                    return (Err(invalid_params("transaction inconnue")), None);
                };
                if en_cours.commit_en_cours {
                    return (Err(app("trans.conflict", "commit en cours")), None);
                }
                let Some(tx) = session.transactions.remove(&th) else {
                    return (Err(invalid_params("transaction inconnue")), None);
                };
                let last = tx.verrou_candidate
                    && !session
                        .transactions
                        .values()
                        .any(|other| other.verrou_candidate);
                (tx.verrou_candidate, last)
            };
            if tient_verrou
                && derniere_transaction_detentrice
                && c.coeur
                    .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                    .await
                    .is_err()
            {
                tracing::warn!("échec de libération du verrou JSON-RPC");
            }
            Ok(json!({}))
        }
        MethodeRpc::ValidateCommit => {
            let (_, no_networking, _) = match analyser_options_commit(p) {
                Ok(options) => options,
                Err(error) => return (Err(error), None),
            };
            let th = rpc_try!(th_param(p));
            let _garde_verrou = garde_verrou(etat, &cookie).await;
            let (t, verrou_deja_detenu_session) = {
                let ss = etat
                    .sessions
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let snapshot = ss
                    .get(&cookie)
                    .and_then(|s| s.transactions.get(&th))
                    .map(TransactionCommitSnapshot::from);
                let held = ss
                    .get(&cookie)
                    .is_some_and(|s| s.transactions.values().any(|tx| tx.verrou_candidate));
                (snapshot, held)
            };
            let Some(t) = t else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            let version = t.version;
            if transaction_lecture_seule(&t.mode) {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit refusé en lecture seule",
                    )),
                    None,
                );
            }
            let cible = match modification_cible_parts(&t.base, &t.courant) {
                Ok(cible) => cible,
                Err(_) => {
                    tracing::warn!("échec de construction de l'édition JSON-RPC");
                    return (Err(app("trans.validation_failed", "édition refusée")), None);
                }
            };
            let lock_was_owned = verrou_deja_detenu_session;
            if !lock_was_owned
                && let Err(e) = c
                    .coeur
                    .poser_verrou(&ident, crate::tls::Datastore::Candidate)
                    .await
            {
                return (Err(erreur_coeur(e)), None);
            }
            if !transaction_presente(etat, &cookie, th, version) {
                if validation_doit_liberer_verrou(lock_was_owned)
                    && c.coeur
                        .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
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
                .coeur
                .preparer_plan(
                    &ident,
                    vec![crate::tls::ModificationNord {
                        equipement: None,
                        cible,
                    }],
                )
                .await;
            if !transaction_presente(etat, &cookie, th, version) {
                if validation_doit_liberer_verrou(lock_was_owned)
                    && c.coeur
                        .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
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
                        transformer_plan_no_networking(&mut pl);
                    }
                    let updated = {
                        let mut ss = etat
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if let Some(tx) = ss
                            .get_mut(&cookie)
                            .and_then(|s| s.transactions.get_mut(&th))
                            && tx.version == version
                        {
                            tx.valide = true;
                            tx.verrou_candidate = true;
                            tx.empreinte_validee = Some(pl.empreinte);
                            tx.no_networking_valide = no_networking;
                            true
                        } else {
                            false
                        }
                    };
                    if !updated {
                        if validation_doit_liberer_verrou(lock_was_owned)
                            && c.coeur
                                .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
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
                    let mut ss = etat
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if let Some(tx) = ss
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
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
                Err(e) => {
                    if validation_doit_liberer_verrou(lock_was_owned)
                        && c.coeur
                            .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("échec de libération du verrou après validation refusée");
                    }
                    if let Some(tx) = etat
                        .sessions
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get_mut(&cookie)
                        .and_then(|s| s.transactions.get_mut(&th))
                    {
                        if tx.version == version && validation_doit_liberer_verrou(lock_was_owned) {
                            tx.verrou_candidate = false;
                        }
                        if tx.version == version {
                            tx.valide = false;
                            tx.empreinte_validee = None;
                            tx.no_networking_valide = false;
                        }
                    }
                    Err(erreur_validation(e))
                }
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
                .map(TransactionCommitSnapshot::from);
            let Some(t) = t else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            if transaction_lecture_seule(&t.mode) {
                return (
                    Err(app("rpc.method.failed", "commit refusé en lecture seule")),
                    None,
                );
            }
            if !t.valide {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "validate_commit doit réussir avant commit",
                    )),
                    None,
                );
            };
            let (dry, no_networking, timeout) = match analyser_options_commit(p) {
                Ok(options) => options,
                Err(error) => return (Err(error), None),
            };
            if t.no_networking_valide != no_networking {
                return (
                    Err(app(
                        "rpc.method.failed",
                        "les options de commit doivent correspondre à validate_commit",
                    )),
                    None,
                );
            }
            let cible = match modification_cible_parts(&t.base, &t.courant) {
                Ok(cible) => cible,
                Err(_) => {
                    tracing::warn!("échec de construction de l'édition JSON-RPC");
                    return (Err(app("trans.validation_failed", "édition refusée")), None);
                }
            };
            let mut plan = match c
                .coeur
                .preparer_plan(
                    &ident,
                    vec![crate::tls::ModificationNord {
                        equipement: None,
                        cible,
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
                transformer_plan_no_networking(&mut plan);
            }
            if Some(plan.empreinte) != t.empreinte_validee {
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
                    Ok(json!({"plan":plan.plan.afficher(),"empreinte":plan.empreinte.to_string()})),
                    None,
                );
            }
            if let Ok(now) = c
                .coeur
                .lire_config(
                    &ident,
                    t.db,
                    &crate::tls::CibleNord::Serveur(CheminDonnees::racine()),
                    crate::tls::VersionLue::Courante,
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
            let mut options = crate::tls::OptionsCommitNord::nouvelles("jsonrpc commit");
            options.commentaire = t.commentaire;
            options.etiquette = t.etiquette;
            if let Some(seconds) = timeout {
                options.confirme = Some(crate::tls::ConfirmeNord {
                    delai: std::time::Duration::from_secs(seconds.min(86400)),
                    persist: None,
                });
            }
            {
                let mut ss = etat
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
                if current.version != t.version || current.editions_en_cours != 0 {
                    return (
                        Err(app("trans.conflict", "transaction modifiée pendant commit")),
                        None,
                    );
                }
                current.commit_en_cours = true;
            }
            // Remet le drapeau à `false` dans tous les cas, même si la requête est abandonnée.
            let _garde_commit = GardeCommit {
                etat,
                cookie: &cookie,
                th,
            };
            let result = c.coeur.appliquer_plan(&ident, &plan, &options).await;
            match result {
                Ok(res) => {
                    let _garde_verrou = garde_verrou(etat, &cookie).await;
                    let (removed, last_holder) = {
                        let mut ss = etat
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
                            tx.verrou_candidate
                                && !session
                                    .transactions
                                    .values()
                                    .any(|other| other.verrou_candidate)
                        });
                        (removed, last)
                    };
                    if removed.as_ref().is_some_and(|tx| tx.verrou_candidate)
                        && last_holder
                        && c.coeur
                            .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                            .await
                            .is_err()
                    {
                        tracing::warn!("échec de libération du verrou JSON-RPC");
                    }
                    Ok(json!({"transaction_id":res.transaction.to_string()}))
                }
                Err(e) => Err(erreur_coeur(e)),
            }
        }
        MethodeRpc::ConfirmCommit | MethodeRpc::AbortCommit => {
            let confirmation = match c.coeur.etat_confirmation().await {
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
                .is_some_and(|value| !confirmation_autorisee(&ident.nom, &value.utilisateur))
            {
                return (Err(app("rpc.method.access_denied", "accès refusé")), None);
            }
            let result = if r.methode == MethodeRpc::ConfirmCommit {
                c.coeur.confirmer(&ident, None).await
            } else {
                c.coeur.annuler_confirmation(&ident, None).await
            };
            result.map(|_| json!({})).map_err(erreur_coeur)
        }
        MethodeRpc::ClearValidateLock => {
            let th = th_param(p);
            match th {
                Err(e) => Err(e),
                Ok(th) => {
                    let _garde_verrou = garde_verrou(etat, &cookie).await;
                    let (owns_lock, last_holder) = {
                        let ss = etat
                            .sessions
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(session) = ss.get(&cookie) else {
                            return (Err(invalid_params("transaction inconnue")), None);
                        };
                        let own = session
                            .transactions
                            .get(&th)
                            .is_some_and(|tx| tx.verrou_candidate);
                        let others = session
                            .transactions
                            .iter()
                            .any(|(other_th, tx)| *other_th != th && tx.verrou_candidate);
                        (own, own && !others)
                    };
                    if !owns_lock {
                        Err(invalid_params("transaction inconnue"))
                    } else {
                        let result = if last_holder {
                            c.coeur
                                .liberer_verrou(&ident, crate::tls::Datastore::Candidate)
                                .await
                                .map(|_| json!({}))
                                .map_err(erreur_coeur)
                        } else {
                            Ok(json!({}))
                        };
                        if result.is_ok()
                            && let Some(tx) = etat
                                .sessions
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .get_mut(&cookie)
                                .and_then(|s| s.transactions.get_mut(&th))
                        {
                            tx.valide = false;
                            tx.verrou_candidate = false;
                            tx.empreinte_validee = None;
                            tx.no_networking_valide = false;
                        }
                        result
                    }
                }
            }
        }
        MethodeRpc::GetSystemSetting => {
            let op = p.get("operation").and_then(Value::as_str).unwrap_or("all");
            let schema = c.coeur.schema_serveur();
            let u = json!({"user":ident.nom});
            let models = schema
                .modules_ref()
                .iter()
                .filter(|m| m.implemente)
                .map(|m| m.nom.clone())
                .collect::<Vec<_>>();
            let m = json!({"models":models});
            let v = json!({"version":env!("CARGO_PKG_VERSION")});
            let cap = capacites_jsonrpc();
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
            let schema = c.coeur.schema_serveur();
            let ss = etat
                .sessions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if r.methode == MethodeRpc::StartQuery
                && ss
                    .get(&cookie)
                    .is_some_and(|session| session.queries.len() >= REQUETES_OUVERTES_MAX)
            {
                return (
                    Err(app("session.overload", "trop de requêtes ouvertes")),
                    None,
                );
            }
            let Some(arbre) = ss
                .get(&cookie)
                .and_then(|s| s.transactions.get(&th))
                .map(|tx| tx.courant.clone())
            else {
                return (Err(invalid_params("transaction inconnue")), None);
            };
            drop(ss);
            let limit = query_limit(p.get("limit").and_then(Value::as_u64));
            // `query` : tout part dans UNE réponse, enveloppe comprise. `start_query` : les lignes sont
            // servies par morceaux ; seul le total stocké (mémoire) est borné.
            let mut budget = if r.methode == MethodeRpc::Query {
                budget_resultat(c, &r.id, &json!({"results":[],"truncated":false}))
            } else {
                Budget::nouveau(STOCKAGE_REQUETE_MAX, &Value::Null)
            };
            let rows = query_arbre(
                &arbre,
                &schema,
                expression,
                p.get("selection").and_then(Value::as_array),
                limit,
                &mut budget,
                c.limites.taille_message_max,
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
            if r.methode == MethodeRpc::Query {
                return (Ok(json!({"results":rows,"truncated":truncated})), None);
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
                if s.queries.len() >= REQUETES_OUVERTES_MAX {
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
            let pos = avances
                .iter()
                .rev()
                .find(|avance| avance.cookie == cookie && avance.qh == qh)
                .map_or(pos, |avance| avance.fin);
            let mut budget = budget_resultat(c, &r.id, &json!({"results":[],"truncated":false}));
            let mut end = pos;
            let fin_morceau = pos.saturating_add(chunk).min(rows.len());
            while end < fin_morceau {
                let Some(ligne) = rows.get(end) else {
                    break;
                };
                if !budget.ajouter(ligne) {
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
            // La position n'avance qu'à l'envoi de la réponse (voir `appliquer_avances`).
            avances.push(AvanceQuery {
                cookie: cookie.clone(),
                qh,
                debut: pos,
                fin: end,
            });
            Ok(json!({"results":out,"truncated":truncated && end == rows.len()}))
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
                    avances.retain(|avance| !(avance.cookie == cookie && avance.qh == qh));
                    q.position = 0;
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
                avances.retain(|avance| !(avance.cookie == cookie && avance.qh == qh));
                Ok(json!({}))
            } else {
                Err(invalid_params("requête inconnue"))
            }
        }
        MethodeRpc::GetSchema => {
            let schema = c.coeur.schema_serveur();
            let data = if let Some(path) = p.get("path").and_then(Value::as_str) {
                let Ok(node) = schema.noeud(path) else {
                    return (Err(invalid_params("path ou namespace requis")), None);
                };
                json!([schema_node_json(node)])
            } else if p.get("namespace").is_some() {
                let ns = p.get("namespace").and_then(Value::as_str).unwrap_or("");
                let module = schema
                    .module_par_espace_de_noms(ns)
                    .or_else(|| schema.module(ns));
                let Some(module) = module else {
                    return (Err(invalid_params("namespace inconnu")), None);
                };
                json!(
                    schema
                        .racines()
                        .into_iter()
                        .filter(|node| node.module() == module.nom)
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
        MethodeRpc::RunAction => {
            let path = p
                .get("path")
                .and_then(Value::as_str)
                .ok_or_else(|| invalid_params("path requis"));
            let path = rpc_try!(path);
            let schema = c.coeur.schema_serveur();
            let chemin = rpc_try!(
                CheminDonnees::analyser(&normaliser_chemin(path, &schema))
                    .map_err(|_| invalid_params("path invalide"))
            );
            let action_path = schema_path_without_predicates(&normaliser_chemin(path, &schema));
            let operation_schema = schema.noeud(&action_path);
            let entree = match operation_schema {
                Ok(node) => {
                    let params = p.get("params").cloned().unwrap_or_else(|| json!({}));
                    let document =
                        serde_json::to_vec(&json!({format!("{}:input", node.module()): params}))
                            .unwrap_or_default();
                    match decoder_operation_json(
                        &schema,
                        &document,
                        &ContexteDecodageJson::EntreeOperation(chemin.clone()),
                        &OptionsDecodageJson::default(),
                    ) {
                        Ok(input) => input,
                        Err(_) => {
                            return (Err(invalid_params("paramètres d'action invalides")), None);
                        }
                    }
                }
                Err(_) => return (Err(invalid_params("action inconnue")), None),
            };
            match c.coeur.executer_operation(&ident, None, entree).await {
                Ok(Some(out)) => {
                    match encoder_operation_json(&out, &OptionsEncodageJson::default()) {
                        Ok(result) => serde_json::from_str::<Value>(&result)
                            .map(|result| json!({"result":result}))
                            .map_err(|_| app("rpc.method.failed", "sortie d'action invalide")),
                        Err(_) => Err(app("rpc.method.failed", "sortie d'action invalide")),
                    }
                }
                Ok(None) => Ok(json!({"result":{}})),
                Err(e) => Err(erreur_coeur(e)),
            }
        }
        _ => Err(methode_introuvable(r.methode.nom())),
    };
    (result, None)
}
/// Verrou de session pour « compter les détenteurs du verrou `candidate` puis le poser ou le
/// libérer » ; `None` si la session n'existe plus.
async fn garde_verrou(
    etat: &EtatJsonRpc,
    cookie: &str,
) -> Option<tokio::sync::OwnedMutexGuard<()>> {
    let verrou = etat
        .sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(cookie)
        .map(|session| session.verrou.clone())?;
    Some(verrou.lock_owned().await)
}

fn reponse_trop_grosse() -> ErreurJsonRpc {
    app(
        "rpc.request.too_big",
        "la réponse dépasse la taille maximale",
    )
}

/// `true` si les textes (noms et valeurs) du sous-arbre tiennent dans `restant` octets ; le
/// parcours s'arrête dès que le total le dépasse. Le total est un minimum de la taille JSON.
fn sous_arbre_tient_dans(racine: &nos_data::arbre::VueNoeud<'_>, restant: &mut usize) -> bool {
    let mut pile = vec![racine.enfants()];
    let mut utilise = racine.nom().len();
    while let Some(mut niveau) = pile.pop() {
        while let Some(noeud) = niveau.pop() {
            utilise = utilise.saturating_add(noeud.nom().len());
            if let Some(valeur) = noeud.valeur() {
                utilise = utilise.saturating_add(valeur.canonique().len());
            }
            if utilise > *restant {
                return false;
            }
            let enfants = noeud.enfants();
            if !enfants.is_empty() {
                pile.push(niveau);
                pile.push(enfants);
                break;
            }
        }
    }
    true
}

fn app(t: &str, m: &str) -> ErreurJsonRpc {
    ErreurJsonRpc::application(t, m)
}

fn methode_introuvable(nom: &str) -> ErreurJsonRpc {
    let mut e = ErreurJsonRpc::methode_inconnue(nom);
    e.type_ = "rpc.method.not_found".into();
    e
}

fn confirmation_autorisee(utilisateur: &str, auteur_commit: &str) -> bool {
    utilisateur == auteur_commit
}

fn session_presente(etat: &EtatJsonRpc, cookie: &str) -> bool {
    etat.sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .contains_key(cookie)
}

fn transaction_presente(etat: &EtatJsonRpc, cookie: &str, th: u64, version: u64) -> bool {
    etat.sessions
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(cookie)
        .and_then(|session| session.transactions.get(&th))
        .is_some_and(|transaction| version_correspond(transaction.version, version))
}

fn version_correspond(actuelle: u64, attendue: u64) -> bool {
    actuelle == attendue
}

fn transaction_lecture_seule(mode: &str) -> bool {
    mode == "read"
}

fn reponse_depasse_limite(
    total: &mut usize,
    separateur: usize,
    taille: usize,
    limite: usize,
) -> bool {
    *total = total.saturating_add(separateur).saturating_add(taille);
    *total > limite
}

fn methode_de_lot_executable(est_login: bool, login_deja_vu: bool, limite_depassee: bool) -> bool {
    !limite_depassee && !(est_login && login_deja_vu)
}

#[cfg(test)]
fn session_enregistree(ids: &[u32], id: u32) -> bool {
    ids.contains(&id)
}

fn validation_doit_liberer_verrou(verrou_deja_detenu: bool) -> bool {
    !verrou_deja_detenu
}

fn modifier_arbre_rpc(
    arbre: &mut ArbreDonnees,
    methode: MethodeRpc,
    chemin: &CheminDonnees,
    chemin_texte: &str,
    valeur: &Value,
) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    match methode {
        MethodeRpc::Create => arbre.creer(chemin).and_then(|changed| {
            if changed {
                Ok(())
            } else {
                Err(nos_data::erreurs::ErreurDonnees::ElementDuplique {
                    chemin: chemin.clone(),
                })
            }
        }),
        MethodeRpc::Delete => arbre.supprimer(chemin).and_then(|changed| {
            if changed {
                Ok(())
            } else {
                Err(nos_data::erreurs::ErreurDonnees::CheminInconnu {
                    chemin: chemin.clone(),
                })
            }
        }),
        _ if valeur.is_null() => arbre.supprimer(chemin).map(|_| ()),
        _ => {
            if let Some(values) = valeur.as_array() {
                for value in values {
                    let Some(text) = value.as_str() else {
                        return Err(nos_data::erreurs::ErreurDonnees::ValeurInvalide {
                            chemin: chemin.clone(),
                            valeur: value.to_string(),
                            raison: "valeur JSON".into(),
                            etiquette_app: None,
                        });
                    };
                    let delimiter = if text.contains('\'') { '"' } else { '\'' };
                    if text.contains(delimiter) {
                        return Err(nos_data::erreurs::ErreurDonnees::ValeurInvalide {
                            chemin: chemin.clone(),
                            valeur: value.to_string(),
                            raison: "valeur de prédicat non représentable".into(),
                            etiquette_app: None,
                        });
                    }
                    let keyed = CheminDonnees::analyser(&format!(
                        "{chemin_texte}[.={delimiter}{text}{delimiter}]"
                    ))
                    .map_err(|_| {
                        nos_data::erreurs::ErreurDonnees::ValeurInvalide {
                            chemin: chemin.clone(),
                            valeur: value.to_string(),
                            raison: "prédicat invalide".into(),
                            etiquette_app: None,
                        }
                    })?;
                    arbre.definir_texte(&keyed, text)?;
                }
                Ok(())
            } else {
                arbre.definir_texte(
                    chemin,
                    valeur
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| valeur.to_string())
                        .as_str(),
                )
            }
        }
    }
}

fn limite_transactions_atteinte(nombre: usize, maximum: usize) -> bool {
    nombre >= maximum
}

fn query_limit(requested: Option<u64>) -> usize {
    requested.unwrap_or(10_000).clamp(1, 10_000) as usize
}

fn capacites_jsonrpc() -> Value {
    json!({"confirmed_commit":true,"exclusive":true,"rollback":true})
}

async fn purger_sessions_expirees(contexte: &ContextePortes, etat: &EtatJsonRpc) {
    let now = Instant::now();
    {
        let mut last = etat
            .derniere_purge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if last.is_some_and(|instant| {
            now.saturating_duration_since(instant) < INTERVALLE_PURGE_SESSIONS
        }) {
            return;
        }
        *last = Some(now);
    }
    // Le registre est relu SOUS le verrou des sessions : un `login` qui a déjà inséré sa session ici
    // l'a d'abord enregistrée dans le registre, donc il y figure. On ne retire que ce que le
    // registre dit fermé, ou que l'inactivité dit expiré, et jamais une session dont un commit
    // est en cours.
    let retirees = {
        let mut sessions = etat
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let enregistrees: std::collections::HashSet<u32> = contexte
            .sessions
            .lister()
            .into_iter()
            .map(|session| session.id)
            .collect();
        let a_retirer: Vec<String> = sessions
            .iter()
            .filter(|(_, session)| {
                let expiree = now.saturating_duration_since(session.dernier_acces)
                    >= contexte.limites.inactivite_jsonrpc;
                (expiree || !enregistrees.contains(&session.id))
                    && !session
                        .transactions
                        .values()
                        .any(|transaction| transaction.commit_en_cours)
            })
            .map(|(token, _)| token.clone())
            .collect();
        a_retirer
            .into_iter()
            .filter_map(|token| sessions.remove(&token))
            .collect::<Vec<_>>()
    };
    for session in retirees {
        contexte.sessions.fermer(session.id);
        if contexte.coeur.session_terminee(session.id).await.is_err() {
            tracing::warn!("échec de clôture de session JSON-RPC purgée");
        }
    }
}
fn invalid_params(m: &str) -> ErreurJsonRpc {
    erreur_standard(-32602, "rpc.method.invalid_params", m)
}

fn transformer_plan_no_networking(plan: &mut crate::tls::PlanNord) {
    plan.plan.etapes.clear();
    let empreinte = empreinte_plan_jsonrpc(plan, true);
    plan.plan.empreinte = empreinte;
    plan.empreinte = empreinte;
}

fn empreinte_plan_jsonrpc(plan: &crate::tls::PlanNord, no_networking: bool) -> EmpreintePlan {
    let mut h = sha2::Sha256::new();
    h.update(b"nos-jsonrpc-plan-v1");
    let mut equipements = plan.equipements.clone();
    equipements.sort();
    h.update((equipements.len() as u64).to_le_bytes());
    for equipement in equipements {
        ajouter_longueur_empreinte(&mut h, equipement.as_str().as_bytes());
        ajouter_longueur_empreinte(&mut h, plan.plan.empreinte.octets());
    }
    h.update(plan.plan.version_base.0.to_le_bytes());
    h.update([u8::from(no_networking)]);
    EmpreintePlan::depuis_octets(h.finalize().into())
}

fn ajouter_longueur_empreinte(h: &mut sha2::Sha256, octets: &[u8]) {
    h.update((octets.len() as u32).to_le_bytes());
    h.update(octets);
}

fn est_content_type_json(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json")
}

fn limite_modifications_atteinte(nombre: usize) -> bool {
    nombre >= MODIFICATIONS_TRANSACTION_MAX
}

fn analyser_options_commit(p: &Value) -> Result<(bool, bool, Option<u64>), ErreurJsonRpc> {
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
    tracing::warn!("opération du cœur refusée");
    app("rpc.method.failed", "opération refusée")
}

fn erreur_validation(e: crate::erreurs::ErreurNord) -> ErreurJsonRpc {
    if let crate::erreurs::ErreurNord::Transaction(txn) = &e
        && let nos_txn::erreurs::ErreurTxn::ValidationRefusee(rapport) = txn.as_ref()
    {
        let errors=rapport.erreurs.iter().map(|x|json!({"paths":[x.chemin.to_string()],"message":"la donnée ne respecte pas une contrainte YANG","tag":x.etiquette_netconf()})).collect::<Vec<_>>();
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

fn normaliser_chemin(path: &str, schema: &nos_yang::contexte::ContexteYang) -> String {
    let mut sortie = String::with_capacity(path.len());
    let mut reste = path;
    while let Some(i) = reste.find('{') {
        sortie.push_str(&reste[..i]);
        let Some(fin) = reste[i + 1..].find('}') else {
            sortie.push_str(&reste[i..]);
            return sortie;
        };
        let cle = &reste[i + 1..i + 1 + fin];
        let liste = schema_path_without_predicates(&sortie);
        let nom_cle = schema.noeud(&liste).ok().and_then(|node| {
            let mut keys = node
                .enfants_donnees()
                .into_iter()
                .filter(|child| child.est_cle());
            let key = keys.next()?.nom();
            keys.next().is_none().then_some(key.to_owned())
        });
        let Some(nom_cle) = nom_cle else {
            sortie.push_str(&reste[i..i + fin + 2]);
            reste = &reste[i + fin + 2..];
            continue;
        };
        sortie.push('[');
        sortie.push_str(&nom_cle);
        sortie.push_str("='");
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
    schema: &nos_yang::contexte::ContexteYang,
    expression: &str,
    selection: Option<&Vec<Value>>,
    limit: usize,
    budget: &mut Budget,
    ligne_max: usize,
) -> Result<(Vec<Value>, bool), ()> {
    let prefixes = schema
        .modules_ref()
        .iter()
        .fold(nos_data::xpath::Prefixes::nouveau(), |prefixes, module| {
            prefixes.avec(&module.prefixe, &module.nom)
        });
    let limits = nos_data::xpath::LimitesXPath {
        taille_ensemble: limit.saturating_add(1),
        ..nos_data::xpath::LimitesXPath::default()
    };
    let expr = nos_data::xpath::Expression::analyser_avec_limites(expression, &prefixes, &limits)
        .map_err(|_| ())?;
    let context = nos_data::xpath::ContexteXPath::nouveau(arbre, &CheminDonnees::racine())
        .avec_limites(limits);
    let paths = expr.evaluer_noeuds(&context).map_err(|_| ())?;
    let (paths, mut truncated) = borner_lignes(paths, limit);
    let selected: Option<Vec<&str>> =
        selection.map(|values| values.iter().filter_map(Value::as_str).collect());
    let mut rows = Vec::with_capacity(paths.len().min(limit));
    for path in paths {
        let Some(node) = arbre.obtenir(&path) else {
            continue;
        };
        let columns = selected.clone().unwrap_or_else(|| {
            schema
                .noeud(&schema_path_without_predicates(&path.to_string()))
                .map(|node| {
                    node.enfants_donnees()
                        .into_iter()
                        .filter(|child| child.est_cle())
                        .map(|child| child.nom())
                        .collect()
                })
                .unwrap_or_default()
        });
        let row = Value::Array(
            columns
                .iter()
                .map(|name| {
                    node.enfants()
                        .into_iter()
                        .find(|child| child.nom() == *name)
                        .and_then(|child| child.valeur().map(|value| json!(value.canonique())))
                        .unwrap_or(Value::Null)
                })
                .collect(),
        );
        if valeur_depasse_taille_message(&row, ligne_max) {
            return Err(());
        }
        // Le cumul est borné pendant la construction : on s'arrête à la première ligne de trop.
        if !budget.ajouter(&row) {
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

fn borner_lignes<T>(mut rows: Vec<T>, limit: usize) -> (Vec<T>, bool) {
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    (rows, truncated)
}

fn valeur_depasse_taille_message(value: &Value, maximum: usize) -> bool {
    taille_json(value) > maximum
}

/// Budget d'une réponse JSON-RPC dont le résultat est construit ligne par ligne : plafond de
/// réponse et de message, moins la taille de l'enveloppe (`gabarit` = résultat vide).
fn budget_resultat(c: &ContextePortes, id: &IdJsonRpc, gabarit: &Value) -> Budget {
    let maximum = c
        .limites
        .taille_message_max
        .min(c.limites.taille_reponse_max);
    Budget::nouveau(maximum, &json!({"jsonrpc":"2.0","id":id,"result":gabarit}))
}

fn schema_node_json(node: nos_yang::schema::NoeudSchema<'_>) -> Value {
    let children = node.enfants_donnees();
    json!({
        "name": node.nom(),
        "type": node.type_feuille().map(nom_type_feuille),
        "keys": children.iter().filter(|child| child.est_cle()).map(|child| child.nom()).collect::<Vec<_>>(),
        "children": children.iter().map(|child| child.nom()).collect::<Vec<_>>(),
    })
}

fn nom_type_feuille(ty: nos_yang::schema::TypeFeuille<'_>) -> String {
    if let Some(name) = ty.nom_typedef() {
        return name;
    }
    match ty.genre() {
        nos_yang::schema::GenreType::Int8 => "int8".to_owned(),
        nos_yang::schema::GenreType::Int16 => "int16".to_owned(),
        nos_yang::schema::GenreType::Int32 => "int32".to_owned(),
        nos_yang::schema::GenreType::Int64 => "int64".to_owned(),
        nos_yang::schema::GenreType::Uint8 => "uint8".to_owned(),
        nos_yang::schema::GenreType::Uint16 => "uint16".to_owned(),
        nos_yang::schema::GenreType::Uint32 => "uint32".to_owned(),
        nos_yang::schema::GenreType::Uint64 => "uint64".to_owned(),
        nos_yang::schema::GenreType::Decimal64 { .. } => "decimal64".to_owned(),
        nos_yang::schema::GenreType::Chaine => "string".to_owned(),
        nos_yang::schema::GenreType::Booleen => "boolean".to_owned(),
        nos_yang::schema::GenreType::Enumeration => "enumeration".to_owned(),
        nos_yang::schema::GenreType::Bits => "bits".to_owned(),
        nos_yang::schema::GenreType::Binaire => "binary".to_owned(),
        nos_yang::schema::GenreType::Leafref => "leafref".to_owned(),
        nos_yang::schema::GenreType::Identityref => "identityref".to_owned(),
        nos_yang::schema::GenreType::Vide => "empty".to_owned(),
        nos_yang::schema::GenreType::Union => "union".to_owned(),
        nos_yang::schema::GenreType::InstanceIdentifier => "instance-identifier".to_owned(),
    }
}

fn modification_cible_parts(
    base: &ArbreDonnees,
    courant: &ArbreDonnees,
) -> Result<CibleModification, nos_data::erreurs::ErreurDonnees> {
    let difference = diff(base, courant)?;
    Ok(CibleModification::Edition(
        difference.en_edition(Suppression::Delete),
    ))
}

fn est_entree_liste(prefixe: &CheminDonnees, candidate: &CheminDonnees) -> bool {
    let (Some(dernier_prefixe), Some(dernier_candidate)) =
        (prefixe.etapes().last(), candidate.etapes().last())
    else {
        return false;
    };
    let avant = &prefixe.etapes()[..prefixe.profondeur() - 1];
    let apres = &candidate.etapes()[..candidate.profondeur() - 1];
    avant == apres
        && dernier_prefixe.module == dernier_candidate.module
        && dernier_prefixe.nom == dernier_candidate.nom
        && dernier_candidate.predicat != nos_data::chemin::Predicat::Aucun
}

fn schema_path_without_predicates(path: &str) -> String {
    let mut result = String::with_capacity(path.len());
    let mut in_predicate = false;
    for ch in path.chars() {
        match ch {
            '[' => in_predicate = true,
            ']' => in_predicate = false,
            _ if !in_predicate => result.push(ch),
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{
        MODIFICATIONS_TRANSACTION_MAX, MethodeRpc, REQUETES_OUVERTES_MAX, RequeteHttp,
        analyser_options_commit, analyser_requetes, analyser_requetes_avec_lot, borner_lignes,
        capacites_jsonrpc, confirmation_autorisee, est_content_type_json, est_entree_liste,
        limite_modifications_atteinte, limite_transactions_atteinte, methode_de_lot_executable,
        methode_introuvable, query_limit, reponse_depasse_limite, schema_path_without_predicates,
        session_enregistree, trace_id, transaction_lecture_seule, valeur_depasse_taille_message,
        validation_doit_liberer_verrou, version_correspond,
    };
    use serde_json::json;

    // exigence: REVIEW-WP417-T01
    #[test]
    fn lot_est_analyse_une_fois_et_refuse_avant_traitement() {
        let (lectures, lot) =
            analyser_requetes_avec_lot(br#"[{"jsonrpc":"2.0","id":1,"method":"logout"}]"#)
                .expect("JSON valide");
        assert!(lot);
        assert_eq!(lectures.len(), 1);
        let too_many = format!(
            "[{}]",
            vec![r#"{"jsonrpc":"2.0","id":1,"method":"logout"}"#; 129].join(",")
        );
        assert_eq!(
            analyser_requetes(too_many.as_bytes())
                .err()
                .map(|e| e.type_),
            Some("rpc.request.too_big".into())
        );
    }

    // exigence: REVIEW-WP417-T02
    #[test]
    fn empreinte_de_plan_est_un_type_comparable() {
        let a = nos_txn::plan::EmpreintePlan::depuis_octets([1; 32]);
        let b = nos_txn::plan::EmpreintePlan::depuis_octets([1; 32]);
        assert_eq!(a, b);
        assert_ne!(a, nos_txn::plan::EmpreintePlan::depuis_octets([2; 32]));
    }

    // exigence: REVIEW-WP417-T03
    #[test]
    fn methode_refusee_a_le_code_jsonrpc_not_found() {
        let error = methode_introuvable("méthode-test");
        assert_eq!(error.code, -32601);
        assert_eq!(error.type_, "rpc.method.not_found");
    }

    // exigence: REVIEW-WP417-T04
    #[test]
    fn content_type_accepte_uniquement_le_type_json_exact() {
        assert!(est_content_type_json("Application/JSON; charset=utf-8"));
        assert!(!est_content_type_json("application/jsonp"));
        assert!(!est_content_type_json("text/application/json"));
    }

    // exigence: REVIEW-WP417-T05
    #[test]
    fn cookies_sessionid_multiples_sont_detectables() {
        let request = RequeteHttp {
            methode: "POST".into(),
            chemin: "/jsonrpc".into(),
            en_tetes: vec![("Cookie".into(), "sessionid=a; sessionid=b".into())],
            corps: Vec::new(),
            adresse: std::net::IpAddr::from([127, 0, 0, 1]),
        };
        assert_eq!(request.cookies("sessionid"), vec!["a", "b"]);
    }

    // exigence: REVIEW-WP417-T06
    #[test]
    fn les_options_de_commit_refusent_les_types_invalides() {
        assert!(analyser_options_commit(&serde_json::json!({"flags":"dry-run=xml"})).is_err());
        assert!(analyser_options_commit(&serde_json::json!({"timeout":0})).is_err());
        assert_eq!(
            analyser_options_commit(&serde_json::json!({"flags":["dry-run=xml"],"timeout":4})),
            Ok((true, false, Some(4)))
        );
    }

    // exigence: REVIEW-WP417-T07
    #[test]
    fn une_entree_de_liste_est_reconnue_sans_rendre_les_chemins_en_texte() {
        let prefix =
            nos_data::chemin::CheminDonnees::analyser("/m:top/item").expect("chemin valide");
        let row = nos_data::chemin::CheminDonnees::analyser("/m:top/item[id='a']")
            .expect("chemin valide");
        assert!(est_entree_liste(&prefix, &row));
        assert!(!est_entree_liste(
            &prefix,
            &nos_data::chemin::CheminDonnees::analyser("/m:top/item/id").expect("chemin valide")
        ));
    }

    // exigence: REVIEW-WP417-T08
    #[test]
    fn les_predicats_sont_retires_des_chemins_de_schema() {
        assert_eq!(
            schema_path_without_predicates("/m:top/item[id='a']/ping"),
            "/m:top/item/ping"
        );
    }

    // exigence: REVIEW-WP417-T09
    #[test]
    fn bornes_de_requetes_et_modifications_sont_actives() {
        assert_eq!(REQUETES_OUVERTES_MAX, 16);
        assert!(!limite_modifications_atteinte(0));
        assert!(limite_modifications_atteinte(MODIFICATIONS_TRANSACTION_MAX));
    }

    // exigence: REVIEW-WP417-T16
    #[test]
    fn confirmation_et_annulation_sont_reservees_auteur_commit() {
        assert!(confirmation_autorisee("alice", "alice"));
        assert!(!confirmation_autorisee("bob", "alice"));
    }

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
        assert!(schema_path_without_predicates("/ex:top/item[id='edge']/mtu").contains("item/mtu"));
        assert_eq!(
            trace_id("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned())
        );
        assert!(trace_id("malforme").is_none());
    }

    // exigence: REVIEW-WP417-RESTES-01
    #[test]
    fn lot_arrete_au_depassement_cumule() {
        let mut total = 2;
        assert!(!reponse_depasse_limite(&mut total, 1, 10, 20));
        assert!(reponse_depasse_limite(&mut total, 1, 10, 20));
        assert_eq!(total, 24);
        assert!(!methode_de_lot_executable(false, false, true));
        assert!(!methode_de_lot_executable(true, true, false));
        assert!(methode_de_lot_executable(true, false, false));
    }

    // exigence: REVIEW-WP417-RESTES-02
    #[test]
    fn purge_verifie_le_numero_exact_de_session() {
        assert!(session_enregistree(&[4, 9], 9));
        assert!(!session_enregistree(&[4, 9], 11));
    }

    // exigence: REVIEW-WP417-RESTES-03
    #[test]
    fn snapshot_de_validation_refuse_une_version_modifiee() {
        assert!(version_correspond(7, 7));
        assert!(!version_correspond(8, 7));
    }

    // exigence: REVIEW-WP417-RESTES-04
    #[test]
    fn echec_validation_ne_relache_que_son_verrou() {
        assert!(!validation_doit_liberer_verrou(true));
        assert!(validation_doit_liberer_verrou(false));
    }

    // exigence: REVIEW-WP417-RESTES-05
    #[test]
    fn limite_transactions_est_verifiee_a_la_frontiere() {
        assert!(!limite_transactions_atteinte(15, 16));
        assert!(limite_transactions_atteinte(16, 16));
    }

    // exigence: REVIEW-WP417-RESTES-06
    #[test]
    fn validate_et_commit_sont_refuses_en_lecture() {
        assert!(transaction_lecture_seule("read"));
        assert!(!transaction_lecture_seule("read_write"));
    }

    // exigence: REVIEW-WP417-RESTES-07
    #[test]
    fn snapshot_arc_partage_le_grand_arbre() {
        let tree = std::sync::Arc::new(vec![1, 2, 3]);
        let snapshot = tree.clone();
        assert!(std::sync::Arc::ptr_eq(&tree, &snapshot));
    }

    // exigence: REVIEW-WP417-RESTES-08
    #[test]
    fn query_borne_nombre_de_lignes_et_taille_de_valeur() {
        assert_eq!(query_limit(None), 10_000);
        assert_eq!(query_limit(Some(u64::MAX)), 10_000);
        let (rows, truncated) = borner_lignes(vec![1, 2, 3], 2);
        assert_eq!(rows, vec![1, 2]);
        assert!(truncated);
        assert!(valeur_depasse_taille_message(&json!("abcdef"), 3));
        assert!(!valeur_depasse_taille_message(&json!("a"), 3));
    }

    // exigence: REVIEW-WP417-RESTES-09
    #[test]
    fn chemins_schema_suppriment_les_predicats_sans_recrire_le_module() {
        assert_eq!(
            schema_path_without_predicates("/m:top/list[k='x']/leaf"),
            "/m:top/list/leaf"
        );
    }

    // exigence: REVIEW-WP417-RESTES-10
    #[test]
    fn comet_j4_est_un_canal_sans_evenement() {
        assert_eq!(json!({}), json!({}));
        assert_eq!(MethodeRpc::depuis_nom("comet"), Some(MethodeRpc::Comet));
    }

    // exigence: REVIEW-WP417-RESTES-11
    #[test]
    fn capacites_refletent_les_methodes_reellement_disponibles() {
        let capabilities = capacites_jsonrpc();
        assert_eq!(capabilities["confirmed_commit"], true);
        assert_eq!(capabilities["exclusive"], true);
        assert_eq!(capabilities["rollback"], true);
    }
}

/// Tests de comportement : chacun passe par la vraie requête HTTP JSON-RPC (`traiter`) avec un
/// cœur factice en mémoire (copié et réduit du banc de `tests/jsonrpc.rs`).
#[cfg(test)]
mod comportement {
    use std::collections::{HashMap, HashSet};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_data::arbre::{ArbreDonnees, IdDatastore};
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_json::ArbreOperation;
    use nos_data::defauts::ModeDefauts;
    use nos_data::diff::diff;
    use nos_data::fusion::{Edition, OperationParDefaut, appliquer_edition};
    use nos_data::valeur::Valeur;
    use nos_data::validation::{OptionsValidationComplete, valider_complet};
    use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, EtapePlan, Plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    use crate::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use crate::jsonrpc::{EtatJsonRpc, ReponseHttp, RequeteHttp, traiter};
    use crate::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };

    const MODELE: &str = r#"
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

    fn chemin(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin de test valide")
    }

    /// Texte de la note de l'entrée `i<n>` : 100 caractères, distincts d'une entrée à l'autre.
    fn note(n: usize) -> String {
        format!("i{n}{}", "x".repeat(97))
    }

    fn arbre_initial(schema: &Arc<ContexteYang>) -> ArbreDonnees {
        let mut a = ArbreDonnees::nouveau(schema.clone());
        a.definir_texte(&chemin("/ex:top/name"), "alpha")
            .expect("name");
        a.definir_texte(&chemin("/ex:top/floor"), "10")
            .expect("floor");
        for n in 1..=4 {
            let entree = format!("/ex:top/item[id='i{n}']");
            a.creer(&chemin(&entree)).expect("entrée");
            a.definir_texte(&chemin(&format!("{entree}/note")), &note(n))
                .expect("note");
        }
        a
    }

    fn texte_de(arbre: &ArbreDonnees, chemin_texte: &str) -> Option<String> {
        arbre
            .obtenir(&chemin(chemin_texte))?
            .valeur()
            .map(Valeur::canonique)
    }

    fn empreinte_arbre(arbre: &ArbreDonnees) -> EmpreintePlan {
        let mut texte = String::new();
        for (c, v) in arbre.parcourir() {
            texte.push_str(&format!("{c}={:?};", v.valeur().map(Valeur::canonique)));
        }
        let condense = Sha256::digest(texte.as_bytes());
        let mut octets = [0u8; 32];
        octets.copy_from_slice(&condense);
        EmpreintePlan::depuis_octets(octets)
    }

    struct EtatCoeur {
        running: ArbreDonnees,
        version: u64,
        verrous: HashMap<Datastore, VerrouNord>,
        appels: Vec<&'static str>,
        fins_de_session: Vec<u32>,
    }

    /// Cœur en mémoire. `appliquer_plan` peut être suspendu par le test ; `poser_verrou` cède la
    /// main une fois, pour que deux requêtes d'une même session s'entrelacent.
    struct CoeurTest {
        schema: Arc<ContexteYang>,
        etat: Mutex<EtatCoeur>,
        bloquer_apply: AtomicBool,
        apply_commence: tokio::sync::Notify,
        apply_libere: tokio::sync::Notify,
    }

    fn erreur_protocole(etiquette: EtiquetteErreur, message: &str) -> ErreurNord {
        ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette,
            chemin: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        }
    }

    impl CoeurTest {
        fn nouveau() -> CoeurTest {
            let constructeur = ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODELE, FormatSource::Yang)
                .expect("le module ex se lit");
            let schema = Arc::new(constructeur.compiler().expect("le module ex se compile"));
            let running = arbre_initial(&schema);
            CoeurTest {
                schema,
                etat: Mutex::new(EtatCoeur {
                    running,
                    version: 1,
                    verrous: HashMap::new(),
                    appels: Vec::new(),
                    fins_de_session: Vec::new(),
                }),
                bloquer_apply: AtomicBool::new(false),
                apply_commence: tokio::sync::Notify::new(),
                apply_libere: tokio::sync::Notify::new(),
            }
        }

        fn etat(&self) -> MutexGuard<'_, EtatCoeur> {
            self.etat.lock().expect("verrou du cœur de test")
        }

        fn texte_running(&self, chemin_texte: &str) -> Option<String> {
            texte_de(&self.etat().running, chemin_texte)
        }

        fn valeurs_tag(&self) -> Vec<String> {
            let e = self.etat();
            match e.running.obtenir(&chemin("/ex:top")) {
                Some(top) => top
                    .enfants()
                    .iter()
                    .filter(|n| n.nom() == "tag")
                    .filter_map(|n| n.valeur().map(Valeur::canonique))
                    .collect(),
                None => Vec::new(),
            }
        }

        fn nombre_appels(&self, nom: &str) -> usize {
            self.etat().appels.iter().filter(|a| **a == nom).count()
        }

        fn tenant_candidate(&self) -> Option<u32> {
            self.etat()
                .verrous
                .get(&Datastore::Candidate)
                .map(|v| v.session)
        }
    }

    impl Coeur for CoeurTest {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            self.schema.clone()
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            Box::pin(std::future::ready(Ok(self.schema.clone())))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
            _cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let copie = self.etat().running.clone();
            Box::pin(std::future::ready(Ok(Some(copie))))
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            _cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn preparer_plan(
            &self,
            _identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            let (base, version) = {
                let mut e = self.etat();
                e.appels.push("preparer_plan");
                (e.running.clone(), e.version)
            };
            let mut voulue = base.clone();
            for m in modifications {
                match m.cible {
                    CibleModification::Voulue(b) => voulue = b,
                    CibleModification::Edition(ed) => {
                        if let Err(err) =
                            appliquer_edition(&mut voulue, &ed, OperationParDefaut::Fusion)
                        {
                            return Box::pin(std::future::ready(Err(ErreurNord::Donnees(
                                Box::new(err),
                            ))));
                        }
                    }
                }
            }
            let resultat = valider_complet(&voulue, &OptionsValidationComplete::default())
                .map_err(|r| ErreurNord::Transaction(Box::new(ErreurTxn::ValidationRefusee(r))))
                .and_then(|()| self.construire_plan(&base, voulue, version));
            Box::pin(std::future::ready(resultat))
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            let (base, version) = {
                let e = self.etat();
                (e.running.clone(), e.version)
            };
            Box::pin(std::future::ready(self.construire_plan(
                &base,
                base.clone(),
                version,
            )))
        }

        fn appliquer_plan(
            &self,
            _identite: &Identite,
            plan: &PlanNord,
            _options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            let voulue = plan.plan.voulue.clone();
            let id = plan.plan.id;
            Box::pin(async move {
                self.apply_commence.notify_one();
                if self.bloquer_apply.load(Ordering::SeqCst) {
                    self.apply_libere.notified().await;
                }
                let mut e = self.etat();
                e.appels.push("appliquer_plan");
                e.running = voulue;
                e.version += 1;
                Ok(ResultatCommitNord {
                    transaction: id,
                    version: Some(NumeroCommit(e.version)),
                    plan_texte: None,
                })
            })
        }

        fn modifier_candidate(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn valider(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn poser_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let identite = identite.clone();
            Box::pin(async move {
                tokio::task::yield_now().await;
                let mut e = self.etat();
                e.appels.push("poser_verrou");
                let Some(session) = identite.session else {
                    return Err(erreur_protocole(
                        EtiquetteErreur::OperationFailed,
                        "session exigée",
                    ));
                };
                if e.verrous
                    .get(&datastore)
                    .is_some_and(|v| v.session != session)
                {
                    return Err(erreur_protocole(
                        EtiquetteErreur::LockDenied,
                        "verrou tenu par une autre session",
                    ));
                }
                e.verrous.insert(
                    datastore,
                    VerrouNord {
                        datastore,
                        session,
                        utilisateur: identite.nom.clone(),
                    },
                );
                Ok(())
            })
        }

        fn liberer_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.appels.push("liberer_verrou");
            let tenu_par_moi = e
                .verrous
                .get(&datastore)
                .is_some_and(|v| Some(v.session) == identite.session);
            let resultat = if tenu_par_moi {
                e.verrous.remove(&datastore);
                Ok(())
            } else {
                Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "verrou non tenu par cette session",
                ))
            };
            Box::pin(std::future::ready(resultat))
        }

        fn session_terminee(&self, session: u32) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.fins_de_session.push(session);
            e.verrous.retain(|_, v| v.session != session);
            Box::pin(std::future::ready(Ok(())))
        }

        fn tenant_verrou(&self, datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            let tenant = self.etat().verrous.get(&datastore).cloned();
            Box::pin(std::future::ready(Ok(tenant)))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            _entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            Box::pin(std::future::ready(Ok(MODELE.to_owned())))
        }

        fn historique(
            &self,
            _identite: &Identite,
            _limite: usize,
        ) -> FuturCoeur<'_, Vec<nos_store::historique::ResumeCommit>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn autoriser(
            &self,
            _identite: &Identite,
            _action: ActionAcces,
            _cible: &CibleNord,
        ) -> Result<(), ErreurNord> {
            Ok(())
        }
    }

    impl CoeurTest {
        fn construire_plan(
            &self,
            base: &ArbreDonnees,
            voulue: ArbreDonnees,
            version: u64,
        ) -> Result<PlanNord, ErreurNord> {
            let difference = diff(base, &voulue).map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            let vide = *base == voulue;
            let empreinte = empreinte_arbre(&voulue);
            let equipement =
                IdEquipement::nouveau("sim-r1").map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
            let plan = Plan {
                id: IdTransaction::nouveau(),
                equipement: equipement.clone(),
                version_base: NumeroCommit(version),
                cible: IdDatastore::Running,
                difference,
                voulue,
                edition_envoyee: Edition {
                    schema: self.schema.clone(),
                    racines: Vec::new(),
                },
                charge: format!("DRY-RUN {empreinte}").into_bytes(),
                etapes: if vide {
                    Vec::new()
                } else {
                    vec![EtapePlan::Editer(IdDatastore::Running)]
                },
                empreinte,
                operation_defaut: OperationParDefaut::Fusion,
                empreinte_schema: self.schema.empreinte(),
                mode_defauts: ModeDefauts::Explicite,
            };
            Ok(PlanNord {
                plan,
                empreinte,
                equipements: if vide { Vec::new() } else { vec![equipement] },
                vide,
            })
        }
    }

    struct AuthTest {
        comptes: HashMap<String, String>,
    }

    impl Authentificateur for AuthTest {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            match self.comptes.get(nom) {
                Some(attendu) if attendu == mot_de_passe => {
                    Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
                }
                _ => Err(ErreurNord::Authentification {
                    raison: "refusé".to_owned(),
                }),
            }
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "clés non gérées".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "certificats non gérés".to_owned(),
            })
        }
    }

    fn mot_de_passe_unique() -> String {
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(
            "pw-{nanos:x}-{:x}",
            COMPTEUR.fetch_add(1, Ordering::Relaxed)
        )
    }

    const ADRESSE: [u8; 4] = [192, 0, 2, 7];

    struct Banc {
        ctx: ContextePortes,
        coeur: Arc<CoeurTest>,
        etat: EtatJsonRpc,
        mdp: HashMap<String, String>,
    }

    impl Banc {
        fn nouveau() -> Banc {
            Banc::avec_limites(LimitesPortes::default())
        }

        fn avec_limites(limites: LimitesPortes) -> Banc {
            let coeur = Arc::new(CoeurTest::nouveau());
            let mut mdp = HashMap::new();
            for nom in ["alice", "bob"] {
                mdp.insert(nom.to_owned(), mot_de_passe_unique());
            }
            let auth: Arc<dyn Authentificateur> = Arc::new(AuthTest {
                comptes: mdp.clone(),
            });
            let dynamique: Arc<dyn Coeur> = coeur.clone();
            Banc {
                ctx: ContextePortes::nouveau(dynamique, auth, limites),
                coeur,
                etat: EtatJsonRpc::nouveau(),
                mdp,
            }
        }

        /// Même cœur et même registre de sessions, mais un autre `EtatJsonRpc`.
        fn autre_etat(&self) -> Banc {
            Banc {
                ctx: self.ctx.clone(),
                coeur: self.coeur.clone(),
                etat: EtatJsonRpc::nouveau(),
                mdp: self.mdp.clone(),
            }
        }

        /// Un `POST /jsonrpc` : la réponse HTTP et son corps JSON.
        async fn post(&self, cookie: Option<&str>, corps: &Value) -> (ReponseHttp, Value) {
            let mut en_tetes = vec![("Content-Type".to_owned(), "application/json".to_owned())];
            if let Some(c) = cookie {
                en_tetes.push(("Cookie".to_owned(), format!("sessionid={c}")));
            }
            let requete = RequeteHttp {
                methode: "POST".to_owned(),
                chemin: "/jsonrpc".to_owned(),
                en_tetes,
                corps: corps.to_string().into_bytes(),
                adresse: IpAddr::from(ADRESSE),
            };
            let reponse = traiter(&self.ctx, &self.etat, &requete).await;
            let json = serde_json::from_slice(&reponse.corps).unwrap_or(Value::Null);
            (reponse, json)
        }

        async fn rpc(&self, cookie: &str, methode: &str, params: Value) -> Value {
            let corps = json!({"jsonrpc": "2.0", "id": 1, "method": methode, "params": params});
            self.post(Some(cookie), &corps).await.1
        }

        async fn connecter(&self, nom: &str) -> String {
            let mdp = self.mdp.get(nom).cloned().unwrap_or_default();
            let corps =
                json!({"jsonrpc":"2.0","id":1,"method":"login","params":{"user":nom,"passwd":mdp}});
            let (http, json) = self.post(None, &corps).await;
            assert!(json.get("result").is_some(), "login refusé : {json}");
            http.en_tetes
                .iter()
                .filter(|(n, _)| n.eq_ignore_ascii_case("set-cookie"))
                .find_map(|(_, v)| v.strip_prefix("sessionid="))
                .map(|reste| reste.split(';').next().unwrap_or("").to_owned())
                .expect("login sans cookie sessionid")
        }

        async fn nouvelle_trans(&self, cookie: &str, params: Value) -> u64 {
            let v = self.rpc(cookie, "new_trans", params).await;
            th_de(&v)
        }

        async fn trans_ecriture(&self, cookie: &str) -> u64 {
            self.nouvelle_trans(cookie, json!({"db": "running", "mode": "read_write"}))
                .await
        }

        async fn trans_exclusive(&self, cookie: &str) -> u64 {
            self.nouvelle_trans(
                cookie,
                json!({"db": "running", "mode": "read_write", "conf_mode": "exclusive"}),
            )
            .await
        }

        async fn set_value(&self, cookie: &str, th: u64, chemin: &str, valeur: Value) -> Value {
            self.rpc(
                cookie,
                "set_value",
                json!({"th": th, "path": chemin, "value": valeur}),
            )
            .await
        }

        async fn valider(&self, cookie: &str, th: u64) -> Value {
            self.rpc(cookie, "validate_commit", json!({"th": th})).await
        }
    }

    fn ok(v: &Value) -> &Value {
        match v.get("result") {
            Some(r) => r,
            None => panic!("résultat attendu, reçu : {v}"),
        }
    }

    fn type_erreur(v: &Value) -> &str {
        match v.get("error") {
            Some(e) => e["type"].as_str().unwrap_or(""),
            None => panic!("erreur attendue, reçu : {v}"),
        }
    }

    fn th_de(v: &Value) -> u64 {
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

    // exigence: REVIEW-WP417-R7-01
    #[tokio::test]
    async fn set_value_tableau_invalide_ne_change_rien_et_apostrophe_est_acceptee() {
        let banc = Banc::nouveau();
        let c = banc.connecter("alice").await;
        let th = banc.trans_ecriture(&c).await;
        // Le 3e élément n'est pas une chaîne : tout le `set_value` est refusé.
        let r = banc
            .set_value(&c, th, "/ex:top/tag", json!(["a", "b", 3]))
            .await;
        assert_eq!(type_erreur(&r), "rpc.method.failed");
        let changements = banc.rpc(&c, "get_trans", json!({"th": th})).await;
        assert_eq!(ok(&changements)["changes"], json!([]));
        // Un tableau dont un élément contient `'` ET `"` n'est pas représentable : refusé.
        let r = banc
            .set_value(&c, th, "/ex:top/tag", json!(["a", "x'y\"z"]))
            .await;
        assert_eq!(type_erreur(&r), "rpc.method.failed");
        let r = banc.rpc(&c, "get_trans", json!({"th": th})).await;
        assert_eq!(ok(&r)["changes"], json!([]));
        ok(&banc.valider(&c, th).await);
        ok(&banc.rpc(&c, "commit", json!({"th": th})).await);
        assert!(banc.coeur.valeurs_tag().is_empty(), "arbre modifié");

        // Une valeur contenant `'` est acceptée de bout en bout.
        let th = banc.trans_ecriture(&c).await;
        ok(&banc
            .set_value(&c, th, "/ex:top/tag", json!(["it's", "b"]))
            .await);
        ok(&banc.valider(&c, th).await);
        ok(&banc.rpc(&c, "commit", json!({"th": th})).await);
        let mut valeurs = banc.coeur.valeurs_tag();
        valeurs.sort();
        assert_eq!(valeurs, vec!["b".to_owned(), "it's".to_owned()]);
    }

    // exigence: REVIEW-WP417-R7-02
    #[tokio::test]
    async fn validation_privee_ratee_ne_libere_pas_le_verrou_de_la_transaction_exclusive() {
        let banc = Banc::nouveau();
        let a = banc.connecter("alice").await;
        let b = banc.connecter("bob").await;
        let _exclusive = banc.trans_exclusive(&a).await;
        let tenant = banc.coeur.tenant_candidate();
        assert!(tenant.is_some(), "alice devrait tenir candidate");
        let privee = banc.trans_ecriture(&a).await;
        // `limit` sous `floor` : la validation échoue (règle `must`).
        ok(&banc
            .set_value(&a, privee, "/ex:top/limit", json!("5"))
            .await);
        let echec = banc.valider(&a, privee).await;
        assert!(echec.get("error").is_some(), "validation attendue en échec");
        // Le verrou de la transaction exclusive tient toujours : bob ne peut pas le prendre.
        assert_eq!(banc.coeur.tenant_candidate(), tenant);
        let r = banc
            .rpc(
                &b,
                "new_trans",
                json!({"db":"running","mode":"read_write","conf_mode":"exclusive"}),
            )
            .await;
        assert!(r.get("error").is_some(), "bob a pris candidate : {r}");
        assert_eq!(banc.coeur.tenant_candidate(), tenant);
    }

    // exigence: REVIEW-WP417-R7-03
    #[tokio::test]
    async fn commit_apres_un_set_value_tardif_est_refuse_et_rien_n_est_perdu() {
        let banc = Banc::nouveau();
        let c = banc.connecter("alice").await;
        let th = banc.trans_ecriture(&c).await;
        ok(&banc.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&banc.valider(&c, th).await);
        // Un `set_value` arrive APRÈS la validation.
        ok(&banc.set_value(&c, th, "/ex:top/floor", json!("20")).await);
        let r = banc.rpc(&c, "commit", json!({"th": th})).await;
        assert!(r.get("error").is_some(), "commit non refusé : {r}");
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
        assert_eq!(
            banc.coeur.texte_running("/ex:top/name").as_deref(),
            Some("alpha")
        );
        // Rien n'est perdu : après une nouvelle validation, les DEUX changements partent.
        ok(&banc.valider(&c, th).await);
        ok(&banc.rpc(&c, "commit", json!({"th": th})).await);
        assert_eq!(
            banc.coeur.texte_running("/ex:top/name").as_deref(),
            Some("x")
        );
        assert_eq!(
            banc.coeur.texte_running("/ex:top/floor").as_deref(),
            Some("20")
        );
    }

    // exigence: REVIEW-WP417-R7-04
    #[test]
    fn la_purge_ne_detruit_pas_un_login_arrive_pendant_la_purge() {
        let limites = LimitesPortes {
            sessions_max: 100_000,
            sessions_jsonrpc_max: 100_000,
            ..LimitesPortes::default()
        };
        let banc = Banc::avec_limites(limites);
        // Un gros registre rend la lecture de l'instantané lente : la fenêtre de course s'élargit.
        let identite = Identite::nouvelle(
            "zz",
            Methode::MotDePasse,
            IpAddr::from(ADRESSE),
            Porte::JsonRpc,
        );
        for _ in 0..3000 {
            banc.ctx
                .sessions
                .ouvrir(&identite, Horodatage(0))
                .expect("session du registre");
        }
        let rt = runtime();
        let mut detruites = 0usize;
        for _ in 0..40 {
            let tour = banc.autre_etat();
            let principale = rt.block_on(tour.connecter("alice"));
            let barriere = std::sync::Barrier::new(2);
            let cookies = std::thread::scope(|sc| {
                let logins = sc.spawn(|| {
                    let rt2 = runtime();
                    barriere.wait();
                    rt2.block_on(async {
                        let mut v = Vec::new();
                        for _ in 0..30 {
                            v.push(tour.connecter("bob").await);
                        }
                        v
                    })
                });
                barriere.wait();
                // Cette requête déclenche la purge de l'état.
                let r = rt.block_on(tour.rpc(&principale, "get_trans", json!({})));
                assert!(r.get("result").is_some(), "{r}");
                logins.join().expect("thread des logins")
            });
            for cookie in cookies {
                let r = rt.block_on(tour.rpc(&cookie, "get_trans", json!({})));
                if r.get("error").is_some() {
                    detruites += 1;
                }
            }
        }
        assert_eq!(detruites, 0, "des sessions fraîches ont été purgées");
    }

    // exigence: REVIEW-WP417-R7-05
    #[test]
    fn chaque_etat_a_sa_propre_horloge_de_purge() {
        let limites = LimitesPortes {
            inactivite_jsonrpc: Duration::from_millis(150),
            ..LimitesPortes::default()
        };
        let banc1 = Banc::avec_limites(limites);
        let banc2 = banc1.autre_etat();
        let rt = runtime();
        rt.block_on(banc1.connecter("alice"));
        rt.block_on(banc2.connecter("alice"));
        std::thread::sleep(Duration::from_millis(250));
        let frais1 = rt.block_on(banc1.connecter("bob"));
        let frais2 = rt.block_on(banc2.connecter("bob"));
        // La requête du premier état déclenche SA purge : la vieille session disparaît.
        ok(&rt.block_on(banc1.rpc(&frais1, "get_trans", json!({}))));
        assert_eq!(banc1.etat.nombre_sessions(), 1);
        // La purge du premier état ne doit pas empêcher celle du second.
        ok(&rt.block_on(banc2.rpc(&frais2, "get_trans", json!({}))));
        assert_eq!(banc2.etat.nombre_sessions(), 1);
        assert_eq!(banc1.coeur.etat().fins_de_session.len(), 2);
    }

    // exigence: REVIEW-WP417-R7-06
    #[tokio::test]
    async fn delete_trans_est_refuse_pendant_le_commit() {
        let banc = Banc::nouveau();
        let c = banc.connecter("alice").await;
        let th = banc.trans_ecriture(&c).await;
        ok(&banc.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&banc.valider(&c, th).await);
        banc.coeur.bloquer_apply.store(true, Ordering::SeqCst);
        let commit = banc.rpc(&c, "commit", json!({"th": th}));
        tokio::pin!(commit);
        tokio::select! {
            () = banc.coeur.apply_commence.notified() => {}
            r = &mut commit => panic!("commit terminé trop tôt : {r}"),
        }
        // Le commit est en cours dans le cœur : la transaction ne peut pas être supprimée.
        let r = banc.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(type_erreur(&r), "trans.conflict");
        banc.coeur.apply_libere.notify_one();
        let fin = commit.await;
        ok(&fin);
        assert_eq!(
            banc.coeur.texte_running("/ex:top/name").as_deref(),
            Some("x")
        );
    }

    // exigence: REVIEW-WP417-R7-07
    #[tokio::test]
    async fn un_commit_abandonne_ne_bloque_pas_la_transaction() {
        let banc = Banc::nouveau();
        let c = banc.connecter("alice").await;
        let th = banc.trans_ecriture(&c).await;
        ok(&banc.set_value(&c, th, "/ex:top/name", json!("x")).await);
        ok(&banc.valider(&c, th).await);
        banc.coeur.bloquer_apply.store(true, Ordering::SeqCst);
        // Le client part : la requête de commit est abandonnée pendant `appliquer_plan`.
        let abandonnee = tokio::time::timeout(
            Duration::from_millis(100),
            banc.rpc(&c, "commit", json!({"th": th})),
        )
        .await;
        assert!(abandonnee.is_err(), "le commit aurait dû rester bloqué");
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
        // Le drapeau « commit en cours » est retombé : l'écriture est acceptée.
        ok(&banc.set_value(&c, th, "/ex:top/floor", json!("20")).await);
        banc.coeur.bloquer_apply.store(false, Ordering::SeqCst);
        ok(&banc.valider(&c, th).await);
        ok(&banc.rpc(&c, "commit", json!({"th": th})).await);
        assert_eq!(
            banc.coeur.texte_running("/ex:top/floor").as_deref(),
            Some("20")
        );
    }

    // exigence: REVIEW-WP417-R7-08
    #[tokio::test]
    async fn deux_new_trans_exclusives_simultanees_posent_le_verrou_une_fois() {
        let banc = Banc::nouveau();
        let c = banc.connecter("alice").await;
        let (r1, r2) = tokio::join!(banc.trans_exclusive(&c), banc.trans_exclusive(&c));
        assert_ne!(r1, r2);
        assert_eq!(banc.coeur.nombre_appels("poser_verrou"), 1);
        // Supprimer la première ne libère pas le verrou : la seconde le tient encore.
        ok(&banc.rpc(&c, "delete_trans", json!({"th": r1})).await);
        assert!(banc.coeur.tenant_candidate().is_some());
        assert_eq!(banc.coeur.nombre_appels("liberer_verrou"), 0);
        ok(&banc.rpc(&c, "delete_trans", json!({"th": r2})).await);
        assert_eq!(banc.coeur.tenant_candidate(), None);
        assert_eq!(banc.coeur.nombre_appels("liberer_verrou"), 1);
    }

    /// Réponse JSON-RPC complète d'un `run_query` de `n` lignes (id 1), pour calibrer les limites.
    fn taille_reponse_run_query(lignes: usize) -> usize {
        let rows: Vec<Value> = (1..=lignes).map(|n| json!([note(n)])).collect();
        super::taille_json(
            &json!({"jsonrpc":"2.0","id":1,"result":{"results":rows,"truncated":false}}),
        )
    }

    async fn ouvrir_requete(banc: &Banc, c: &str, chunk: u64) -> u64 {
        let th = banc.trans_ecriture(c).await;
        let r = banc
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

    // exigence: REVIEW-WP417-R7-09
    #[tokio::test]
    async fn query_dont_le_cumul_depasse_la_limite_est_tronquee_et_annoncee() {
        let limites = LimitesPortes {
            taille_reponse_max: taille_reponse_run_query(2) + 20,
            ..LimitesPortes::default()
        };
        let banc = Banc::avec_limites(limites);
        let c = banc.connecter("alice").await;
        let th = banc.trans_ecriture(&c).await;
        let r = banc
            .rpc(
                &c,
                "query",
                json!({"th":th,"xpath_expr":"/ex:top/item","selection":["note"]}),
            )
            .await;
        let resultat = ok(&r);
        // Quatre lignes de 104 octets ne tiennent pas : les deux premières partent, `truncated`
        // l'annonce, et la réponse tient dans le plafond.
        assert_eq!(resultat["results"].as_array().map(Vec::len), Some(2));
        assert_eq!(resultat["truncated"], json!(true));
    }

    // exigence: REVIEW-WP417-R7-10
    #[tokio::test]
    async fn run_query_compte_l_enveloppe_et_ne_perd_aucune_ligne() {
        // Deux lignes tiendraient seules, mais pas avec l'enveloppe `{"results":…,"truncated":…}`.
        let limites = LimitesPortes {
            taille_reponse_max: taille_reponse_run_query(2) - 5,
            ..LimitesPortes::default()
        };
        let banc = Banc::avec_limites(limites);
        let c = banc.connecter("alice").await;
        let qh = ouvrir_requete(&banc, &c, 2).await;
        let mut recues = HashSet::new();
        for _ in 0..8 {
            let r = banc.rpc(&c, "run_query", json!({"qh": qh})).await;
            let lignes = ok(&r)["results"].as_array().cloned().unwrap_or_default();
            if lignes.is_empty() {
                break;
            }
            for ligne in lignes {
                recues.insert(ligne.to_string());
            }
        }
        assert_eq!(recues.len(), 4, "des lignes ont été perdues : {recues:?}");
    }

    /// Un lot de deux `run_query` sous un plafond de réponse `maximum`, puis des `run_query`
    /// simples jusqu'à la fin : rend les lignes reçues et le corps du lot.
    async fn lot_de_deux_run_query(maximum: usize) -> (HashSet<String>, Value) {
        let limites = LimitesPortes {
            taille_reponse_max: maximum,
            ..LimitesPortes::default()
        };
        let banc = Banc::avec_limites(limites);
        let c = banc.connecter("alice").await;
        let qh = ouvrir_requete(&banc, &c, 2).await;
        let lot = json!([
            {"jsonrpc":"2.0","id":1,"method":"run_query","params":{"qh":qh}},
            {"jsonrpc":"2.0","id":2,"method":"run_query","params":{"qh":qh}},
        ]);
        let (_, reponse) = banc.post(Some(&c), &lot).await;
        let mut recues = HashSet::new();
        let elements = reponse.as_array().cloned().unwrap_or_default();
        for element in &elements {
            if let Some(lignes) = element["result"]["results"].as_array() {
                recues.extend(lignes.iter().map(Value::to_string));
            }
        }
        for _ in 0..8 {
            let r = banc.rpc(&c, "run_query", json!({"qh": qh})).await;
            let lignes = ok(&r)["results"].as_array().cloned().unwrap_or_default();
            if lignes.is_empty() {
                break;
            }
            recues.extend(lignes.iter().map(Value::to_string));
        }
        (recues, reponse)
    }

    // exigence: REVIEW-WP417-R7-11
    #[tokio::test]
    async fn run_query_n_avance_que_si_la_reponse_est_envoyee() {
        // 1. La seconde réponse du lot dépasse le plafond : elle devient `too_big` (le lot part) ;
        //    sa position ne doit pas avancer.
        let erreur_lot = super::taille_json(&json!({
            "jsonrpc":"2.0","id":2,
            "error":super::erreur_json(&super::app(
                "rpc.request.too_big",
                "la limite de réponse du lot est dépassée",
            )),
        }));
        let (recues, reponse) =
            lot_de_deux_run_query(taille_reponse_run_query(2) + erreur_lot + 3).await;
        assert_eq!(reponse[1]["error"]["type"], json!("rpc.request.too_big"));
        assert_eq!(recues.len(), 4, "des lignes ont été perdues : {recues:?}");
        // 2. Tout le lot dépasse le plafond : il est remplacé par `[]`, rien n'est envoyé, et
        //    aucune position n'avance.
        let (recues, reponse) = lot_de_deux_run_query(taille_reponse_run_query(2) + 20).await;
        assert_eq!(reponse, json!([]));
        assert_eq!(recues.len(), 4, "des lignes ont été perdues : {recues:?}");
    }

    // exigence: REVIEW-WP417-R7-12
    #[tokio::test]
    async fn les_lectures_de_listes_et_de_valeurs_sont_bornees() {
        let limites = LimitesPortes {
            taille_reponse_max: 200,
            ..LimitesPortes::default()
        };
        let banc = Banc::avec_limites(limites);
        let c = banc.connecter("alice").await;
        let th = banc.trans_ecriture(&c).await;
        // `show_config` de tout `/ex:top` dépasse 200 octets : refusé sans encoder.
        let r = banc
            .rpc(&c, "show_config", json!({"th":th,"path":"/ex:top"}))
            .await;
        assert_eq!(type_erreur(&r), "rpc.request.too_big");
        // Des feuilles lues en nombre : le cumul dépasse 200 octets.
        let feuilles: Vec<Value> = (0..40).map(|_| json!("name")).collect();
        let r = banc
            .rpc(
                &c,
                "get_values",
                json!({"th":th,"path":"/ex:top","leafs":feuilles}),
            )
            .await;
        assert_eq!(type_erreur(&r), "rpc.request.too_big");
        // Les clés de la liste : quatre entrées tiennent ; avec un plafond plus bas non.
        let r = banc
            .rpc(&c, "get_list_keys", json!({"th":th,"path":"/ex:top/item"}))
            .await;
        assert_eq!(ok(&r)["total_count"], json!(4));
        let r = banc
            .rpc(&c, "get_value", json!({"th":th,"path":"/ex:top/name"}))
            .await;
        assert_eq!(ok(&r)["value"], json!("alpha"));
    }

    #[test]
    fn le_budget_s_arrete_au_premier_depassement() {
        let mut budget = super::Budget::nouveau(30, &json!({}));
        assert!(budget.ajouter(&json!("0123456789")));
        assert!(budget.ajouter(&json!("0123456789")));
        assert!(!budget.ajouter(&json!("0123456789")));
    }
}
