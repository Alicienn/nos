//! Détection des écarts entre la copie gardée et l'équipement (contrat WP105, J1).
//!
//! Équivalent de `check-sync` (en phase ou non, `NSO-DEVICE-CHECKSYNC-03`) et de `compare-config`
//! (le détail de chaque différence, `NSO-DEVICE-COMPARE-01`, `NSO-DEVICE-COMPARE-02`) : les deux
//! utilisent la **même fonction** ([`verify_drifts`]) ; l'appelant (la CLI) choisit l'affichage.
//! J1 relit toute la config de l'équipement ; la lecture incrémentale (empreintes, compteurs de
//! changement) est réservée à J2 et J8.
//!
//! ## États
//!
//! | [`SyncState`] | Sens | Équivalent NSO |
//! |---|---|---|
//! | `InPhase` | la différence est vide | `in-sync` |
//! | `Drift` | la différence n'est pas vide | `out-of-sync` |
//! | `NeverSynced` | aucune copie gardée : l'équipement est déclaré mais aucun `sync-from` n'a réussi (`NSO-DEVICE-CHECKSYNC-04`) | `unknown` |
//!
//! `error` de NSO est une [`DeviceError`] (équipement injoignable, réponse illisible…) : on ne
//! rend **jamais** `InPhase` quand l'équipement n'a pas répondu. `locked` et `unsupported` n'existent
//! pas en J1. `NeverSynced` est un **état** (`Ok`), pas une erreur ; la différence est alors vide
//! (pas un « écart complet ») et l'équipement n'est pas contacté.
//!
//! ## Valeurs par défaut (`NSO-DEVICE-DEFAUTS-02` à `NSO-DEVICE-DEFAUTS-04`)
//!
//! Avant de comparer, [`compare`] ramène les deux côtés à la même forme selon le mode effectif
//! (`EffectiveSettings::defaults_mode`, qui vient du profil ou du `with-defaults` de l'équipement) :
//!
//! | Mode | Normalisation | Raison |
//! |---|---|---|
//! | `Reduce` (`trim`) | `reduced_form` des deux côtés | une feuille égale à son défaut compte comme absente (`RFC6243-2.2-MUST-1`, `RFC6243-2.2.1-MUST-1`, `RFC6243-3.2-MUST-1`) |
//! | `ReportAll` (`report-all`) | `reduced_form` des deux côtés | le défaut affiché par l'équipement est accepté (`RFC6243-2.1.1-MUST-1`, `RFC6243-3.1-MUST-1`) |
//! | `ReportAllBrands` (`report-all-tagged`) | `reduced_form` des deux côtés | idem |
//! | `Explicit` (`explicit`) | `explicit_form` des deux côtés | la présence compte (`RFC6243-2.3-MUST-1`, `RFC6243-2.3.1-MUST-1`) |
//!
//! `reduced_form` ou `explicit_form` est **toujours** appelée avant `diff` (rappel du contrat
//! `nos-data` : `diff` compte les nœuds marqués comme des nœuds ordinaires). Les listes
//! `ordered-by system` sont triées par `nos-data` (leur ordre ne compte pas, `RFC7950-7.7.7.1-SHOULD-1`) ;
//! l'ordre d'une liste `ordered-by user` compte et donne un changement `Moved`
//! (`RFC7950-7.8.5-MUST-1`).
//!
//! ## Sens et ordre
//!
//! La différence va de la **copie gardée vers l'équipement** : `Created` = présent sur l'équipement
//! seulement (ligne `+`), `Deleted` = présent dans la copie seulement (ligne `-`), `ModifiedValue`
//! (`-` ancienne valeur de la copie puis `+` valeur de l'équipement), `Moved` (ordre différent).
//! Le sens est celui de `compare-config` : une ligne `+` existe sur l'équipement et manque dans
//! l'outil (`NSO-DEVICE-COMPARE-02`). Un seul changement par chemin (granularité de `nos-data`).
//!
//! ## Performance (`BRIEF-PERF-1`)
//!
//! `compare` est la fonction mesurée par `benches/drifts.rs` (WP122). Pour `n` nœuds côté copie et
//! `m` côté équipement : deux normalisations en `O(n + m)` (une copie de chaque arbre) puis `diff` en
//! `O(n log n)` (liste `ordered-by user` : voir `nos-data`). Mémoire de pointe : les deux arbres
//! normalisés en plus des deux d'origine. **Raccourci permis** (WP122, sortie identique) : dans
//! les modes autres qu'`Explicit`, si `kept == read_data` (égalité sémantique de `nos-data`, `O(n)` sans
//! allocation ; elle ignore les marques et la normalisation ne dépend pas d'elles), la différence est
//! vide sans normaliser. Il est **interdit** en mode `Explicit`, où une marque change le résultat.
//!
//! ```no_run
//! use nos_devices::drifts::{verify_drifts, SyncState};
//!
//! # async fn exemple<C: nos_connect::netconf_client::Connector>(
//! #     connector: &C, eq: nos_devices::inventory::Device,
//! #     schema: std::sync::Arc<nos_yang::context::YangContext>, store: nos_store::engine::Store,
//! # ) -> Result<(), nos_devices::errors::DeviceError> {
//! let report = verify_drifts(connector, &eq, None, &schema, &store).await?;
//! if report.state == SyncState::Drift {
//!     print!("{}", report.text());
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_connect::netconf_client::{Connector, DeviceSession};
use nos_connect::profile::EffectiveSettings;
use nos_data::tree::{DataTree, Position, Subtree, NodeView};
use nos_data::path::{DataPath, Predicate};
use nos_data::defaults::{DefaultMode, explicit_form, reduced_form};
use nos_data::diff::{Change, Difference, ChangeKind, diff};
use nos_data::errors::DataError;
use nos_data::value::DataValue;
use nos_store::engine::{ConfigStored, DeviceId, Store, CommitNumber};
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;

use crate::errors::DeviceError;
use crate::inventory::{Device, Inventory};
use crate::sync::read_device_config;

/// État de synchronisation d'un équipement (voir le tableau du module).
///
/// ```
/// use nos_devices::drifts::SyncState;
///
/// assert_eq!(SyncState::InPhase.nso_label(), "in-sync");
/// assert_eq!(SyncState::Drift.nso_label(), "out-of-sync");
/// assert_eq!(SyncState::NeverSynced.nso_label(), "unknown");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SyncState {
    /// La copie gardée et l'équipement sont égaux après normalisation.
    InPhase,
    /// Au moins une différence.
    Drift,
    /// Aucune copie gardée.
    NeverSynced,
}

impl SyncState {
    /// Valeur de `check-sync` de NSO (`NSO-DEVICE-CHECKSYNC-03`) : `in-sync`, `out-of-sync`,
    /// `unknown`.
    ///
    /// ```
    /// assert_eq!(nos_devices::drifts::SyncState::Drift.nso_label(), "out-of-sync");
    /// ```
    pub fn nso_label(&self) -> &'static str {
        match self {
            SyncState::InPhase => "in-sync",
            SyncState::Drift => "out-of-sync",
            SyncState::NeverSynced => "unknown",
        }
    }
}

/// Résultat de [`verify_drifts`].
///
/// Invariants : `state == InPhase` si et seulement si `difference.is_empty()` et une copie existe ;
/// `NeverSynced` implique `difference` vide et `version_reference == None`.
///
/// ```no_run
/// # fn exemple(report: nos_devices::drifts::DriftReport) {
/// for c in report.sorted_changes() {
///     println!("{}", c.path);
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct DriftReport {
    /// En phase, écart ou jamais synchronisé.
    pub state: SyncState,
    /// De la copie gardée vers l'équipement, après normalisation des défauts (ordre de `diff`).
    pub difference: Difference,
    /// Version de la copie gardée qui a servi de référence (`ConfigStored::version`), lue avant la
    /// lecture de l'équipement ; `None` si jamais synchronisé.
    pub version_reference: Option<CommitNumber>,
}

impl DriftReport {
    /// `true` si `state == InPhase`.
    ///
    /// ```no_run
    /// # fn exemple(report: nos_devices::drifts::DriftReport) {
    /// assert!(report.in_phase() == report.difference.is_empty());
    /// # }
    /// ```
    pub fn in_phase(&self) -> bool {
        self.state == SyncState::InPhase
    }

    /// Les changements triés par chemin (`DataPath::cmp`, ordre stable : deux exécutions sur les
    /// mêmes entrées donnent la même liste). Chaque chemin n'apparaît qu'une fois.
    ///
    /// ```no_run
    /// # fn exemple(report: &nos_devices::drifts::DriftReport) {
    /// let sorted_entries = report.sorted_changes();
    /// assert!(sorted_entries.windows(2).all(|w| w[0].path < w[1].path));
    /// # }
    /// ```
    pub fn sorted_changes(&self) -> Vec<&Change> {
        let mut list: Vec<&Change> = self.difference.changes().iter().collect();
        list.sort_by(|a, b| a.path.cmp(&b.path));
        list
    }

    /// Texte à la façon de `compare-config` : **vide** quand il n'y a aucune différence
    /// (`NSO-DEVICE-COMPARE-01`). Sinon, pour chaque changement dans l'ordre de
    /// [`sorted_changes`](RapportEcarts::changements_tries), des lignes terminées par `\n` :
    ///
    /// - `ModifiedValue` : `- <path> = <former>` puis `+ <path> = <new_value>` (valeurs en
    ///   forme canonique, `DataValue::canonical_form`) ;
    /// - `Created` : une ligne `+ <path> = <value>` par feuille et par entrée de liste de feuilles
    ///   du sous-arbre créé, dans l'ordre de l'arbre ; un nœud sans feuille (conteneur à
    ///   `presence`) : `+ <path>` ;
    /// - `Deleted` : même règle avec `-` ;
    /// - `Moved` : `> <path> : <prior> -> <after>` où la position s'écrit `first`, `last`,
    ///   `prior <entrée>` ou `after <entrée>` (`<entrée>` : le prédicat comme dans un chemin, par
    ///   exemple `[id='3']`).
    ///
    /// `+` : présent sur l'équipement seulement ; `-` : présent dans la copie gardée seulement
    /// (`NSO-DEVICE-COMPARE-02`). Un chemin s'écrit comme `DataPath::to_string`. Aucun en-tête,
    /// aucune couleur.
    ///
    /// ```no_run
    /// # fn exemple(report: &nos_devices::drifts::DriftReport) {
    /// // Exemple de output purpose item description modifiée :
    /// // - /example-conf:conf/description = former
    /// // + /example-conf:conf/description = new_value
    /// print!("{}", report.text());
    /// # }
    /// ```
    pub fn text(&self) -> String {
        if self.difference.is_empty() {
            return String::new();
        }
        let mut res = String::new();
        for c in self.sorted_changes() {
            match &c.kind {
                ChangeKind::ModifiedValue { prior, after } => {
                    let cur_path = c.path.to_string();
                    let v_before = prior.canonical_form();
                    let v_after = after.canonical_form();
                    res.push_str("- ");
                    res.push_str(&cur_path);
                    res.push_str(" = ");
                    res.push_str(&v_before);
                    res.push('\n');
                    res.push_str("+ ");
                    res.push_str(&cur_path);
                    res.push_str(" = ");
                    res.push_str(&v_after);
                    res.push('\n');
                }
                ChangeKind::Created { content, .. } => {
                    write_sub_tree(&mut res, "+", &c.path, content);
                }
                ChangeKind::Deleted { old, .. } => {
                    write_sub_tree(&mut res, "-", &c.path, old);
                }
                ChangeKind::Moved { prior, after } => {
                    let cur_path = c.path.to_string();
                    let pos_before = format_position(prior);
                    let pos_after = format_position(after);
                    res.push_str("> ");
                    res.push_str(&cur_path);
                    res.push_str(" : ");
                    res.push_str(&pos_before);
                    res.push_str(" -> ");
                    res.push_str(&pos_after);
                    res.push('\n');
                }
            }
        }
        res
    }
}

/// Écrit la valeur d'un prédicat selon la syntaxe XPath RFC/YANG.
fn format_literal(output: &mut String, val: &str) {
    if val.contains('\'') {
        output.push('"');
        for c in val.chars() {
            if c == '\\' || c == '"' {
                output.push('\\');
            }
            output.push(c);
        }
        output.push('"');
    } else {
        output.push('\'');
        output.push_str(val);
        output.push('\'');
    }
}

/// Produit le prédicat au format texte comme dans un chemin (`[k='v']` ou `[.='v']`).
fn format_predicate(pred: &Predicate) -> String {
    let mut s = String::new();
    match pred {
        Predicate::NoneValue => {}
        Predicate::DataValue(v) => {
            s.push_str("[.=");
            format_literal(&mut s, v);
            s.push(']');
        }
        Predicate::Keys(keys) => {
            for (name, val) in keys {
                s.push('[');
                s.push_str(name);
                s.push('=');
                format_literal(&mut s, val);
                s.push(']');
            }
        }
    }
    s
}

/// Formate une position de liste ordonnée par l'utilisateur pour l'affichage de diff.
fn format_position(pos: &Position) -> String {
    match pos {
        Position::First => "premier".to_owned(),
        Position::Last => "dernier".to_owned(),
        Position::Before(pred) => format!("avant {}", format_predicate(pred)),
        Position::After(pred) => format!("apres {}", format_predicate(pred)),
    }
}

/// Parcourt récursivement un sous-arbre dans l'ordre de l'arbre pour en extraire toutes les feuilles.
fn collect_leaves_sub_tree<'a>(
    view: NodeView<'a>,
    leaves: &mut Vec<(DataPath, &'a DataValue)>,
) {
    match view.schema().kind() {
        NodeKind::Leaf | NodeKind::LeavesList => {
            if let Some(val) = view.value() {
                leaves.push((view.path(), val));
            }
        }
        _ => {
            for child in view.children() {
                collect_leaves_sub_tree(child, leaves);
            }
        }
    }
}

/// Émet les lignes texte correspondant à un sous-arbre créé ou supprimé.
fn write_sub_tree(
    output: &mut String,
    signed: &str,
    root_path: &DataPath,
    sub_tree: &Subtree,
) {
    let mut leaves = Vec::new();
    collect_leaves_sub_tree(sub_tree.view(), &mut leaves);
    if leaves.is_empty() {
        output.push_str(signed);
        output.push(' ');
        output.push_str(&root_path.to_string());
        output.push('\n');
    } else {
        for (path, value) in leaves {
            let val = value.canonical_form();
            output.push_str(signed);
            output.push(' ');
            output.push_str(&path.to_string());
            output.push_str(" = ");
            output.push_str(&val);
            output.push('\n');
        }
    }
}

/// Compare la copie gardée et la config lue de l'équipement : **fonction pure** (aucune
/// entrée-sortie, aucun état). Normalise selon `mode` (tableau du module) puis calcule
/// `diff(kept, read_data)` : de la copie vers l'équipement. Complexité et raccourci permis : voir
/// « Performance » dans la documentation du module.
///
/// # Erreurs
///
/// `DataError::SchemaDifferent { expected: fingerprint de kept, found: fingerprint de read_data }`
/// si les deux arbres n'ont pas la même empreinte de schéma (vérifiée avant tout travail). La fonction
/// ne connaît pas l'équipement : elle rend l'erreur de `nos-data` telle quelle ; `verify_drifts` la
/// range dans [`DeviceError::Data`].
///
/// ```no_run
/// # use nos_data::{tree::DataTree, defaults::DefaultMode};
/// # fn exemple(kept: &DataTree, read_data: &DataTree) -> Result<(), nos_data::errors::DataError> {
/// let d = nos_devices::drifts::compare(kept, read_data, DefaultMode::Reduce)?;
/// println!("{}", d.is_empty());
/// # Ok(()) }
/// ```
pub fn compare(
    kept: &DataTree,
    read_data: &DataTree,
    mode: DefaultMode,
) -> Result<Difference, DataError> {
    if kept.fingerprint_schema() != read_data.fingerprint_schema() {
        return Err(DataError::SchemaDifferent {
            expected: kept.fingerprint_schema(),
            found: read_data.fingerprint_schema(),
        });
    }

    if mode != DefaultMode::Explicit && kept == read_data {
        return Ok(Difference::empty(Arc::clone(kept.schema())));
    }

    let (norm_gardee, norm_lue) = match mode {
        DefaultMode::Explicit => (explicit_form(kept), explicit_form(read_data)),
        DefaultMode::Reduce | DefaultMode::ReportAll | DefaultMode::ReportAllBrands => {
            (reduced_form(kept), reduced_form(read_data))
        }
    };

    diff(&norm_gardee, &norm_lue)
}

/// Vérifie l'écart sur une session déjà ouverte. **Ne modifie rien** : ni la copie, ni l'historique
/// (le magasin n'est lu que par un instantané). Séquence :
///
/// 1. fiche absente → [`DeviceError::UnknownDevice`] (aucune connexion utilisée) ;
/// 2. copie absente → `Ok(DriftReport { state: NeverSynced, difference: empty, version_reference: None })`,
///    sans lire l'équipement ;
/// 3. réglages : ceux de la session (`session.settings()`) priment ; `settings` sert si la session
///    n'en a pas (`warn` sans contenu s'ils diffèrent) ; aucun des deux : [`DeviceError::IncompatibleProfile`] ;
/// 4. [`crate::sync::read_device_config`] (racines du profil seulement :
///    un changement hors de ces racines n'est pas un écart) ;
/// 5. [`compare`] avec `settings.defaults_mode` ; `InPhase` si la différence est vide, sinon `Drift`.
///
/// La copie est lue (étapes 1 et 2, un seul instantané) **avant** la lecture de l'équipement ; la
/// version lue est `version_reference`. Une synchronisation concurrente entre les deux n'est pas
/// détectée en J1.
///
/// # Erreurs
///
/// Celles de `read_device_config` ; [`DeviceError::Storage`] (dont `SchemaIncompatible`) ;
/// [`DeviceError::Data`] (`SchemaDifferent`). Jamais `InPhase` en cas d'erreur.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::DeviceSession;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::Store;
/// # use nos_yang::context::YangContext;
/// # async fn exemple<S: DeviceSession>(session: &mut S, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::drifts::verify_drifts_on_session(session, &eq, None, &schema, &store).await?;
/// println!("{}", report.state.nso_label());
/// # Ok(()) }
/// ```
/// Charge la copie de référence de l'équipement dans un unique instantané de lecture du magasin.
///
/// Renvoie `Ok(None)` si l'équipement est dans l'inventaire mais n'a jamais été synchronisé.
/// Renvoie `Err(DeviceError::UnknownDevice)` si la fiche est absente.
fn load_reference_copy(
    store: &Store,
    id: &DeviceId,
    schema: &Arc<YangContext>,
) -> Result<Option<ConfigStored>, DeviceError> {
    let view = store.reading().map_err(|e| DeviceError::Storage {
        device: id.clone(),
        source: e,
    })?;
    let record = view.read_record(id).map_err(|e| DeviceError::Storage {
        device: id.clone(),
        source: e,
    })?;
    if record.is_none() {
        return Err(DeviceError::UnknownDevice { id: id.clone() });
    }
    view.read_config(id, schema)
        .map_err(|e| DeviceError::Storage {
            device: id.clone(),
            source: e,
        })
}

/// Exécute la détection d'écarts à partir d'une copie gardée déjà lue dans l'instantané initial.
async fn verify_drifts_with_copy<S: DeviceSession>(
    session: &mut S,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    copy: ConfigStored,
) -> Result<DriftReport, DeviceError> {
    // 3. Détermination des réglages effectifs
    let session_settings = session.settings().cloned();
    let effectives = match (&session_settings, settings) {
        (Some(s), Some(arg)) => {
            if s != arg {
                tracing::warn!(
                    device = %eq.id,
                    "les réglages effectifs de la session diffèrent de l'argument"
                );
            }
            s.clone()
        }
        (Some(s), None) => s.clone(),
        (None, Some(arg)) => (*arg).clone(),
        (None, None) => {
            return Err(DeviceError::IncompatibleProfile {
                device: eq.id.clone(),
                reason: "aucun réglage disponible pour cet équipement".to_owned(),
            });
        }
    };

    // 4. Lecture de la config de l'équipement
    let tree_read = read_device_config(&eq.id, session, &effectives, schema).await?;

    // 5. Comparaison des configurations
    let difference = compare(&copy.tree, &tree_read, effectives.defaults_mode).map_err(|e| {
        DeviceError::Data {
            device: eq.id.clone(),
            source: e,
        }
    })?;

    let state = if difference.is_empty() {
        SyncState::InPhase
    } else {
        SyncState::Drift
    };

    Ok(DriftReport {
        state,
        difference,
        version_reference: Some(copy.version),
    })
}

/// Vérifie l'écart sur une session déjà ouverte. **Ne modifie rien** : ni la copie, ni l'historique
/// (le magasin n'est lu que par un instantané). Séquence :
///
/// 1. fiche absente → [`DeviceError::UnknownDevice`] (aucune connexion utilisée) ;
/// 2. copie absente → `Ok(DriftReport { state: NeverSynced, difference: empty, version_reference: None })`,
///    sans lire l'équipement ;
/// 3. réglages : ceux de la session (`session.settings()`) priment ; `settings` sert si la session
///    n'en a pas (`warn` sans contenu s'ils diffèrent) ; aucun des deux : [`DeviceError::IncompatibleProfile`] ;
/// 4. [`crate::sync::read_device_config`] (racines du profil seulement :
///    un changement hors de ces racines n'est pas un écart) ;
/// 5. [`compare`] avec `settings.defaults_mode` ; `InPhase` si la différence est vide, sinon `Drift`.
///
/// La copie est lue (étapes 1 et 2, un seul instantané) **avant** la lecture de l'équipement ; la
/// version lue est `version_reference`. Une synchronisation concurrente entre les deux n'est pas
/// détectée en J1.
///
/// # Erreurs
///
/// Celles de `read_device_config` ; [`DeviceError::Storage`] (dont `SchemaIncompatible`) ;
/// [`DeviceError::Data`] (`SchemaDifferent`). Jamais `InPhase` en cas d'erreur.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::DeviceSession;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::Store;
/// # use nos_yang::context::YangContext;
/// # async fn exemple<S: DeviceSession>(session: &mut S, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::drifts::verify_drifts_on_session(session, &eq, None, &schema, &store).await?;
/// println!("{}", report.state.nso_label());
/// # Ok(()) }
/// ```
pub async fn verify_drifts_on_session<S: DeviceSession>(
    session: &mut S,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
) -> Result<DriftReport, DeviceError> {
    let copy = match load_reference_copy(store, &eq.id, schema)? {
        Some(c) => c,
        None => {
            return Ok(DriftReport {
                state: SyncState::NeverSynced,
                difference: Difference::empty(Arc::clone(schema)),
                version_reference: None,
            });
        }
    };

    verify_drifts_with_copy(session, eq, settings, schema, copy).await
}

/// Vérifie l'écart d'un équipement (`check-sync` et `compare-config`, `NSO-DEVICE-CHECKSYNC-06` :
/// l'équipement est désigné par son nom). Mêmes étapes que
/// [`verify_drifts_on_session`], avec ouverture de la connexion **après** les étapes 1 et 2
/// (pas de connexion pour `UnknownDevice` ni `NeverSynced`) puis fermeture de la session
/// (une erreur de fermeture est journalisée en `warn`, jamais rendue).
///
/// # Erreurs
///
/// Celles de `verify_drifts_on_session`, plus [`DeviceError::AbsentCredentials`] et
/// [`DeviceError::Connection`] (équipement injoignable : erreur typée qui nomme l'équipement).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::Connector;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::Store;
/// # use nos_yang::context::YangContext;
/// # async fn exemple<C: Connector>(connector: &C, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::drifts::verify_drifts(connector, &eq, None, &schema, &store).await?;
/// println!("{}", report.in_phase());
/// # Ok(()) }
/// ```
pub async fn verify_drifts<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
) -> Result<DriftReport, DeviceError> {
    // 1 et 2. Fiche et copie lues dans un seul instantané avant la connexion
    let copy = match load_reference_copy(store, &eq.id, schema)? {
        Some(c) => c,
        None => {
            return Ok(DriftReport {
                state: SyncState::NeverSynced,
                difference: Difference::empty(Arc::clone(schema)),
                version_reference: None,
            });
        }
    };

    let target = Inventory::ssh_target(eq)?;
    let mut session = connector
        .open(&target, None)
        .await
        .map_err(|e| DeviceError::from_connection(eq.id.clone(), e))?;

    let outcome = verify_drifts_with_copy(&mut session, eq, settings, schema, copy).await;

    if let Err(e) = session.close().await {
        tracing::warn!(
            device = %eq.id,
            error = %e,
            "échec de la fermeture de la session après vérification d'écarts"
        );
    }

    outcome
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{
        Capabilities, Connector, Filter, OptionsEdition, DeviceSession,
    };
    use nos_connect::netconf_transport::SshTarget;
    use nos_connect::profile::EffectiveSettings;
    use nos_data::tree::{DataTree, IdDatastore, Position};
    use nos_data::path::{DataPath, Predicate};
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::diff;
    use nos_data::merge::{DefaultOperation, Deletion};
    use nos_data::value::DataValue;
    use nos_store::engine::{Timestamp, Store, CommitNumber};
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

    use super::*;
    use crate::errors::DeviceError;
    use crate::inventory::{Device, Inventory, CredentialsSource};

    const YANG_TEST: &str = r#"module test-ecarts {
  yang-version 1.1;
  namespace "urn:test:ecarts";
  prefix te;

  container params {
    leaf mtu { type uint16; default 1500; }
    leaf nom { type string; }
  }

  container conteneur-presence {
    presence "activé";
    leaf niveau { type uint8; }
  }

  list interface {
    key "nom";
    leaf nom { type string; }
    leaf debit { type uint32; default 1000; }
  }

  list regle {
    key "seq";
    ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }

  choice type-ip {
    default ipv4;
    case ipv4 {
      leaf adresse-v4 { type string; default "0.0.0.0"; }
    }
    case ipv6 {
      leaf adresse-v6 { type string; }
    }
  }
}
"#;

    fn context() -> Arc<YangContext> {
        let builder = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .expect("syntaxe YANG valide");
        Arc::new(builder.compile().expect("compilation"))
    }

    struct SessionMock {
        config_response: Vec<u8>,
        settings: Option<EffectiveSettings>,
        capabilities: Capabilities,
        closing_ok: bool,
    }

    impl SessionMock {
        fn new(config_response: Vec<u8>) -> Self {
            Self {
                config_response,
                settings: None,
                capabilities: Capabilities::default(),
                closing_ok: true,
            }
        }
    }

    impl DeviceSession for SessionMock {
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }

        fn is_usable(&self) -> bool {
            true
        }

        fn settings(&self) -> Option<&EffectiveSettings> {
            self.settings.as_ref()
        }

        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Ok(self.config_response.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn obtain_schema(
            &mut self,
            _module: &str,
            _revision: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _content: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn acquire_lock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn unlock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn close(self) -> Result<(), ConnectionError> {
            if self.closing_ok {
                Ok(())
            } else {
                Err(ConnectionError::ClosedSession)
            }
        }
    }

    struct MockConnector {
        session: std::sync::Mutex<Option<SessionMock>>,
        open_error: bool,
    }

    impl Connector for MockConnector {
        type Session = SessionMock;

        async fn open(
            &self,
            _target: &SshTarget,
            _cancellations: Option<Arc<dyn nos_connect::netconf_client::ExchangeObserver>>,
        ) -> Result<Self::Session, ConnectionError> {
            if self.open_error {
                return Err(ConnectionError::Network {
                    host: "127.0.0.1:830".to_owned(),
                    message: "refus".to_owned(),
                });
            }
            self.session
                .lock()
                .unwrap()
                .take()
                .ok_or_else(|| ConnectionError::Network {
                    host: "127.0.0.1:830".to_owned(),
                    message: "session absente".to_owned(),
                })
        }
    }

    fn test_settings() -> EffectiveSettings {
        EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: vec!["<params xmlns=\"urn:test:ecarts\"/>".to_owned()],
        }
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalization_default_container_without_presence() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let child_name = DataPath::parse("/test-ecarts:params/nom").expect("chemin");
        a.define_leaf(&child_name, DataValue::Chain("routeur".to_owned()))
            .expect("définition");
        let child_mtu = DataPath::parse("/test-ecarts:params/mtu").expect("chemin");
        a.define_leaf(&child_mtu, DataValue::Uint16(1500))
            .expect("définition");

        let mut b = DataTree::new(Arc::clone(&ctx));
        b.define_leaf(&child_name, DataValue::Chain("routeur".to_owned()))
            .expect("définition");

        // En mode Reduire : la feuille à sa valeur par défaut compte comme absente
        let diff_reduce = compare(&a, &b, DefaultMode::Reduce).expect("comparer");
        assert!(diff_reduce.is_empty());

        // En mode Explicite : la présence compte
        let diff_explicit = compare(&a, &b, DefaultMode::Explicit).expect("comparer");
        assert_eq!(diff_explicit.changes().len(), 1);
        assert_eq!(diff_explicit.changes()[0].path, child_mtu);
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalization_default_list_entry() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let child_throughput =
            DataPath::parse("/test-ecarts:interface[nom='eth0']/debit").expect("chemin");
        a.define_leaf(&child_throughput, DataValue::Uint32(1000))
            .expect("définition");

        let mut b = DataTree::new(Arc::clone(&ctx));
        let child_name =
            DataPath::parse("/test-ecarts:interface[nom='eth0']/nom").expect("chemin");
        b.define_leaf(&child_name, DataValue::Chain("eth0".to_owned()))
            .expect("définition");

        // En mode Reduire : debit = 1000 est retiré, seule la clé subsiste des deux côtés -> en phase
        let diff_reduce = compare(&a, &b, DefaultMode::Reduce).expect("comparer");
        assert!(diff_reduce.is_empty());

        // En mode Explicite : debit = 1000 est présent dans a, absent de b -> écart
        let diff_explicit = compare(&a, &b, DefaultMode::Explicit).expect("comparer");
        assert_eq!(diff_explicit.changes().len(), 1);
        assert_eq!(diff_explicit.changes()[0].path, child_throughput);
    }

    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.3-MUST-1
    #[test]
    fn normalization_default_choice_default_case() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let child_v4 = DataPath::parse("/test-ecarts:adresse-v4").expect("chemin");
        a.define_leaf(&child_v4, DataValue::Chain("0.0.0.0".to_owned()))
            .expect("définition");

        let b = DataTree::new(Arc::clone(&ctx));

        // En mode Reduire : la feuille du cas par défaut égale à son défaut est retirée
        let diff_reduce = compare(&a, &b, DefaultMode::Reduce).expect("comparer");
        assert!(diff_reduce.is_empty());

        // En mode Explicite : présent dans a, absent de b
        let diff_explicit = compare(&a, &b, DefaultMode::Explicit).expect("comparer");
        assert_eq!(diff_explicit.changes().len(), 1);
        assert_eq!(diff_explicit.changes()[0].path, child_v4);
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_readable_paths_with_keys() {
        let ctx = context();
        let mut a = DataTree::new(Arc::clone(&ctx));
        let mut b = DataTree::new(Arc::clone(&ctx));

        let child_name = DataPath::parse("/test-ecarts:params/nom").expect("chemin");
        a.define_leaf(&child_name, DataValue::Chain("ancien".to_owned()))
            .expect("définition");
        b.define_leaf(&child_name, DataValue::Chain("nouveau".to_owned()))
            .expect("définition");

        let d = diff(&a, &b).expect("diff");
        let report = DriftReport {
            state: SyncState::Drift,
            difference: d,
            version_reference: Some(CommitNumber(1)),
        };

        assert_eq!(
            report.text(),
            "- /test-ecarts:params/nom = ancien\n+ /test-ecarts:params/nom = nouveau\n"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_subtree_created_and_deleted() {
        let ctx = context();
        let a = DataTree::new(Arc::clone(&ctx));
        let mut b = DataTree::new(Arc::clone(&ctx));

        let child_throughput =
            DataPath::parse("/test-ecarts:interface[nom='eth0']/debit").expect("chemin");
        b.define_leaf(&child_throughput, DataValue::Uint32(500))
            .expect("définition");

        let drift_created = diff(&a, &b).expect("diff");
        let report_created = DriftReport {
            state: SyncState::Drift,
            difference: drift_created,
            version_reference: None,
        };
        assert_eq!(
            report_created.text(),
            "+ /test-ecarts:interface[nom='eth0']/nom = eth0\n+ /test-ecarts:interface[nom='eth0']/debit = 500\n"
        );

        let drift_deleted = diff(&b, &a).expect("diff");
        let report_deleted = DriftReport {
            state: SyncState::Drift,
            difference: drift_deleted,
            version_reference: None,
        };
        assert_eq!(
            report_deleted.text(),
            "- /test-ecarts:interface[nom='eth0']/nom = eth0\n- /test-ecarts:interface[nom='eth0']/debit = 500\n"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_container_presence_empty() {
        let ctx = context();
        let a = DataTree::new(Arc::clone(&ctx));
        let mut b = DataTree::new(Arc::clone(&ctx));

        let child_content = DataPath::parse("/test-ecarts:conteneur-presence").expect("chemin");
        b.create(&child_content).expect("presence");

        let d = diff(&a, &b).expect("diff");
        let report = DriftReport {
            state: SyncState::Drift,
            difference: d,
            version_reference: None,
        };
        assert_eq!(report.text(), "+ /test-ecarts:conteneur-presence\n");
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn format_text_move_position() {
        let pos1 = Position::First;
        let pos2 = Position::Last;
        let pos3 = Position::Before(Predicate::Keys(vec![("id".to_owned(), "1".to_owned())]));
        let pos4 = Position::After(Predicate::DataValue("val".to_owned()));
        let pos5 = Position::Before(Predicate::Keys(vec![("k".to_owned(), "a'b".to_owned())]));

        assert_eq!(format_position(&pos1), "premier");
        assert_eq!(format_position(&pos2), "dernier");
        assert_eq!(format_position(&pos3), "avant [id='1']");
        assert_eq!(format_position(&pos4), "apres [.='val']");
        assert_eq!(format_position(&pos5), "avant [k=\"a'b\"]");
    }

    // Test unitaire interne : contrat nos-data de comparaison entre schémas identiques uniquement.
    // exigence: BRIEF-TEST-1
    #[test]
    fn compare_schemas_different() {
        let ctx1 = context();
        let yang2 = r#"module test-autre { yang-version 1.1; namespace "urn:autre"; prefix ta; container c { leaf x { type string; } } }"#;
        let constructeur2 = ContextBuilder::new()
            .add_module_text(yang2, FormatSource::Yang)
            .expect("syntaxe");
        let ctx2 = Arc::new(constructeur2.compile().expect("compilation"));

        let a = DataTree::new(ctx1);
        let b = DataTree::new(ctx2);

        let res = compare(&a, &b, DefaultMode::Reduce);
        assert!(matches!(res, Err(DataError::SchemaDifferent { .. })));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-06
    #[tokio::test]
    async fn verify_drifts_on_unknown_session() {
        let store = Store::in_memory().expect("magasin");
        let ctx = context();
        let mut session = SessionMock::new(Vec::new());
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        let res = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store).await;
        assert!(matches!(
            res,
            Err(DeviceError::UnknownDevice { .. })
        ));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-04
    #[tokio::test]
    async fn verify_drifts_on_session_never_synced() {
        let store = Store::in_memory().expect("magasin");
        let ctx = context();
        let mut session = SessionMock::new(Vec::new());
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("ajouter");

        let report = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store)
            .await
            .expect("succès");
        assert_eq!(report.state, SyncState::NeverSynced);
        assert!(report.difference.is_empty());
        assert!(report.version_reference.is_none());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn verify_drifts_on_session_without_settings() {
        let store = Store::in_memory().expect("magasin");
        let ctx = context();
        let mut session = SessionMock::new(Vec::new());
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("ajouter");

        let tree = DataTree::new(Arc::clone(&ctx));
        let diff_empty = diff(&tree, &tree).expect("diff");
        let mut tx = store.writing().expect("tx");
        tx.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_empty,
        })
        .expect("config");
        tx.validate("alice".to_owned(), "synchro".to_owned(), Timestamp(101))
            .expect("commit");

        // session.reglages() est None et l'argument reglages est None -> ProfilIncompatible
        let res = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store).await;
        assert!(matches!(
            res,
            Err(DeviceError::IncompatibleProfile { .. })
        ));
    }

    // Test unitaire interne : priorité aux réglages de la session en cas de discordance d'arguments.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn verify_drifts_on_session_different_settings_session_priority() {
        let store = Store::in_memory().expect("magasin");
        let ctx = context();
        let reglages1 = test_settings();
        let mut reglages2 = test_settings();
        reglages2.validate = true;

        let mut session = SessionMock::new(b"<params xmlns=\"urn:test:ecarts\"/>".to_vec());
        session.settings = Some(reglages1.clone());

        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("ajouter");

        let tree = DataTree::new(Arc::clone(&ctx));
        let diff_empty = diff(&tree, &tree).expect("diff");
        let mut tx = store.writing().expect("tx");
        tx.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_empty,
        })
        .expect("config");
        tx.validate("alice".to_owned(), "synchro".to_owned(), Timestamp(101))
            .expect("commit");

        let report =
            verify_drifts_on_session(&mut session, &eq, Some(&reglages2), &ctx, &store)
                .await
                .expect("succès");
        assert_eq!(report.state, SyncState::InPhase);
    }

    // Test unitaire interne : non-régression robustesse à la fermeture de session.
    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn verify_drifts_connector_close_error_does_not_block() {
        let store = Store::in_memory().expect("magasin");
        let ctx = context();
        let settings = test_settings();

        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "USER".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("ajouter");

        let tree = DataTree::new(Arc::clone(&ctx));
        let diff_empty = diff(&tree, &tree).expect("diff");
        let mut tx = store.writing().expect("tx");
        tx.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_empty,
        })
        .expect("config");
        tx.validate("alice".to_owned(), "synchro".to_owned(), Timestamp(101))
            .expect("commit");

        let session = SessionMock {
            config_response: b"<params xmlns=\"urn:test:ecarts\"/>".to_vec(),
            settings: Some(settings.clone()),
            capabilities: Capabilities::default(),
            closing_ok: false, // Échec de fermeture
        };
        let connector = MockConnector {
            session: std::sync::Mutex::new(Some(session)),
            open_error: false,
        };

        let report = verify_drifts(&connector, &eq, Some(&settings), &ctx, &store)
            .await
            .expect("succès malgré l'échec de fermeture");
        assert_eq!(report.state, SyncState::InPhase);
    }

    struct SessionWithHook {
        config_response: Vec<u8>,
        settings: Option<EffectiveSettings>,
        capabilities: Capabilities,
        action_read: Option<Box<dyn FnOnce() + Send>>,
    }

    impl DeviceSession for SessionWithHook {
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }

        fn is_usable(&self) -> bool {
            true
        }

        fn settings(&self) -> Option<&EffectiveSettings> {
            self.settings.as_ref()
        }

        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            if let Some(action) = self.action_read.take() {
                action();
            }
            Ok(self.config_response.clone())
        }

        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn obtain_schema(
            &mut self,
            _module: &str,
            _revision: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn edit(
            &mut self,
            _target: IdDatastore,
            _content: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn acquire_lock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn unlock(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate(&mut self, _datastore: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }

        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn verify_drifts_unique_snapshot_version_rendered_equal_compared() {
        let store = Arc::new(Store::in_memory().expect("magasin"));
        let ctx = context();
        let settings = test_settings();

        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "profil-test",
            CredentialsSource::Environment {
                user: "USER".to_owned(),
                password: "USER".to_owned(),
            },
            "SHA256:abc",
        )
        .expect("équipement");

        Inventory::on(&store)
            .add(
                eq.clone(),
                &["profil-test".to_owned()],
                "alice",
                Timestamp(100),
            )
            .expect("ajouter");

        // Commit 1 (version 1) : configuration initiale avec nom = "initial"
        let child_name = DataPath::parse("/test-ecarts:params/nom").expect("chemin");
        let mut tree_v1 = DataTree::new(Arc::clone(&ctx));
        tree_v1
            .define_leaf(&child_name, DataValue::Chain("initial".to_owned()))
            .expect("feuille");

        let diff_v1 = diff(&DataTree::new(Arc::clone(&ctx)), &tree_v1).expect("diff");
        let mut tx1 = store.writing().expect("tx1");
        tx1.add(nos_store::engine::DeviceChange::Config {
            device: eq.id.clone(),
            base: None,
            difference: diff_v1,
        })
        .expect("config");
        let commit1 = tx1
            .validate(
                "alice".to_owned(),
                "commit initial".to_owned(),
                Timestamp(101),
            )
            .expect("commit 1");

        // Pendant la lecture de l'équipement, un commit concurrent (commit 2) modifie la config en magasin
        let store_clone = Arc::clone(&store);
        let dev_id_clone = eq.id.clone();
        let ctx_clone = Arc::clone(&ctx);
        let commit1_number = commit1;

        let mut session = SessionWithHook {
            config_response: b"<params xmlns=\"urn:test:ecarts\"><nom>initial</nom></params>"
                .to_vec(),
            settings: Some(settings.clone()),
            capabilities: Capabilities::default(),
            action_read: Some(Box::new(move || {
                let mut tree_v2 = DataTree::new(Arc::clone(&ctx_clone));
                let child_name_concurrent =
                    DataPath::parse("/test-ecarts:params/nom").expect("chemin");
                tree_v2
                    .define_leaf(&child_name_concurrent, DataValue::Chain("concurrent".to_owned()))
                    .expect("feuille");
                let mut tree_base = DataTree::new(Arc::clone(&ctx_clone));
                tree_base
                    .define_leaf(&child_name_concurrent, DataValue::Chain("initial".to_owned()))
                    .expect("feuille");
                let diff_v2 = diff(&tree_base, &tree_v2).expect("diff");

                let mut tx2 = store_clone.writing().expect("tx2");
                tx2.add(nos_store::engine::DeviceChange::Config {
                    device: dev_id_clone,
                    base: Some(commit1_number),
                    difference: diff_v2,
                })
                .expect("config concurrent");
                tx2.validate(
                    "bob".to_owned(),
                    "commit concurrent".to_owned(),
                    Timestamp(102),
                )
                .expect("commit 2");
            })),
        };

        // L'équipement renvoie "initial" (égal à la copie du commit 1).
        // Grâce à l'instantané unique chargé au départ :
        // - la copie comparée est celle de la version 1 ("initial") ;
        // - la version_reference retournée est la version 1 ;
        // - le rapport est en phase (car l'équipement a aussi "initial").
        // Si le magasin avait été relu après, il aurait comparé avec "concurrent" (version 2) et trouvé un écart !
        let report = verify_drifts_on_session(&mut session, &eq, None, &ctx, &store)
            .await
            .expect("succès");

        assert_eq!(report.version_reference, Some(commit1));
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.in_phase());
        assert!(report.difference.is_empty());
    }
}
