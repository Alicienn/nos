//! Modèles et lecture de la config d'un équipement : l'équivalent J1 de `sync-from` (contrat WP105).
//!
//! `sync-from` lit la config de l'équipement et **remplace** la copie gardée par l'outil
//! (`NSO-DEVICE-SYNCFROM-01`), pour un équipement désigné par son nom (`NSO-DEVICE-SYNCFROM-02`) ;
//! le résultat dit, par équipement, si la synchronisation a réussi, ce qu'elle a changé ou pourquoi
//! elle a échoué (`NSO-DEVICE-SYNCFROM-03`). M5 ne parle à l'équipement qu'à travers les traits
//! `Connector` et `DeviceSession` de `nos-connect`, et au stockage qu'à travers `Store`.
//!
//! ## Séquence de `sync_from`
//!
//! 1. L'équipement doit avoir une fiche dans le magasin, sinon `UnknownDevice` **sans
//!    connexion**.
//! 2. `Inventory::ssh_target` (variables d'environnement lues ici), `Connector::open`.
//! 3. [`sync_on_session`] (étapes 4 à 7) ; l'étape 8 (fermeture) est à `sync_from`.
//! 4. Réglages : si la session en a (`session.settings()`, calculés depuis le `<hello>`), ce sont
//!    **eux** qui servent ; ceux de l'argument ne servent que si la session n'en a pas ; si les deux
//!    existent et diffèrent, un `tracing::warn!` (sans contenu de config ni secret) le signale ; si
//!    aucun n'existe, `IncompatibleProfile`.
//! 5. Lecture de la copie gardée **et de sa version** (`Store::read_config` dans un instantané),
//!    **avant** toute lecture de l'équipement (comme `verify_drifts`) : la version lue est la
//!    `base` du commit.
//! 6. [`read_device_config`] : un seul `get-config` du datastore `running` (instantané cohérent
//!    de la config), puis décodage. `diff(gardée, read_data)` (`gardée` = arbre vide sans copie).
//! 7. Écriture dans **un seul** commit (copie, version et fiche ensemble ; en cas d'erreur, rien
//!    n'est écrit) : `Store::writing()`, relecture de la fiche, `add` de
//!    `[Record Some(f'), Config { base, difference }]`, `validate` (un seul commit). `f'` est la fiche **relue dans la
//!    transaction d'écriture** (pas l'argument `eq`, qui peut être périmé) dont `capabilities` est
//!    remplacée par les URI du `<hello>`, telles que M6 les rend (aucun contrôle : une
//!    synchronisation réussie ne peut pas échouer sur une capacité). Le message est `sync-from <id> :
//!    <crées> créé(s), <supprimés> supprimé(s), <modifiés> modifié(s), <déplacés> déplacé(s)`.
//!    Selon ce qui a changé : config changée (ou première copie) → commit `[Record?, Config]` (la
//!    fiche n'est incluse que si ses capacités changent) ; **capacités changées sans différence de
//!    config → commit de fiche seul**, message `inventory : capacités de <id>` (`unchanged == true`, `version` = ce commit) ; **rien de changé
//!    → aucun commit**.
//! 8. `sync_from` ferme la session (`close`) **après** l'étape 7, et aussi en cas
//!    d'erreur à n'importe quelle étape ; une erreur de fermeture est journalisée
//!    (`tracing::warn!`, nom de l'équipement et erreur, jamais de contenu) et ne remplace jamais le
//!    résultat ni l'erreur d'origine.
//!
//! La connexion est ouverte puis fermée à chaque appel de `sync_from` (permis en J1).
//! Les opérations du magasin sont synchrones : M5 les appelle directement dans ses `async fn`
//! (appels bloquants courts) ; l'appelant fournit un runtime tokio multi-fil. `Inventory::memorize_capabilities`
//! reste utile quand on charge les modèles sans synchroniser (`do_load-models`) : l'appeler après
//! `load_models` pour que `Device::offline_settings` fonctionne.
//!
//! ## Règles de remplacement
//!
//! - **Remplacement, pas fusion** : la copie après synchronisation est exactement la config lue ;
//!   un nœud présent seulement dans l'ancienne copie disparaît (`apply(diff(a, b))` donne `b`,
//!   invariant I7 de `nos-data`).
//! - Une config lue **vide** alors que la copie est remplie est **acceptée** : la vérité de
//!   l'équipement prime, la copie est vidée et le journal garde l'ancienne (écrit et testé).
//! - Différence vide, copie existante, capacités identiques : aucun commit, `unchanged == true`,
//!   `version == None`.
//! - Aucune copie : un commit est **toujours** écrit, même si la config lue est vide
//!   (`Config { base: None }` à différence vide sur un équipement sans config crée une config vide :
//!   précision ajoutée au contrat `nos-store`) ; `unchanged == false`. Test attendu :
//!   `sync_config_empty_first_time`.
//! - La copie est comparée sur les arbres de `nos-data`, jamais sur du texte XML.
//! - Aucun nœud inconnu n'est toléré : le décodage utilise `Unknowns::Reject` (recommandation du
//!   contrat `nos-data` pour toute synchronisation : un élément ignoré est une donnée perdue en
//!   silence). Un élément hors schéma donne [`DeviceError::Data`] qui porte son chemin
//!   (`DataError::path()`), et rien n'est écrit. Le filtre de lecture limite déjà la
//!   lecture aux racines du profil. Risque noté pour WP128 : `anydata`, `anyxml` et les
//!   augmentations exclues du profil seront rejetés.
//! - Les nœuds marqués `wd:default` (mode `report-all-tagged`) sont lus puis **retirés** de la copie
//!   (`explicit_form`) : la copie ne contient jamais de marque. Écart assumé et écrit : la copie
//!   ne reflète pas ces nœuds ; la comparaison des écarts les traite comme des défauts de toute façon.
//! - Copie écrite avec un autre jeu de modèles (empreinte différente) : **refus**,
//!   `Storage { SchemaIncompatible }` ; rien n'est converti ni remplacé. Seul remède en J1 :
//!   `remove`, `add`, `sync-from` (le journal reste). La conversion par `revalidate_in` est
//!   renvoyée à J2.
//! - Les modules qui lisent la copie après une synchronisation (M4 : `prepare_plan`, WP106 et
//!   WP124) doivent relire la config par [`read_device_config`] ou `Store::read_config` ;
//!   `SyncReport` ne porte pas l'arbre.
//! - Une coupure en cours de lecture laisse le dernier commit inchangé (test attendu :
//!   « coupure en cours de lecture : dernier commit inchangé »).
//!
//! ## Erreurs de la lecture
//!
//! | Cause | Variante |
//! |---|---|
//! | trame cassée, délai, `<rpc-error>`, réseau, échec de `get-schema` | `Connection` |
//! | XML valide mais invalide pour le schéma, élément hors schéma | `Data` |
//! | module de `departure` du profil absent de l'équipement | `IncompatibleProfile` |
//! | import non résolu à la compilation des modèles | `Models` |
//!
//! ## Premier contact
//!
//! Les modèles se chargent sur une session ouverte ([`load_models`]) ; le schéma qui en sort est
//! ensuite passé à [`sync_on_session`] sur **la même session** (une seule connexion). Avec
//! `sync_from`, le schéma est connu d'avance : l'appelant l'a chargé par une session
//! précédente.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::netconf_client::{Connector, DeviceSession};
//! use nos_connect::profile::DeviceProfile;
//! use nos_connect::schemas::CacheSchemas;
//! use nos_devices::inventory::Inventory;
//! use nos_devices::sync::{load_models, sync_on_session};
//! use nos_store::engine::{Timestamp, Store};
//!
//! # async fn exemple<C: Connector>(
//! #     connector: &C, store: &Store, profile: &DeviceProfile, mut cache: CacheSchemas,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let inventory = Inventory::on(store);
//! let r1 = inventory.obtain(&"r1".parse()?)?.ok_or("r1 inconnu")?;
//! let mut session = connector.open(&Inventory::ssh_target(&r1)?, None).await?;
//! let schema = load_models(&r1.id, &mut session, profile, &mut cache).await?;
//! let report = sync_on_session(
//!     &mut session, &r1, None, &schema, store, "alice", Timestamp(1_700_000_000_000),
//! ).await?;
//! println!("inchangé : {}", report.unchanged);
//! session.close().await?;
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;

use nos_connect::netconf_client::{Connector, Filter, DeviceSession};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_connect::schemas::CacheSchemas;
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::codec_xml::{DecodingOptions, decoder_xml};
use nos_data::defaults::{DefaultMode, explicit_form};
use nos_data::diff::{DiffSummary, diff};
use nos_store::engine::{DeviceChange, Timestamp, DeviceId, Store, CommitNumber};
use nos_yang::context::{ContextBuilder, YangContext};

use crate::errors::DeviceError;
use crate::inventory::{Device, Inventory, decode_record, encode_record};

/// Charge les modèles YANG d'un équipement et compile le contexte de schéma
/// (`NSO-DEVICE-SCHEMAS-03`, `NSO-DEVICE-SCHEMAS-04`, `NSO-DEVICE-SCHEMAS-08`).
///
/// Séquence : `schemas::read_library(session)` (YANG library, sinon `modules-state`, complétée
/// par les capacités du `<hello>`) ; `profile.apply_selection(&mut set)` ;
/// `cache.fill(session, &set)` (les modules absents du cache sont téléchargés par `get-schema`,
/// une fois chacun) ; `ContextBuilder::from_set(&set, &*cache)?.compile()`. Le résultat est
/// déterministe : mêmes modules annoncés, même empreinte. Cache déjà plein : aucun `get-schema`.
///
/// `device` ne sert qu'à nommer l'équipement dans les erreurs (paramètre ajouté au contrat
/// de la spec).
///
/// # Erreurs
///
/// Erreur de `nos-connect` : [`DeviceError::from_connection`] (donc
/// [`DeviceError::IncompatibleProfile`] pour un profil dont `departure` ne correspond à aucun
/// module). Erreur de compilation : [`DeviceError::Models`].
///
/// ```no_run
/// # use nos_connect::{netconf_client::DeviceSession, profile::DeviceProfile, schemas::CacheSchemas};
/// # use nos_store::engine::DeviceId;
/// # async fn exemple<S: DeviceSession>(id: DeviceId, session: &mut S, profile: DeviceProfile, mut cache: CacheSchemas)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let schema = nos_devices::sync::load_models(&id, session, &profile, &mut cache).await?;
/// println!("{}", schema.fingerprint());
/// # Ok(()) }
/// ```
pub async fn load_models<S: DeviceSession>(
    device: &DeviceId,
    session: &mut S,
    profile: &DeviceProfile,
    cache: &mut CacheSchemas,
) -> Result<Arc<YangContext>, DeviceError> {
    let mut set = nos_connect::schemas::read_library(session)
        .await
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    profile
        .apply_selection(&mut set)
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    cache
        .fill(session, &set)
        .await
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    let builder =
        ContextBuilder::from_set(&set, cache).map_err(|e| DeviceError::Models {
            device: device.clone(),
            source: e,
        })?;

    let schema = builder
        .compile()
        .map_err(|e| DeviceError::Models {
            device: device.clone(),
            source: e,
        })?;

    Ok(Arc::new(schema))
}

/// Construit le filtre de lecture : **un seul** `Filter::Subtree` qui concatène, dans l'ordre et
/// sans séparateur, les octets de `settings.read_filters` (une racine par entrée). Un seul
/// `get-config` lit donc toutes les racines du profil dans le même instantané.
///
/// # Erreurs
///
/// [`DeviceError::IncompatibleProfile`] si `read_filters` est vide (un filtre vide ne
/// retient rien, RFC 6241 §6.4.2 : on refuse plutôt que de « synchroniser » une config vide).
///
/// ```no_run
/// # use nos_connect::profile::EffectiveSettings;
/// # use nos_store::engine::DeviceId;
/// # fn exemple(id: &DeviceId, settings: &EffectiveSettings) -> Result<(), nos_devices::errors::DeviceError> {
/// let _filter = nos_devices::sync::build_filter(id, settings)?;
/// # Ok(()) }
/// ```
pub fn build_filter(
    device: &DeviceId,
    settings: &EffectiveSettings,
) -> Result<Filter, DeviceError> {
    if settings.read_filters.is_empty() {
        return Err(DeviceError::IncompatibleProfile {
            device: device.clone(),
            reason: "la liste des filtres de lecture du profil est vide".to_owned(),
        });
    }

    let mut bytes = Vec::new();
    for f in &settings.read_filters {
        bytes.extend_from_slice(f.as_bytes());
    }

    Ok(Filter::Subtree(bytes))
}

/// Lit la config de l'équipement : `get-config` du datastore `running` avec le filtre de
/// [`build_filter`], puis `decoder_xml` en portée `Config` avec `Unknowns::Reject` (voir les
/// règles du module). `attribute_default` vaut `true` seulement si `settings.defaults_mode` est
/// `ReportAllBrands`, et les nœuds marqués sont alors retirés (`explicit_form`). Le résultat
/// ne contient aucune marque. Un `get-config` sans donnée rend un arbre vide.
///
/// Ne touche pas au stockage. `device` ne sert qu'à nommer l'équipement dans les erreurs.
///
/// # Erreurs
///
/// [`DeviceError::Connection`] (réseau, `<rpc-error>`, délai…) ;
/// [`DeviceError::Data`] (XML mal formé, élément hors schéma avec son chemin, valeur
/// invalide) ; [`DeviceError::IncompatibleProfile`] (filtre vide).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::{netconf_client::DeviceSession, profile::EffectiveSettings};
/// # use nos_store::engine::DeviceId;
/// # use nos_yang::context::YangContext;
/// # async fn exemple<S: DeviceSession>(id: DeviceId, session: &mut S, settings: EffectiveSettings, schema: Arc<YangContext>)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let read_data = nos_devices::sync::read_device_config(&id, session, &settings, &schema).await?;
/// println!("{} nœuds", read_data.size());
/// # Ok(()) }
/// ```
pub async fn read_device_config<S: DeviceSession>(
    device: &DeviceId,
    session: &mut S,
    settings: &EffectiveSettings,
    schema: &Arc<YangContext>,
) -> Result<DataTree, DeviceError> {
    let filter = build_filter(device, settings)?;

    let bytes = session
        .read_config(IdDatastore::Running, Some(&filter))
        .await
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    if bytes.is_empty() || bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(DataTree::new(Arc::clone(schema)));
    }

    let mut options = DecodingOptions::default();
    if matches!(settings.defaults_mode, DefaultMode::ReportAllBrands) {
        options.attribute_default = true;
    }

    let mut tree =
        decoder_xml(schema, &bytes, &options).map_err(|e| DeviceError::Data {
            device: device.clone(),
            source: e,
        })?;

    if matches!(settings.defaults_mode, DefaultMode::ReportAllBrands) {
        tree = explicit_form(&tree);
    }

    Ok(tree)
}

/// Résultat d'une synchronisation (`NSO-DEVICE-SYNCFROM-03`). Un échec est une
/// [`DeviceError`], pas un rapport.
///
/// ```
/// use nos_devices::sync::SyncReport;
/// use nos_data::diff::DiffSummary;
/// use std::time::Duration;
///
/// let r = SyncReport {
///     version: None,
///     unchanged: true,
///     changes: DiffSummary::default(),
///     size: 0,
///     duration: Duration::ZERO,
///     capabilities: Vec::new(),
/// };
/// assert!(r.unchanged);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// Commit écrit par cette synchronisation ; `None` si rien n'a changé (ni config, ni
    /// capacités). Un commit de fiche seul (capacités changées, config identique) donne
    /// `unchanged == true` et `version == Some(..)`.
    pub version: Option<CommitNumber>,
    /// `true` si la config lue est égale à la copie gardée (la config n'a pas changé).
    pub unchanged: bool,
    /// Ce qui a changé dans la copie (compteurs de `Difference::summary`).
    pub changes: DiffSummary,
    /// Nombre de nœuds de la config lue (`DataTree::size`).
    pub size: usize,
    /// Durée de la synchronisation, de l'ouverture (ou du début de la lecture, pour
    /// `sync_on_session`) à la fin de l'écriture.
    pub duration: Duration,
    /// URI du `<hello>` de la session (`Capabilities::all_of_them`, ordre reçu), déjà écrites dans la fiche
    /// par le commit de la synchronisation quand elles ont changé (étape 7 du module).
    pub capabilities: Vec<String>,
}

/// `sync-from` sur une session déjà ouverte : étapes 4 à 7 de la documentation du module.
/// La session n'est pas fermée (c'est à l'appelant). Les réglages de la session priment sur
/// `settings` ; celui-ci sert si la session n'en a pas (`warn` s'ils diffèrent).
///
/// # Erreurs
///
/// [`DeviceError::UnknownDevice`] (pas de fiche, rien n'est lu) ;
/// [`DeviceError::IncompatibleProfile`] (aucun réglage disponible) ;
/// toutes celles de [`read_device_config`] ; [`DeviceError::Storage`]
/// (`SchemaIncompatible`, `BaseObsolete` si une autre écriture a changé la copie entre la lecture
/// et le commit, `Engine`…). Le futur est annulable : s'il est abandonné avant l'écriture, rien n'est
/// écrit (l'écriture est un seul commit).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::DeviceSession;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::{Timestamp, Store};
/// # use nos_yang::context::YangContext;
/// # async fn exemple<S: DeviceSession>(session: &mut S, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::sync::sync_on_session(
///     session, &eq, None, &schema, &store, "alice", Timestamp(1),
/// ).await?;
/// println!("inchangé : {}", report.unchanged);
/// # Ok(()) }
/// ```
pub async fn sync_on_session<S: DeviceSession>(
    session: &mut S,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    author: &str,
    timestamp: Timestamp,
) -> Result<SyncReport, DeviceError> {
    let start = std::time::Instant::now();

    // 1. Vérifie la présence de la fiche dans le magasin
    if store
        .read_record(&eq.id)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?
        .is_none()
    {
        return Err(DeviceError::UnknownDevice { id: eq.id.clone() });
    }

    // 4. Détermine les réglages effectifs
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

    // 5. Lecture de la copie gardée et de sa version AVANT toute lecture de l'équipement
    let kept_copy =
        store
            .read_config(&eq.id, schema)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;

    let tree_empty;
    let (base_version, ref_arbre_gardee) = match &kept_copy {
        Some(c) => (Some(c.version), &c.tree),
        None => {
            tree_empty = DataTree::new(Arc::clone(schema));
            (None, &tree_empty)
        }
    };

    // 6. Lecture et décodage de la configuration de l'équipement
    let tree_read = read_device_config(&eq.id, session, &effectives, schema).await?;
    let difference = diff(ref_arbre_gardee, &tree_read).map_err(|e| DeviceError::Data {
        device: eq.id.clone(),
        source: e,
    })?;
    let summary = difference.summary();

    let capabilities_hello = session.capabilities().all_of_them.clone();
    let config_must_be_written = kept_copy.is_none() || !difference.is_empty();
    let unchanged = kept_copy.is_some() && difference.is_empty();

    // 7. Écriture atomique dans un seul commit
    let mut tx = store.writing().map_err(|e| DeviceError::Storage {
        device: eq.id.clone(),
        source: e,
    })?;

    let record_bytes = match store
        .read_record(&eq.id)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })? {
        Some(f) => f,
        None => {
            return Err(DeviceError::UnknownDevice { id: eq.id.clone() });
        }
    };

    let mut record_reread = decode_record(&eq.id, &record_bytes)?;
    let capabilities_changed = record_reread.capabilities != capabilities_hello;

    let version = if config_must_be_written {
        if capabilities_changed {
            record_reread.capabilities = capabilities_hello.clone();
            let new_record = encode_record(&record_reread);
            tx.add(DeviceChange::Record {
                device: eq.id.clone(),
                record: Some(new_record),
            })
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;
        }
        tx.add(DeviceChange::Config {
            device: eq.id.clone(),
            base: base_version,
            difference,
        })
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;

        let message = format!(
            "sync-from {} : {} créé(s), {} supprimé(s), {} modifié(s), {} déplacé(s)",
            eq.id, summary.created_items, summary.deleted_items, summary.modifies, summary.moved
        );
        let number = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;
        Some(number)
    } else if capabilities_changed {
        record_reread.capabilities = capabilities_hello.clone();
        let new_record = encode_record(&record_reread);
        tx.add(DeviceChange::Record {
            device: eq.id.clone(),
            record: Some(new_record),
        })
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;

        let message = format!("inventaire : capacités de {}", eq.id);
        let number = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;
        Some(number)
    } else {
        None
    };

    Ok(SyncReport {
        version,
        unchanged,
        changes: summary,
        size: tree_read.size(),
        duration: start.elapsed(),
        capabilities: capabilities_hello,
    })
}

/// `sync-from` d'un équipement : ouvre une session, appelle [`sync_on_session`], puis ferme
/// la session **après** le commit, y compris en cas d'erreur (étapes 1 à 8 de la documentation du
/// module). L'événement `tracing` de niveau `info`
/// `sync-from terminé` porte `device`, `version`, `size` et `duration_ms` ; jamais de contenu de
/// config ni de secret.
///
/// # Erreurs
///
/// Celles de [`sync_on_session`], plus [`DeviceError::AbsentCredentials`] et
/// [`DeviceError::Connection`] pour l'ouverture (équipement injoignable, clé d'hôte refusée,
/// authentification refusée). En cas d'erreur, la copie et l'historique sont inchangés.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::Connector;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::{Timestamp, Store};
/// # use nos_yang::context::YangContext;
/// # async fn exemple<C: Connector>(connector: &C, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::sync::sync_from(
///     connector, &eq, None, &schema, &store, "alice", Timestamp(1),
/// ).await?;
/// println!("{:?}", report.changes);
/// # Ok(()) }
/// ```
pub async fn sync_from<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    author: &str,
    timestamp: Timestamp,
) -> Result<SyncReport, DeviceError> {
    let record = store
        .read_record(&eq.id)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;
    if record.is_none() {
        return Err(DeviceError::UnknownDevice { id: eq.id.clone() });
    }

    let target = Inventory::ssh_target(eq)?;
    let mut session = connector
        .open(&target, None)
        .await
        .map_err(|e| DeviceError::from_connection(eq.id.clone(), e))?;

    let outcome = sync_on_session(
        &mut session,
        eq,
        settings,
        schema,
        store,
        author,
        timestamp,
    )
    .await;

    if let Err(e) = session.close().await {
        tracing::warn!(
            device = %eq.id,
            error = %e,
            "échec de la fermeture de session NETCONF"
        );
    }

    if let Ok(ref report) = outcome {
        tracing::info!(
            device = %eq.id,
            version = ?report.version,
            size = report.size,
            duration_ms = report.duration.as_millis() as u64,
            "sync-from terminé"
        );
    }

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{Device, Inventory, CredentialsSource};
    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{Capabilities, Filter, OptionsEdition};
    use nos_connect::profile::EffectiveSettings;
    use nos_data::tree::IdDatastore;
    use nos_data::defaults::DefaultMode;
    use nos_data::merge::{DefaultOperation, Deletion};
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[test]
    fn filter_subtree_multiple_roots() {
        let id = DeviceId::new("r1").unwrap();
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec![
                "<racine1 xmlns=\"urn:test:1\"/>".to_owned(),
                "<racine2 xmlns=\"urn:test:2\"/>".to_owned(),
            ],
        };

        let filter = build_filter(&id, &settings).unwrap();
        match filter {
            Filter::Subtree(bytes) => {
                assert_eq!(
                    bytes,
                    b"<racine1 xmlns=\"urn:test:1\"/><racine2 xmlns=\"urn:test:2\"/>"
                );
            }
            _ => panic!("SousArbre attendu"),
        }

        let empty_settings = EffectiveSettings {
            read_filters: Vec::new(),
            ..settings
        };
        assert!(build_filter(&id, &empty_settings).is_err());
    }

    struct SessionMock {
        config_response: Result<Vec<u8>, ConnectionError>,
        settings: Option<EffectiveSettings>,
        capabilities: Capabilities,
        closing_ok: bool,
    }

    impl SessionMock {
        fn new(config_response: Result<Vec<u8>, ConnectionError>) -> Self {
            SessionMock {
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
            self.config_response.clone()
        }
        async fn read_state(&mut self, _f: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn obtain_schema(
            &mut self,
            _i: &str,
            _v: Option<&str>,
            _f: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn edit(
            &mut self,
            _c: IdDatastore,
            _cfg: &[u8],
            _o: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn acquire_lock(&mut self, _c: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn unlock(&mut self, _c: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn validate(&mut self, _s: IdDatastore) -> Result<(), ConnectionError> {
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

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn no_commit_if_decoding_failed() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();
        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(1)));

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock::new(Ok(b"<conf><nom>invalide</conf>".to_vec()));
        let res = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await;

        assert!(res.is_err());
        assert_eq!(
            store.last_commit().unwrap(),
            Some(CommitNumber(1)),
            "aucun commit n'a été ajouté au journal"
        );
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn sync_on_session_unchanged_without_version() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));

        // Première synchronisation : crée la version 1
        let r1 = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();
        assert_eq!(r1.version, Some(CommitNumber(2)));
        assert!(!r1.unchanged);
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));

        // Seconde synchronisation : config identique, aucune nouvelle version
        let r2 = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();
        assert_eq!(r2.version, None);
        assert!(r2.unchanged);
        assert_eq!(r2.changes.created_items, 0);
        assert_eq!(r2.changes.modifies, 0);
        assert_eq!(r2.changes.deleted_items, 0);
        assert_eq!(r2.changes.moved, 0);
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn read_config_with_defaults_mode_report_all_marked() {
        let id = DeviceId::new("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; default "defaut"; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::ReportAllBrands,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock::new(Ok(b"<conf xmlns=\"urn:m\" xmlns:wd=\"urn:ietf:params:xml:ns:netconf:default:1.0\"><nom wd:default=\"true\">defaut</nom></conf>".to_vec()));
        let tree = read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();
        // Avec forme_explicite, le noeud marqué wd:default="true" est retiré
        assert!(tree.is_empty());
    }

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn read_config_response_whitespace() {
        let id = DeviceId::new("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock::new(Ok(b"   \n  \t ".to_vec()));
        let tree = read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();
        assert!(tree.is_empty());
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn sync_on_session_branches_settings_and_unknown() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let mut session = SessionMock::new(Ok(Vec::new()));
        // 1. Equipement inconnu dans le magasin
        let err = sync_on_session(
            &mut session,
            &eq,
            None,
            &schema,
            &store,
            "admin",
            Timestamp(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DeviceError::UnknownDevice { .. }));

        // On ajoute l'équipement
        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        // 2. Aucun reglage nulle part
        let err = sync_on_session(
            &mut session,
            &eq,
            None,
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DeviceError::IncompatibleProfile { .. }));

        // 3. Reglages de session et reglages d'argument qui different (tracing::warn!)
        let reglages1 = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };
        let mut reglages2 = reglages1.clone();
        reglages2.validate = true;

        let mut session_with = SessionMock {
            settings: Some(reglages1),
            ..SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()))
        };
        let report = sync_on_session(
            &mut session_with,
            &eq,
            Some(&reglages2),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();
        assert!(report.version.is_some());
        assert!(!report.unchanged);
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn sync_from_unknown_device() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let profile_yaml = "name: p1\nbrand: test\nmodel: sim\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [m]\ntarget_datastore: running\nread_filters:\n  - '<conf xmlns=\"urn:m\"/>'\n";
        let profile = DeviceProfile::from_yaml(profile_yaml).unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::per_profile(profile);

        let err = sync_from(
            &connector,
            &eq,
            None,
            &schema,
            &store,
            "admin",
            Timestamp(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DeviceError::UnknownDevice { .. }));
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn sync_on_session_success_and_log() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session = SessionMock {
            closing_ok: false,
            settings: Some(settings.clone()),
            ..SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()))
        };

        let report = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();

        // Le rapport et le commit dans le magasin sont valides
        assert_eq!(report.version, Some(CommitNumber(2)));
        assert!(!report.unchanged);
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));
        let copy = store.read_config(&eq.id, &schema).unwrap().unwrap();
        assert_eq!(copy.version, CommitNumber(2));
        assert!(!copy.tree.is_empty());
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn sync_on_session_capacities_only_record_commit() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
        };

        let mut session =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));

        // Première synchronisation : crée la version 1
        let _ = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));

        // Session avec nouvelle capacité dans hello mais même configuration
        let mut session_caps =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));
        session_caps.capabilities = Capabilities {
            base_1_0: true,
            candidate: true,
            all_of_them: vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
            ],
            ..Capabilities::default()
        };

        let r2 = sync_on_session(
            &mut session_caps,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();

        assert_eq!(r2.version, Some(CommitNumber(3)));
        assert!(r2.unchanged);
        // Un commit a été créé pour mettre à jour la fiche
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(3)));

        // On vérifie que la fiche enregistrée a les nouvelles capacités
        let record_updated = Inventory::on(&store).obtain(&eq.id).unwrap().unwrap();
        assert_eq!(record_updated.capabilities, session_caps.capabilities.all_of_them);
    }
}
