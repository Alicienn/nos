//! Plan annoncé d'une transaction (contrat de WP106, réalisation WP123).
//!
//! Le plan joue le rôle du `commit dry-run outformat native` de NSO (`NSO-TXN-DRYRUN-01` à
//! `NSO-TXN-DRYRUN-04`) : il dit ce qui sera envoyé à **un** équipement, sans rien envoyer. C'est
//! aussi la preuve du premier apport « signature » : les octets de [`Plan::load`] sont **produits
//! une seule fois**, au calcul, et [`crate::application::apply_plan`] les place
//! tels quels dans `<config>` (`BRIEF-SIG-1`).
//!
//! # Calcul ([`compute_plan`], fonction pure)
//!
//! 1. `validate(desired, Scope::Config)` : refus → [`TxnError::ValidationDenied`], aucun plan ;
//! 2. normalisation des deux arbres **comme `nos_devices::drifts::compare`** selon
//!    `settings.defaults_mode` : `reduced_form` pour `Reduce`, `ReportAll` et
//!    `ReportAllBrands` ; `explicit_form` pour `Explicit` (sinon une feuille posée
//!    explicitement à sa valeur par défaut ne serait jamais envoyée) ;
//! 3. `difference = diff(norm(A), norm(B))` (erreur de schémas : [`TxnError::Data`]) ;
//! 4. `revision_sent = difference.in_revision(settings.deletion)` ;
//! 5. `load = encoder_edition_xml(&revision_sent, &EncodingOptions::default())` en octets (compact,
//!    sans enveloppe : exactement le contenu de `<config>`) ; l'erreur d'encodage est propagée
//!    ([`TxnError::Data`]) ;
//! 6. `steps` selon les réglages (tableau ci-dessous) ;
//! 7. `fingerprint` ([`PlanFingerprint`]).
//!
//! **Plan vide** : `difference.is_empty()`, c'est-à-dire `norm(A) == norm(B)`. Alors `steps` et
//! `load` sont vides, `revision_sent` est une édition vide, `fingerprint` est quand même calculée
//! (sur des étapes et une charge vides). La validation de B (étape 1) a lieu aussi pour un plan vide.
//! Raccourci permis, de sortie identique : si `base.tree == desired` (comparaison `O(n)`, qui ignore
//! les marques), le plan est vide sans normaliser (la validation reste faite).
//!
//! # Étapes selon les réglages effectifs
//!
//! `CheckSync` est le `get-config` de `running` (racines du profil) fait **avant** l'envoi,
//! juste après le `lock` quand il y en a un ; `apply_plan` le compare à la copie A comme
//! `compare` (WP105) et refuse en cas d'écart (`OutOfSync`, `NSO-TXN-HORSBANDE-01`). « Hors
//! synchro » ne vaut **que dans le périmètre des racines du profil** (`read_filters`) : une
//! modification faite hors de ces racines n'est pas vue.
//!
//! | `settings.target` | `acquire_lock` | `validate` | Étapes, dans l'ordre |
//! |---|---|---|---|
//! | `Candidate` | oui | oui | `LockAction(C)`, `CheckSync`, `Edit(C)`, `Validate(C)`, `ValidateCandidate`, `Unlock(C)` |
//! | `Candidate` | oui | non | `LockAction(C)`, `CheckSync`, `Edit(C)`, `ValidateCandidate`, `Unlock(C)` |
//! | `Candidate` | non | (tout) | **refusée en J1** (voir ci-dessous) |
//! | `Running` | oui | (ignoré) | `LockAction(R)`, `CheckSync`, `Edit(R)`, `Unlock(R)` |
//! | `Running` | non | (ignoré) | `CheckSync`, `Edit(R)` |
//!
//! `validate` vaut « le profil le veut **et** `:validate` est annoncée » (calculé par
//! `EffectiveSettings`). Aucune étape `Validate` en cible `Running` en J1. Une seule étape `Edit` par
//! plan. Cible `Candidate` **sans verrou** : refusée (sans le verrou, une session coupée laisse
//! `candidate` modifié, car seule la libération d'un verrou abandonne les changements, RFC 6241
//! §8.3.5.2) : [`TxnError::Device`] (`IncompatibleProfile`). Une cible autre que `Running` ou
//! `Candidate` est refusée de la même façon. Un profil incompatible avec les capacités est refusé plus
//! tôt, par `effective_settings` (WP104).
//!
//! La **relecture** finale n'est pas une étape du plan : `apply_plan` la fait juste après le point
//! d'effet (`ValidateCandidate`, ou `Edit` sur `running`), **avant** tout `Unlock`.
//!
//! # Empreinte ([`PlanFingerprint`])
//!
//! SHA-256 (FIPS 180-4, crate `sha2` du workspace) de la suite d'octets :
//! `"nos-txn-plan-v2"` (15 octets ASCII), puis `lp(équipement)`, `version_base` (`u64`
//! petit-boutiste), `lp(target.name())`, `lp(default_operation.xml_name())`, `lp(empreinte du schéma, 32
//! octets)`, `lp(mode_defauts.parametre())`, count d'étapes (`u32` petit-boutiste), pour chaque étape un
//! octet de genre (1 `LockAction`, 2 `Edit`, 3 `Validate`, 4 `ValidateCandidate`, 5 `Unlock`,
//! 6 `CheckSync`) suivi de `lp(datastore.name())` sauf pour les genres 4 et 6, puis `lp(load)`,
//! où `lp(x)` est la longueur de `x` en `u32` petit-boutiste suivie de ses octets. L'identifiant de
//! transaction n'en fait pas partie. Mêmes entrées, même empreinte, sur toutes les machines et d'un
//! processus à l'autre (aucun hachage aléatoire de `std`).

use std::fmt;
use std::str::FromStr;

use nos_data::tree::{DataTree, IdDatastore};
use nos_data::tree::{Position, NodeView};
use nos_data::codec_xml::{EncodingOptions, encoder_edition_xml};
use nos_data::defaults::{DefaultMode, explicit_form, reduced_form};
use nos_data::diff::{Difference, ChangeKind, diff};
use nos_data::merge::{Edition, DefaultOperation, apply_edition};
use nos_data::validation::{OptionsValidation, Scope, validate};
use nos_devices::inventory::Inventory;
use nos_store::engine::{ConfigStored, DeviceId, Store, CommitNumber};
use nos_yang::context::{YangContext, SchemaFingerprint};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use nos_connect::profile::EffectiveSettings;

use crate::errors::TxnError;
use crate::tracked::{
    COMMIT_SCOPE, SYNC_CONTROL_SCOPE, UNLOCK_SCOPE, SEND_SCOPE,
    VALIDATION_SCOPE, LOCK_SCOPE, IdTransaction,
};

/// Ce qu'on veut obtenir sur l'équipement.
///
/// ```no_run
/// use nos_data::tree::DataTree;
/// use nos_data::merge::Edition;
/// use nos_txn::plan::ModificationTarget;
///
/// # fn exemple(b: DataTree, e: Edition) {
/// let _par_arbre = ModificationTarget::Wanted(b);
/// let _par_edition = ModificationTarget::Edition(e);
/// # }
/// ```
#[derive(Clone)]
pub enum ModificationTarget {
    /// La config voulue B, complète (portée `Config`).
    Wanted(DataTree),
    /// Une édition à appliquer sur la copie gardée : B = copie A puis
    /// `apply_edition(.., DefaultOperation::Merge)`. Une édition inapplicable donne
    /// [`TxnError::Data`] et aucun plan.
    Edition(Edition),
}

impl fmt::Debug for ModificationTarget {
    /// Une **taille** seulement (nombre de nœuds de B, nombre de racines de l'édition) : jamais les
    /// valeurs de configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ModificationTarget::Wanted(b) => f
                .debug_struct("Voulue")
                .field("noeuds", &b.size())
                .finish(),
            ModificationTarget::Edition(e) => f
                .debug_struct("Edition")
                .field("racines", &e.roots.len())
                .finish(),
        }
    }
}

/// Une étape du plan, dans l'ordre d'exécution. Une seule étape `Edit` par plan en J1.
///
/// `Display` : l'opération NETCONF puis le datastore (`lock candidate`, `get-config running`,
/// `edit-config candidate`, `validate candidate`, `commit`, `unlock candidate`) ; c'est le texte de la
/// ligne `étapes` de [`Plan::display`].
///
/// ```
/// use nos_data::tree::IdDatastore;
/// use nos_txn::plan::PlanStep;
///
/// let e = PlanStep::Edit(IdDatastore::Candidate);
/// assert_eq!(e.to_string(), "edit-config candidate");
/// assert_eq!(e.operation_netconf(), "edit-config");
/// assert_eq!(e.scope(), "envoi");
/// assert_eq!(PlanStep::ValidateCandidate.to_string(), "commit");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlanStep {
    /// `lock` du datastore.
    LockAction(IdDatastore),
    /// `get-config` de `running` (racines du profil) comparé à la copie A : écart → `OutOfSync`.
    CheckSync,
    /// `edit-config` du datastore avec [`Plan::load`] ; `default-operation` vient de
    /// [`Plan::default_operation`] ; `test-option` et `error-option` sont absents en J1.
    Edit(IdDatastore),
    /// `validate` du datastore (source).
    Validate(IdDatastore),
    /// `commit` de `candidate` vers `running`.
    ValidateCandidate,
    /// `unlock` du datastore.
    Unlock(IdDatastore),
}

impl PlanStep {
    /// Nom de l'opération NETCONF : `lock`, `get-config`, `edit-config`, `validate`, `commit`, `unlock`. Sert à
    /// comparer les étapes du plan aux messages réellement envoyés (invariant P2).
    ///
    /// ```
    /// use nos_txn::plan::PlanStep;
    ///
    /// assert_eq!(PlanStep::ValidateCandidate.operation_netconf(), "commit");
    /// ```
    pub fn operation_netconf(&self) -> &'static str {
        match self {
            PlanStep::LockAction(_) => "lock",
            PlanStep::CheckSync => "get-config",
            PlanStep::Edit(_) => "edit-config",
            PlanStep::Validate(_) => "validate",
            PlanStep::ValidateCandidate => "commit",
            PlanStep::Unlock(_) => "unlock",
        }
    }

    /// Nom de l'étendue de suivi de l'étape (`lock`, `sync_control`, `send`, `validation`,
    /// `commit`, `deverrouillage`).
    ///
    /// ```
    /// use nos_data::tree::IdDatastore;
    /// use nos_txn::plan::PlanStep;
    ///
    /// assert_eq!(PlanStep::LockAction(IdDatastore::Running).scope(), "verrou");
    /// ```
    pub fn scope(&self) -> &'static str {
        match self {
            PlanStep::LockAction(_) => LOCK_SCOPE,
            PlanStep::CheckSync => SYNC_CONTROL_SCOPE,
            PlanStep::Edit(_) => SEND_SCOPE,
            PlanStep::Validate(_) => VALIDATION_SCOPE,
            PlanStep::ValidateCandidate => COMMIT_SCOPE,
            PlanStep::Unlock(_) => UNLOCK_SCOPE,
        }
    }
}

impl fmt::Display for PlanStep {
    /// `<opération> <datastore>`, ou `commit` seul.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanStep::LockAction(d)
            | PlanStep::Edit(d)
            | PlanStep::Validate(d)
            | PlanStep::Unlock(d) => write!(f, "{} {}", self.operation_netconf(), d.name()),
            PlanStep::ValidateCandidate => f.write_str("commit"),
            PlanStep::CheckSync => f.write_str("get-config running"),
        }
    }
}

/// Indice du **point d'effet** dans `steps` : la première étape `ValidateCandidate`, sinon la première
/// `Edit(Running)` ; `None` s'il n'y en a pas (plan vide). C'est l'envoi de cette étape qui peut
/// changer `running` : avant, un échec laisse `running` intact.
///
/// ```
/// use nos_data::tree::IdDatastore::{Candidate, Running};
/// use nos_txn::plan::{effect_point_index, PlanStep::*};
///
/// assert_eq!(effect_point_index(&[LockAction(Candidate), CheckSync, Edit(Candidate), ValidateCandidate]), Some(3));
/// assert_eq!(effect_point_index(&[CheckSync, Edit(Running)]), Some(1));
/// assert_eq!(effect_point_index(&[]), None);
/// ```
pub fn effect_point_index(steps: &[PlanStep]) -> Option<usize> {
    steps
        .iter()
        .position(|e| matches!(e, PlanStep::ValidateCandidate))
        .or_else(|| {
            steps
                .iter()
                .position(|e| matches!(e, PlanStep::Edit(IdDatastore::Running)))
        })
}

/// Empreinte d'un plan : 32 octets (SHA-256, voir la documentation du module).
///
/// `Display` : 64 chiffres hexadécimaux minuscules. `FromStr` : exactement 64 chiffres
/// hexadécimaux (minuscules ou majuscules), aller-retour avec `Display`.
///
/// ```
/// use nos_txn::plan::PlanFingerprint;
///
/// let e = PlanFingerprint::from_bytes([0xab; 32]);
/// assert_eq!(e.to_string(), "ab".repeat(32));
/// assert_eq!(e.bytes()[0], 0xab);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlanFingerprint([u8; 32]);

impl PlanFingerprint {
    /// Construit une empreinte à partir de ses octets (tests, relecture).
    ///
    /// ```
    /// use nos_txn::plan::PlanFingerprint;
    ///
    /// assert_eq!(PlanFingerprint::from_bytes([0; 32]).bytes(), &[0u8; 32]);
    /// ```
    pub fn from_bytes(bytes: [u8; 32]) -> PlanFingerprint {
        PlanFingerprint(bytes)
    }

    /// Les 32 octets.
    ///
    /// ```
    /// use nos_txn::plan::PlanFingerprint;
    ///
    /// assert_eq!(PlanFingerprint::from_bytes([1; 32]).bytes().len(), 32);
    /// ```
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for PlanFingerprint {
    /// 64 chiffres hexadécimaux minuscules.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for PlanFingerprint {
    type Err = TxnError;

    /// # Erreurs
    ///
    /// [`TxnError::InvalidFingerprint`] : longueur différente de 64 ou caractère non hexadécimal.
    fn from_str(text: &str) -> Result<PlanFingerprint, TxnError> {
        let invalid = |reason: &str| TxnError::InvalidFingerprint {
            text: text.to_owned(),
            reason: reason.to_owned(),
        };
        if text.len() != 64 {
            return Err(invalid("64 chiffres hexadécimaux sont attendus"));
        }
        let mut bytes = [0u8; 32];
        for (i, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or_else(|| invalid("caractère non hexadécimal"))?;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or_else(|| invalid("caractère non hexadécimal"))?;
            bytes[i] = ((high << 4) | low) as u8;
        }
        Ok(PlanFingerprint(bytes))
    }
}

/// Le plan d'une transaction sur **un** équipement : tout ce qui sera envoyé, rien d'autre.
///
/// Le plan ne contient que des données (pas de fermeture, pas de connexion) : il peut être affiché,
/// comparé et présenté plus tard à [`crate::application::apply_plan`]. Les octets
/// de `load` ne sont jamais régénérés.
///
/// ```no_run
/// # fn exemple(plan: nos_txn::plan::Plan) {
/// if plan.is_empty() {
///     println!("{}", plan.summary());
/// } else {
///     println!("{}", plan.display());
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct Plan {
    /// Identifiant de la transaction (nouveau à chaque calcul, voir `IdTransaction::new`).
    pub id: IdTransaction,
    /// Équipement visé.
    pub device: DeviceId,
    /// Version de la copie gardée A sur laquelle le plan est calculé.
    pub version_base: CommitNumber,
    /// Datastore écrit (`settings.target`).
    pub target: IdDatastore,
    /// Différence `norm(A)` → `norm(B)` (sert au résumé et à l'édition ; **pas** au commit du
    /// magasin, voir `apply_plan` étape 9).
    pub difference: Difference,
    /// Config voulue B telle que donnée ou construite (non normalisée, validée).
    pub desired: DataTree,
    /// Édition dont `load` est l'encodage.
    pub revision_sent: Edition,
    /// Octets exacts du contenu de `<config>` (compact, sans enveloppe). Vide si le plan est vide.
    pub load: Vec<u8>,
    /// Étapes dans l'ordre d'exécution. Vide si le plan est vide.
    pub steps: Vec<PlanStep>,
    /// Empreinte du plan.
    pub fingerprint: PlanFingerprint,
    /// `default-operation` écrit dans l'`edit-config` : `settings.default_operation` au calcul
    /// (ajout du contrat WP106 : le plan est autonome, ce que l'on envoie ne dépend pas des
    /// réglages présents plus tard). Fait partie de l'empreinte.
    pub default_operation: DefaultOperation,
    /// Empreinte du schéma de la copie et de la config voulue (ajout du contrat WP106). Fait partie
    /// de l'empreinte ; `apply_plan` refuse un schéma d'options différent.
    pub fingerprint_schema: SchemaFingerprint,
    /// Mode `with-defaults` utilisé pour normaliser au calcul (ajout du contrat WP106) ; la
    /// vérification (`CheckSync`, relecture) utilise **celui-ci**, pas celui des options. Fait
    /// partie de l'empreinte.
    pub defaults_mode: DefaultMode,
}

impl fmt::Debug for Plan {
    /// Identifiants, version, étapes, empreinte et **tailles** seulement (nombre de changements,
    /// nombre d'octets de la charge) : jamais le contenu de la configuration.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("id", &self.id)
            .field("equipement", &self.device)
            .field("version_base", &self.version_base)
            .field("cible", &self.target)
            .field("changements", &self.difference.changes().len())
            .field("octets_charge", &self.load.len())
            .field("etapes", &self.steps)
            .field("empreinte", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Plan {
    /// `true` si rien ne sera envoyé (`steps` vide).
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// assert_eq!(plan.is_empty(), plan.steps.is_empty());
    /// # }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Le « natif » : exactement [`Plan::load`], sans aucun reformatage (`NSO-TXN-DRYRUN-03`).
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// assert_eq!(plan.native(), plan.load.as_slice());
    /// # }
    /// ```
    pub fn native(&self) -> &[u8] {
        &self.load
    }

    /// Résumé lisible, une ligne par changement, mêmes règles et même texte que
    /// `nos_devices::drifts::DriftReport::text` (WP105 §4.2) appliquées à `difference` (la
    /// différence va ici de la copie vers la config voulue : `+` = sera créé sur l'équipement,
    /// `-` = sera supprimé) :
    ///
    /// - valeur modifiée : `- <path> = <former>` puis `+ <path> = <new_value>` ;
    /// - créé : une ligne `+ <path> = <value>` par feuille et par entrée de liste de feuilles du
    ///   sous-arbre, dans l'ordre de l'arbre ; un nœud sans feuille (conteneur à `presence`) :
    ///   `+ <path>` ;
    /// - supprimé : même règle avec `-` ;
    /// - déplacé : `> <path> : <prior> -> <after>` (`first`, `last`, `prior <entrée>`,
    ///   `after <entrée>`).
    ///
    /// Les changements sont triés par `DataPath::cmp` (ordre stable). Chaque ligne se termine par
    /// `\n`. Plan vide : `none change\n`. Aucune couleur, aucun en-tête. Déterministe.
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// // - /example-conf:conf/interface[name='eth0']/description = former
    /// // + /example-conf:conf/interface[name='eth0']/description = new_value
    /// print!("{}", plan.summary());
    /// # }
    /// ```
    pub fn summary(&self) -> String {
        if self.difference.is_empty() {
            return "aucun changement\n".to_owned();
        }
        let mut changes: Vec<_> = self.difference.changes().iter().collect();
        changes.sort_by(|a, b| a.path.cmp(&b.path));
        let mut text = String::new();
        for change in changes {
            match &change.kind {
                ChangeKind::ModifiedValue { prior, after } => {
                    text.push_str(&format!(
                        "- {} = {}\n+ {} = {}\n",
                        change.path,
                        prior.canonical_form(),
                        change.path,
                        after.canonical_form()
                    ));
                }
                ChangeKind::Created { content, .. } => {
                    write_sub_tree_summary(&mut text, content.view(), "+");
                }
                ChangeKind::Deleted { old, .. } => {
                    write_sub_tree_summary(&mut text, old.view(), "-");
                }
                ChangeKind::Moved { prior, after } => {
                    text.push_str(&format!(
                        "> {} : {} -> {}\n",
                        change.path,
                        position_text(prior),
                        position_text(after)
                    ));
                }
            }
        }
        text
    }

    /// Texte complet du plan (style `commit dry-run outformat native`, `NSO-TXN-DRYRUN-02`,
    /// `NSO-TXN-DRYRUN-04`), déterministe (ni identifiant de transaction ni date) :
    ///
    /// ```text
    /// équipement : r1
    /// version de base : 12
    /// empreinte : <64 chiffres hexadécimaux>
    /// étapes : lock candidate, edit-config candidate, validate candidate, commit, unlock candidate
    ///
    /// changements :
    /// <résumé, voir resume()>
    ///
    /// natif :
    /// <charge>
    /// ```
    ///
    /// Détails : item line empty sépare l'en-tête, `changes :` and `native :` ; les étapes sont
    /// séparées by `, ` (`étapes : none_one` purpose one plan empty) ; le native est current load décodée en
    /// UTF-8 (elle est valid by construction) suivie d'**one** `\n` ; purpose one plan empty current section
    /// `native :` est omise. Le text native est donc égal, byte purpose byte, à [`Plan::load`].
    ///
    /// ```no_run
    /// # fn exemple(plan: &nos_txn::plan::Plan) {
    /// let texte = plan.afficher();
    /// assert!(texte.starts_with("équipement : "));
    /// # }
    /// ```
    pub fn display(&self) -> String {
        let steps = if self.steps.is_empty() {
            "aucune".to_owned()
        } else {
            self.steps
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut text = format!(
            "équipement : {}\nversion de base : {}\nempreinte : {}\nétapes : {}\n\nchangements :\n{}",
            self.device,
            self.version_base,
            self.fingerprint,
            steps,
            self.summary()
        );
        if !self.load.is_empty() {
            text.push('\n');
            text.push_str("natif :\n");
            // Le codec produit toujours du UTF-8 valide.
            text.push_str(&String::from_utf8_lossy(&self.load));
            text.push('\n');
        }
        text
    }
}

/// Calcule le plan qui transforme la copie `base` (A, avec sa version) en `desired` (B), **sans
/// aucune entrée-sortie ni connexion** (pure, sauf le compteur de `IdTransaction::new`).
///
/// Les sept étapes du calcul, la normalisation, le plan vide, les étapes selon les réglages et
/// l'empreinte sont décrits dans la documentation du module. `base.tree` et `desired` doivent avoir
/// la même empreinte de schéma.
///
/// # Déterminisme (invariant P5)
///
/// Mêmes `(device, base, desired, settings)` : mêmes `load`, `steps`, `fingerprint`,
/// `difference` et `revision_sent`. Seul `id` change d'un appel à l'autre. L'ordre dans lequel B a
/// été construit n'a aucune influence (l'ordre des enfants d'un arbre est canonique, I5 de `nos-data`).
///
/// # Erreurs
///
/// [`TxnError::ValidationDenied`] (avec tous les chemins fautifs) ; [`TxnError::Data`]
/// (`SchemaDifferent`, encodage) ; [`TxnError::Device`] (`IncompatibleProfile` : cible `Candidate`
/// sans verrou, ou cible autre que `Candidate` et `Running`).
///
/// ```no_run
/// use nos_connect::profile::EffectiveSettings;
/// use nos_data::tree::DataTree;
/// use nos_store::engine::{ConfigStored, DeviceId};
/// use nos_txn::plan::compute_plan;
///
/// # fn exemple(a: &ConfigStored, b: &DataTree, settings: &EffectiveSettings)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let plan = compute_plan(&DeviceId::new("r1")?, a, b, settings)?;
/// println!("{}", plan.display());
/// # Ok(()) }
/// ```
pub fn compute_plan(
    device: &DeviceId,
    base: &ConfigStored,
    desired: &DataTree,
    settings: &EffectiveSettings,
) -> Result<Plan, TxnError> {
    validate(
        desired,
        &OptionsValidation {
            scope: Scope::Config,
        },
    )
    .map_err(TxnError::ValidationDenied)?;
    if base.fingerprint_schema != desired.fingerprint_schema() {
        return Err(TxnError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: base.fingerprint_schema,
                found: desired.fingerprint_schema(),
            },
        ));
    }
    if base.fingerprint_schema != base.tree.fingerprint_schema() {
        return Err(TxnError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: base.fingerprint_schema,
                found: base.tree.fingerprint_schema(),
            },
        ));
    }
    if settings.target != IdDatastore::Candidate && settings.target != IdDatastore::Running {
        return Err(profile_incompatible(
            device,
            format!("cible {} interdite en J1", settings.target.name()),
        ));
    }
    if settings.target == IdDatastore::Candidate && !settings.acquire_lock {
        return Err(profile_incompatible(
            device,
            "candidate exige un verrou en J1".to_owned(),
        ));
    }
    let mode = settings.defaults_mode;
    let (a, b) = if mode == DefaultMode::Explicit {
        (explicit_form(&base.tree), explicit_form(desired))
    } else {
        (reduced_form(&base.tree), reduced_form(desired))
    };
    let difference = diff(&a, &b).map_err(TxnError::Data)?;
    let revision_sent = difference.in_revision(settings.deletion);
    let load = encoder_edition_xml(&revision_sent, &EncodingOptions::default())
        .map_err(TxnError::Data)?
        .into_bytes();
    let steps = if difference.is_empty() {
        Vec::new()
    } else {
        let d = settings.target;
        let mut v = Vec::with_capacity(6);
        if settings.acquire_lock {
            v.push(PlanStep::LockAction(d));
        }
        v.push(PlanStep::CheckSync);
        v.push(PlanStep::Edit(d));
        if d == IdDatastore::Candidate {
            if settings.validate {
                v.push(PlanStep::Validate(d));
            }
            v.push(PlanStep::ValidateCandidate);
        }
        if settings.acquire_lock {
            v.push(PlanStep::Unlock(d));
        }
        v
    };
    let fingerprint = fingerprint_plan(device, base, settings, &steps, &load);
    Ok(Plan {
        id: IdTransaction::new(),
        device: device.clone(),
        version_base: base.version,
        target: settings.target,
        difference,
        desired: desired.clone(),
        revision_sent,
        load,
        steps,
        fingerprint,
        default_operation: settings.default_operation,
        fingerprint_schema: base.fingerprint_schema,
        defaults_mode: mode,
    })
}

/// Prépare un plan pour l'équipement `device` : ne se connecte pas.
///
/// 1. `inventory.obtain(device)` : absent → [`TxnError::UnknownDevice`] ; fiche illisible →
///    [`TxnError::Device`] ;
/// 2. `store.read_config(device, schema)` : `None` → [`TxnError::DeviceNotSynchronized`] ;
///    autre erreur (dont `SchemaIncompatible`) → [`TxnError::Storage`] ;
/// 3. B : `Wanted(b)` → `b` ; `Edition(e)` → copie de A puis
///    `apply_edition(.., DefaultOperation::Merge)` (erreur → [`TxnError::Data`]) ;
/// 4. [`compute_plan`] avec la version de la copie comme `version_base`.
///
/// Les erreurs de `nos-devices` et du magasin sont rangées **explicitement** dans `Device` et
/// `Storage` (aucun `From`).
///
/// Les `settings` viennent de l'appelant, qui les calcule sans connexion par
/// `Device::offline_settings(&profile)` (WP105 ; `UnknownCapabilities` tant qu'aucun `<hello>`
/// n'a été mémorisé : l'appelant range cette erreur dans [`TxnError::Device`]) ou, avec une
/// session ouverte, par `session.settings()`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::profile::EffectiveSettings;
/// use nos_data::tree::DataTree;
/// use nos_devices::inventory::Inventory;
/// use nos_store::engine::{DeviceId, Store};
/// use nos_txn::plan::{prepare_plan, ModificationTarget};
/// use nos_yang::context::YangContext;
///
/// # fn exemple(b: DataTree, store: &Store, schema: &Arc<YangContext>, settings: &EffectiveSettings)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let inventory = Inventory::on(store);
/// let plan = prepare_plan(
///     &DeviceId::new("r1")?,
///     ModificationTarget::Wanted(b),
///     &inventory,
///     store,
///     schema,
///     settings,
/// )?;
/// println!("{}", plan.summary());
/// # Ok(()) }
/// ```
pub fn prepare_plan(
    device: &DeviceId,
    target: ModificationTarget,
    inventory: &Inventory<'_>,
    store: &Store,
    schema: &Arc<YangContext>,
    settings: &EffectiveSettings,
) -> Result<Plan, TxnError> {
    if inventory
        .obtain(device)
        .map_err(|e| TxnError::Device(Box::new(e)))?
        .is_none()
    {
        return Err(TxnError::UnknownDevice {
            device: device.clone(),
        });
    }
    let base = store
        .read_config(device, schema)
        .map_err(TxnError::Storage)?
        .ok_or_else(|| TxnError::DeviceNotSynchronized {
            device: device.clone(),
        })?;
    let desired = match target {
        ModificationTarget::Wanted(tree) => tree,
        ModificationTarget::Edition(edition) => {
            let mut tree = base.tree.clone();
            apply_edition(&mut tree, &edition, DefaultOperation::Merge)
                .map_err(TxnError::Data)?;
            tree
        }
    };
    compute_plan(device, &base, &desired, settings)
}

fn profile_incompatible(device: &DeviceId, reason: String) -> TxnError {
    TxnError::Device(Box::new(
        nos_devices::errors::DeviceError::IncompatibleProfile {
            device: device.clone(),
            reason,
        },
    ))
}

fn add_length(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_le_bytes());
    h.update(bytes);
}

fn fingerprint_plan(
    device: &DeviceId,
    base: &ConfigStored,
    settings: &EffectiveSettings,
    steps: &[PlanStep],
    load: &[u8],
) -> PlanFingerprint {
    let mut h = Sha256::new();
    h.update(b"nos-txn-plan-v2");
    add_length(&mut h, device.as_str().as_bytes());
    h.update(base.version.0.to_le_bytes());
    add_length(&mut h, settings.target.name().as_bytes());
    add_length(&mut h, settings.default_operation.xml_name().as_bytes());
    add_length(&mut h, &base.fingerprint_schema.bytes());
    add_length(&mut h, settings.defaults_mode.parameter().as_bytes());
    h.update((steps.len() as u32).to_le_bytes());
    for step in steps {
        match step {
            PlanStep::LockAction(d) => {
                h.update([1]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::Edit(d) => {
                h.update([2]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::Validate(d) => {
                h.update([3]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::ValidateCandidate => h.update([4]),
            PlanStep::Unlock(d) => {
                h.update([5]);
                add_length(&mut h, d.name().as_bytes());
            }
            PlanStep::CheckSync => h.update([6]),
        }
    }
    add_length(&mut h, load);
    PlanFingerprint::from_bytes(h.finalize().into())
}

fn write_sub_tree_summary(out: &mut String, node: NodeView<'_>, signed: &str) {
    if let Some(value) = node.value() {
        out.push_str(&format!(
            "{signed} {} = {}\n",
            node.path(),
            value.canonical_form()
        ));
    }
    let children = node.children();
    if children.is_empty() && node.value().is_none() {
        out.push_str(&format!("{signed} {}\n", node.path()));
    }
    for child in children {
        write_sub_tree_summary(out, child, signed);
    }
}

fn position_text(position: &Position) -> String {
    match position {
        Position::First => "premier".to_owned(),
        Position::Last => "dernier".to_owned(),
        Position::Before(predicate) => format!("avant {}", predicate_path(predicate)),
        Position::After(predicate) => format!("apres {}", predicate_path(predicate)),
    }
}

fn predicate_path(predicate: &nos_data::path::Predicate) -> String {
    use nos_data::path::Step;
    let path = nos_data::path::DataPath::root().join(Step {
        module: None,
        name: "x".to_owned(),
        predicate: predicate.clone(),
    });
    path.to_string().trim_start_matches("/x").to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_accepts_uppercase_and_refuses_invalid_formats() {
        let text = "AB".repeat(32);
        let fingerprint: PlanFingerprint = text.parse().expect("empreinte hexadécimale valide");
        assert_eq!(fingerprint.to_string(), "ab".repeat(32));
        assert!(matches!(
            "abc".parse::<PlanFingerprint>(),
            Err(TxnError::InvalidFingerprint { .. })
        ));
        assert!(matches!(
            "zz".repeat(32).parse::<PlanFingerprint>(),
            Err(TxnError::InvalidFingerprint { .. })
        ));
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn summary_position_displays_list_predicates() {
        use nos_data::path::Predicate;

        let prior = Position::Before(Predicate::Keys(vec![("id".to_owned(), "a'b".to_owned())]));
        assert_eq!(position_text(&prior), "avant [id=\"a'b\"]");
        assert_eq!(position_text(&Position::First), "premier");
        assert_eq!(position_text(&Position::Last), "dernier");
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn insertion_list_encodes_key_with_apostrophe() {
        let yang = r#"module quote-key { yang-version 1.1; namespace "urn:test:quote-key"; prefix qk;
            list entree {
                key "k1 k2"; ordered-by user;
                leaf k1 { type string; }
                leaf k2 { type string; }
                leaf valeur { type string; }
            }
        }"#;
        let schema = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .expect("module YANG valide")
            .compile()
            .expect("schéma YANG valide");
        let schema = Arc::new(schema);
        let schema = Arc::clone(&schema);
        let mut base = DataTree::new(Arc::clone(&schema));
        for (k1, k2, value) in [("a'b", "second", "stable")] {
            for (leaf, content) in [("k1", k1), ("k2", k2), ("valeur", value)] {
                let path = nos_data::path::DataPath::parse(&format!(
                    "/quote-key:entree[k1=\"{k1}\"][k2='{k2}']/{leaf}"
                ))
                .expect("chemin de base valide");
                base.define_text(&path, content)
                    .expect("valeur de base valide");
            }
        }
        let mut target = DataTree::new(Arc::clone(&schema));
        for (k1, k2, value) in [("nouvelle", "cle", "nouveau"), ("a'b", "second", "stable")] {
            for (leaf, content) in [("k1", k1), ("k2", k2), ("valeur", value)] {
                let path = nos_data::path::DataPath::parse(&format!(
                    "/quote-key:entree[k1=\"{k1}\"][k2='{k2}']/{leaf}"
                ))
                .expect("chemin de cible valide");
                target
                    .define_text(&path, content)
                    .expect("valeur de cible valide");
            }
        }
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let stored = ConfigStored {
            fingerprint_schema: schema.fingerprint(),
            tree: base,
            version: CommitNumber(1),
        };
        let id = DeviceId::new("quote").expect("identifiant valide");
        let plan = compute_plan(&id, &stored, &target, &settings)
            .expect("le plan encode les clés contenant une apostrophe");
        let xml = std::str::from_utf8(&plan.load).expect("XML UTF-8 valide");
        assert!(
            xml.contains("yang:key=\"[k1=&quot;a'b&quot;][k2='second']\""),
            "{xml}"
        );
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn public_plan_representations_cover_their_variants() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module affichage { yang-version 1.1; namespace \"urn:test:affichage\"; prefix a; leaf nom { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compile()
                .expect("schéma YANG valide"),
        );
        let desired = DataTree::new(Arc::clone(&schema));
        let edition = Edition::new_value(Arc::clone(&schema));
        let debug_wanted = format!("{:?}", ModificationTarget::Wanted(desired));
        let debug_edition = format!("{:?}", ModificationTarget::Edition(edition));
        assert!(debug_wanted.contains("Voulue"));
        assert!(debug_edition.contains("Edition"));

        let steps = [
            (
                PlanStep::LockAction(IdDatastore::Candidate),
                "lock",
                LOCK_SCOPE,
            ),
            (
                PlanStep::CheckSync,
                "get-config",
                SYNC_CONTROL_SCOPE,
            ),
            (
                PlanStep::Edit(IdDatastore::Running),
                "edit-config",
                SEND_SCOPE,
            ),
            (
                PlanStep::Validate(IdDatastore::Candidate),
                "validate",
                VALIDATION_SCOPE,
            ),
            (PlanStep::ValidateCandidate, "commit", COMMIT_SCOPE),
            (
                PlanStep::Unlock(IdDatastore::Running),
                "unlock",
                UNLOCK_SCOPE,
            ),
        ];
        for (step, operation, scope) in steps {
            assert_eq!(step.operation_netconf(), operation);
            assert_eq!(step.scope(), scope);
            assert!(!step.to_string().is_empty());
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn effect_point_index_chooses_commit_or_edit_running() {
        assert_eq!(
            effect_point_index(&[
                PlanStep::Edit(IdDatastore::Running),
                PlanStep::ValidateCandidate,
            ]),
            Some(1)
        );
        assert_eq!(
            effect_point_index(&[PlanStep::Edit(IdDatastore::Candidate)]),
            None
        );
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn positions_after_and_empty_subtree_are_readable() {
        use nos_data::path::Predicate;

        assert_eq!(
            position_text(&Position::After(Predicate::Keys(vec![(
                "id".to_owned(),
                "7".to_owned(),
            )]))),
            "apres [id='7']"
        );
        let schema = ContextBuilder::new()
            .add_module_text(
                "module presence { yang-version 1.1; namespace \"urn:test:presence\"; prefix p; container marque { presence \"active\"; } }",
                FormatSource::Yang,
            )
            .expect("module YANG valide")
            .compile()
            .expect("schéma YANG valide");
        let mut tree = DataTree::new(Arc::new(schema));
        let path = nos_data::path::DataPath::parse("/presence:marque")
            .expect("chemin de conteneur valide");
        tree.create(&path).expect("conteneur presence créé");
        let mut summary = String::new();
        write_sub_tree_summary(&mut summary, tree.roots()[0], "+");
        assert_eq!(summary, "+ /presence:marque\n");
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn fingerprint_exposes_bytes_and_plan_summarizes_deletion() {
        let fingerprint = PlanFingerprint::from_bytes([0x5a; 32]);
        assert_eq!(fingerprint.bytes(), &[0x5a; 32]);

        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module resume-suppression { yang-version 1.1; namespace \"urn:test:resume-suppression\"; prefix rs; leaf nom { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compile()
                .expect("schéma YANG valide"),
        );
        let path = nos_data::path::DataPath::parse("/resume-suppression:nom")
            .expect("chemin de feuille valide");
        let mut base = DataTree::new(Arc::clone(&schema));
        base.define_text(&path, "ancien")
            .expect("valeur de base valide");
        let desired = DataTree::new(Arc::clone(&schema));
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let stored = ConfigStored {
            fingerprint_schema: schema.fingerprint(),
            tree: base,
            version: CommitNumber(2),
        };
        let plan = compute_plan(
            &DeviceId::new("resume").expect("identifiant valide"),
            &stored,
            &desired,
            &settings,
        )
        .expect("calcul du plan valide");
        assert_eq!(plan.summary(), "- /resume-suppression:nom = ancien\n");
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn computation_refuses_both_forms_of_inconsistent_schema() {
        let schema_a = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module schema-a { yang-version 1.1; namespace \"urn:test:schema-a\"; prefix a; leaf valeur { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG A valide")
                .compile()
                .expect("schéma A valide"),
        );
        let schema_b = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module schema-b { yang-version 1.1; namespace \"urn:test:schema-b\"; prefix b; leaf valeur { type string; } }",
                    FormatSource::Yang,
                )
                .expect("module YANG B valide")
                .compile()
                .expect("schéma B valide"),
        );
        let base_a = DataTree::new(Arc::clone(&schema_a));
        let desired_a = DataTree::new(Arc::clone(&schema_a));
        let desired_b = DataTree::new(Arc::clone(&schema_b));
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let id = DeviceId::new("schema").expect("identifiant valide");
        let base_stored = ConfigStored {
            fingerprint_schema: schema_a.fingerprint(),
            tree: base_a.clone(),
            version: CommitNumber(1),
        };
        assert!(matches!(
            compute_plan(&id, &base_stored, &desired_b, &settings),
            Err(TxnError::Data(
                nos_data::errors::DataError::SchemaDifferent { .. }
            ))
        ));

        let tree_b = DataTree::new(Arc::clone(&schema_b));
        let fingerprint_incoherent = ConfigStored {
            fingerprint_schema: schema_a.fingerprint(),
            tree: tree_b,
            version: CommitNumber(1),
        };
        assert!(matches!(
            compute_plan(&id, &fingerprint_incoherent, &desired_a, &settings),
            Err(TxnError::Data(
                nos_data::errors::DataError::SchemaDifferent { .. }
            ))
        ));
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[test]
    fn summary_signals_move_of_user_ordered_entry() {
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(
                    "module resume-ordre { yang-version 1.1; namespace \"urn:test:resume-ordre\"; prefix ro; list regle { key id; ordered-by user; leaf id { type uint32; } leaf action { type string; } } }",
                    FormatSource::Yang,
                )
                .expect("module YANG valide")
                .compile()
                .expect("schéma YANG valide"),
        );
        let mut base = DataTree::new(Arc::clone(&schema));
        let mut desired = DataTree::new(Arc::clone(&schema));
        for id in [1, 2, 3] {
            for tree in [&mut base, &mut desired] {
                for (leaf, value) in [("id", id.to_string()), ("action", "ok".to_owned())] {
                    let path = nos_data::path::DataPath::parse(&format!(
                        "/resume-ordre:regle[id='{id}']/{leaf}"
                    ))
                    .expect("chemin de donnée valide");
                    tree
                        .define_text(&path, &value)
                        .expect("valeur valide");
                }
            }
        }
        let entry = nos_data::path::DataPath::parse("/resume-ordre:regle[id='3']")
            .expect("chemin de liste valide");
        desired
            .place(&entry, Position::First)
            .expect("déplacement en tête valide");
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: nos_data::merge::Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Reduce,
            read_filters: Vec::new(),
        };
        let stored = ConfigStored {
            fingerprint_schema: schema.fingerprint(),
            tree: base,
            version: CommitNumber(3),
        };
        let plan = compute_plan(
            &DeviceId::new("ordre").expect("identifiant valide"),
            &stored,
            &desired,
            &settings,
        )
        .expect("calcul du plan valide");
        assert!(plan.summary().contains("> /resume-ordre:regle[id='3'] :"));
    }
}
