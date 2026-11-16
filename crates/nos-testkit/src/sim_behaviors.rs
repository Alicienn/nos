//! Réglages du simulateur : latence, pannes, particularités, générateur de configuration.
//!
//! Contrat de WP016 et extensions J2 de WP223. Aucune particularité de marque n'est écrite
//! en dur : elles viennent de fichiers de comportements (YAML).

use std::time::Duration;

use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::sim_netconf::{ConfigSimulator, VersionBase};
use crate::sim_store::{
    LightPath, ListDefinition, NS_NETCONF_BASE, NodeXml, LightSchema, TagError,
};

/// Générateur pseudo-aléatoire déterministe, sans dépendance externe.
///
/// Même graine, même suite de valeurs.
#[derive(Debug, Clone)]
pub struct Random {
    state: u64,
}

impl Random {
    /// Crée un générateur à partir d'une graine.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Random;
    /// let _a = Random::new(42);
    /// ```
    pub fn new(seed: u64) -> Random {
        Random { state: seed }
    }

    /// Valeur suivante de la suite.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Random;
    /// let mut a = Random::new(42);
    /// let mut b = Random::new(42);
    /// assert_eq!(a.next(), b.next());
    /// ```
    pub fn next(&mut self) -> u64 {
        // SplitMix64 : accepte toute graine (y compris 0) et donne une suite variée.
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Valeur suivante ramenée dans l'intervalle fermé `[min, max]`.
    ///
    /// Si `min > max`, les bornes sont échangées.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Random;
    /// let mut a = Random::new(1);
    /// let v = a.between(5, 10);
    /// assert!((5..=10).contains(&v));
    /// ```
    pub fn between(&mut self, min: u64, max: u64) -> u64 {
        let (min, max) = if min > max { (max, min) } else { (min, max) };
        let drift = u128::from(max - min) + 1;
        let offset = u128::from(self.next()) % drift;
        // `offset < drift <= 2^64` : la conversion ne peut pas échouer.
        min.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX))
    }
}

/// Latence ajoutée avant chaque réponse. `Default` (dérivé) : aucune latence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Latency {
    /// Délai fixe.
    pub fixed: Duration,
    /// Gigue : un délai tiré entre 0 et cette valeur est ajouté.
    pub jitter: Duration,
    /// Délai ajouté par Kio de réponse.
    pub by_kio: Duration,
}

impl Latency {
    /// Calcule le délai pour une réponse de `bytes_size` octets.
    ///
    /// Résultat : `fixed` + gigue tirée avec `random` + `by_kio` pour chaque Kio entamé. La
    /// gigue est tirée dans `[0, jitter]` (en nanosecondes) ; sans gigue, `random` n'est pas
    /// consommé. Le calcul **sature** à `Duration::MAX` au lieu de déborder.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::{Random, Latency};
    /// let mut random = Random::new(7);
    /// let d = Latency::default().compute(2048, &mut random);
    /// assert!(d.is_zero());
    /// ```
    pub fn compute(&self, bytes_size: usize, random: &mut Random) -> Duration {
        let jitter = if self.jitter.is_zero() {
            Duration::ZERO
        } else {
            let nanos = u64::try_from(self.jitter.as_nanos()).unwrap_or(u64::MAX);
            Duration::from_nanos(random.between(0, nanos))
        };
        let kio = u32::try_from(bytes_size.div_ceil(1024)).unwrap_or(u32::MAX);
        self.fixed
            .saturating_add(jitter)
            .saturating_add(self.by_kio.saturating_mul(kio))
    }
}

/// Quand une panne se déclenche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    /// À chaque occasion : à chaque RPC reçu, sauf si l'effet est `RefuseConnection`
    /// (alors à chaque connexion).
    Always,
    /// Après `n` RPC normaux : le `n+1`-ième déclenche. Le compteur est **par simulateur**
    /// (toutes sessions confondues), pas par connexion.
    AfterMessages(u64),
    /// Sur une opération choisie, désignée par son nom local (`commit`, `edit-config`...).
    ///
    /// C'est l'injection d'erreurs sur une opération, avec l'effet `RpcError`. Les étapes
    /// précises d'une opération (« après réception du `commit`, avant la réponse ») arrivent
    /// en J2 (WP203, WP223).
    Operation(String),
    /// Après `n` connexions acceptées (compteur par simulateur) : la `n+1`-ième déclenche,
    /// au moment de la connexion.
    AfterConnections(u64),
    /// **J2 (WP203)** : à une étape précise du traitement d'une opération (`commit`, `edit-config`...) :
    /// `FailuresState::on_step`. L'effet est appliqué à ce moment-là, une fois que le magasin a (ou n'a
    /// pas encore) changé selon l'étape. YAML : `declencheur: {etape: {operation: commit, etape:
    /// applique}}`.
    Step {
        /// Nom local de l'opération.
        operation: String,
        /// Étape visée.
        step: OperationStep,
    },
}

/// Ce que fait une panne quand elle se déclenche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Coupe la connexion TCP sans fermeture propre.
    CutConnection,
    /// Ne répond pas, mais garde la connexion ouverte.
    Silent,
    /// Répond par une `<rpc-error>` de `error-type` `protocol`, de sévérité `error`, avec
    /// ce `tag` et ce `message`, au lieu du traitement normal (le magasin n'est pas modifié).
    RpcError {
        /// Code `error-tag` renvoyé.
        tag: TagError,
        /// Texte de `error-message`.
        message: String,
    },
    /// Attend avant de répondre.
    Timeout(Duration),
    /// Refuse la connexion (à l'ouverture de la session).
    RefuseConnection,
    /// Répond normalement, puis ferme la connexion.
    CloseAfterResponse,
}

/// Nombre de déclenchements d'une panne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repetition {
    /// Une seule fois, puis la panne est épuisée.
    Once,
    /// À chaque fois que le déclencheur est vrai.
    Always,
}

/// Une panne : un déclencheur, un effet, une répétition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// Quand la panne se déclenche.
    pub trigger: Trigger,
    /// Ce qui se passe.
    pub effect: Effect,
    /// Combien de fois.
    pub repetition: Repetition,
}

/// Suivi de l'état des pannes d'un simulateur (compteurs de messages, de connexions).
#[derive(Debug, Clone)]
pub struct FailuresState {
    outages: Vec<FailureTracking>,
    messages: u64,
    connections: u64,
}

/// Une panne et son état d'épuisement.
#[derive(Debug, Clone)]
struct FailureTracking {
    failure: Failure,
    exhausted: bool,
}

impl FailuresState {
    /// Crée le suivi pour une liste de pannes.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let _e = FailuresState::new(&[]);
    /// ```
    pub fn new(outages: &[Failure]) -> FailuresState {
        FailuresState {
            outages: outages
                .iter()
                .map(|p| FailureTracking {
                    failure: p.clone(),
                    exhausted: false,
                })
                .collect(),
            messages: 0,
            connections: 0,
        }
    }

    /// À appeler à chaque connexion : renvoie l'effet à appliquer, s'il y en a un. Les pannes
    /// concernées sont celles de déclencheur `AfterConnections` et celles de déclencheur
    /// `Always` avec l'effet `RefuseConnection`. Compte la connexion.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_connection().is_none());
    /// ```
    pub fn on_connection(&mut self) -> Option<Effect> {
        let prior = self.connections;
        self.connections = self.connections.saturating_add(1);
        self.first_one(|d, e| match d {
            Trigger::AfterConnections(n) => prior >= *n,
            Trigger::Always => *e == Effect::RefuseConnection,
            _ => false,
        })
    }

    /// À appeler à chaque RPC reçu, avec le nom local de l'opération : renvoie l'effet à
    /// appliquer, s'il y en a un. Les pannes concernées sont celles de déclencheur
    /// `AfterMessages`, `Operation` et `Always` (hors `RefuseConnection`). Compte le
    /// message. Si plusieurs pannes se déclenchent, la première de la liste l'emporte ; une
    /// panne `Once` est épuisée dès qu'elle est renvoyée.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::FailuresState;
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_message("commit").is_none());
    /// ```
    pub fn on_message(&mut self, operation: &str) -> Option<Effect> {
        let prior = self.messages;
        self.messages = self.messages.saturating_add(1);
        self.first_one(|d, e| match d {
            Trigger::Always => *e != Effect::RefuseConnection,
            Trigger::AfterMessages(n) => prior >= *n,
            Trigger::Operation(name) => name == operation,
            Trigger::AfterConnections(_) | Trigger::Step { .. } => false,
        })
    }

    /// **J2 (WP203)** : à appeler à chaque étape de chaque opération ; rend l'effet d'une panne
    /// `Trigger::Step { operation, step }` correspondante et non épuisée (`Once` s'épuise ici).
    /// Ne compte aucun message (le compteur d'`AfterMessages` ne bouge pas) et ne déclenche jamais les
    /// autres déclencheurs.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::{OperationStep, FailuresState};
    /// let mut e = FailuresState::new(&[]);
    /// assert!(e.on_step("commit", OperationStep::Applied).is_none());
    /// ```
    pub fn on_step(&mut self, operation: &str, step: OperationStep) -> Option<Effect> {
        self.first_one(|trigger, _| matches!(trigger, Trigger::Step { operation: name, step: target } if name == operation && *target == step))
    }
}

impl FailuresState {
    /// Première panne non épuisée dont le déclencheur est vrai ; une panne `Once` est
    /// épuisée dès qu'elle est renvoyée.
    fn first_one(&mut self, triggers: impl Fn(&Trigger, &Effect) -> bool) -> Option<Effect> {
        let tracked = self
            .outages
            .iter_mut()
            .find(|s| !s.exhausted && triggers(&s.failure.trigger, &s.failure.effect))?;
        if tracked.failure.repetition == Repetition::Once {
            tracked.exhausted = true;
        }
        Some(tracked.failure.effect.clone())
    }
}

/// Particularités d'un équipement imitées par le simulateur. `Default` (dérivé) : aucune.
///
/// Chaque champ `Some`/non vide remplace la valeur de la configuration du simulateur.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Quirks {
    /// Remplace les capacités supplémentaires annoncées.
    pub capabilities: Option<Vec<String>>,
    /// Remplace les versions de base annoncées.
    pub versions_base: Option<Vec<VersionBase>>,
    /// Remplace `with_candidate`.
    pub with_candidate: Option<bool>,
    /// Remplace `running_modifiable`.
    pub running_modifiable: Option<bool>,
    /// Préfixe d'espace de noms utilisé dans les réponses (`<nc:rpc-reply>`).
    pub prefix_response: Option<String>,
    /// Attributs ajoutés à chaque `<rpc-reply>` (paires nom, valeur).
    pub attributes_response: Vec<(String, String)>,
}

impl Quirks {
    /// Applique les particularités à une configuration de simulateur.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Quirks;
    /// use nos_testkit::sim_netconf::{Authentication, ConfigSimulator};
    /// let mut config = ConfigSimulator::new_value(
    ///     "sim-00001",
    ///     Authentication::PublicKeys { user: "u".into(), openssh_keys: vec![] },
    /// );
    /// Quirks::default().apply(&mut config);
    /// ```
    pub fn apply(&self, config: &mut ConfigSimulator) {
        if let Some(capabilities) = &self.capabilities {
            config.capabilities_additional.clone_from(capabilities);
        }
        if let Some(versions) = &self.versions_base {
            config.versions_base.clone_from(versions);
        }
        if let Some(value) = self.with_candidate {
            config.with_candidate = value;
        }
        if let Some(value) = self.running_modifiable {
            config.running_modifiable = value;
        }
    }
}

/// Étape précise du traitement d'une opération par le simulateur (J2, WP203) : permet une panne
/// **entre** deux moments d'une même opération (par exemple coupure après l'application d'un `commit`
/// et avant sa réponse). YAML : `received`, `applied`, `avant_reponse`.
///
/// | Étape | Moment | Effet de la panne sur le magasin |
/// |---|---|---|
/// | `Received` | message reçu, **rien appliqué** | inchangé |
/// | `Applied` | opération **appliquée** au magasin, réponse pas encore construite | modifié |
/// | `BeforeResponse` | réponse construite, **pas encore envoyée** | modifié |
///
/// ```
/// use nos_testkit::sim_behaviors::OperationStep;
///
/// assert_ne!(OperationStep::Received, OperationStep::Applied);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationStep {
    /// Après réception, avant tout traitement.
    Received,
    /// Après application au magasin, avant la réponse.
    Applied,
    /// Réponse prête, avant l'envoi.
    BeforeResponse,
}

/// Réglages J2 du simulateur qui ne tiennent pas dans [`Quirks`] (dont les littéraux des tests
/// de J1 ne doivent pas casser). `None` : valeur de la configuration (voir `ConfigSimulator`).
/// YAML, sous `quirks` : `with_confirmed_commit`, `with_validate`, `ignore_timer`.
///
/// ```
/// use nos_testkit::sim_behaviors::QuirksJ2;
///
/// assert_eq!(QuirksJ2::default().with_validate, None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuirksJ2 {
    /// Annonce et gère `:confirmed-commit:1.1` (`persist`, `persist-id`, `cancel-commit`).
    pub with_confirmed_commit: Option<bool>,
    /// Annonce et gère `:validate:1.1`.
    pub with_validate: Option<bool>,
    /// Le minuteur d'un commit confirmé **ne revient jamais** (équipement qui ne se remet pas en
    /// arrière tout seul : sert aux tests de reprise).
    pub ignore_timer: Option<bool>,
}

impl QuirksJ2 {
    /// Applique ces réglages à une configuration de simulateur (les `None` ne changent rien).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_testkit::sim_behaviors::QuirksJ2, c: &mut nos_testkit::sim_netconf::ConfigSimulator) {
    /// p.apply(c);
    /// # }
    /// ```
    pub fn apply(&self, config: &mut ConfigSimulator) {
        if let Some(active) = self.with_confirmed_commit {
            config.confirmed_commit_version = if active {
                crate::sim_netconf::ConfirmedCommitVersion::V1_1
            } else {
                crate::sim_netconf::ConfirmedCommitVersion::NoneEntry
            };
            config.with_confirmed_commit = active;
        }
        if let Some(active) = self.with_validate {
            config.with_validate = active;
        }
        if let Some(ignore) = self.ignore_timer {
            config.ignore_timer = ignore;
        }
    }
}

/// Ensemble des réglages d'un simulateur. `Default` (dérivé) : neutre.
///
/// Neutre = aucune latence, aucune panne, aucune particularité, graine 0.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Behaviors {
    /// Latence des réponses.
    pub latency: Latency,
    /// Pannes à injecter.
    pub outages: Vec<Failure>,
    /// Particularités imitées.
    pub quirks: Quirks,
    /// Graine de l'aléa (gigue).
    pub seed: u64,
}

impl Behaviors {
    /// Lit des comportements **et** les réglages J2 (`QuirksJ2`) d'un même YAML. Mêmes clés
    /// que [`Behaviors::from_yaml`] plus, sous `quirks`, `with_confirmed_commit`,
    /// `with_validate`, `ignore_timer` (booléens).
    ///
    /// `from_yaml` de J1 garde sa signature ; **à partir de WP223 il accepte aussi** le déclencheur
    /// `trigger: {step: {operation: commit, step: applied}}` (valeur de `Trigger::Step`) ;
    /// il refuse toujours les clés J2 de `quirks` (J1 intact).
    ///
    /// # Erreurs
    ///
    /// [`BehaviorsError::Yaml`] ou [`BehaviorsError::DataValue`] (`step: middle`, opération
    /// vide, booléen mal écrit : le champ fautif est nommé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Behaviors;
    ///
    /// let r = Behaviors::from_yaml_j2("quirks:\n  avec_confirmed_commit: false\n");
    /// assert!(r.is_ok());
    /// ```
    pub fn from_yaml_j2(
        text: &str,
    ) -> Result<(Behaviors, QuirksJ2), BehaviorsError> {
        let value: Value = yaml_serde::from_str(text).map_err(|e| BehaviorsError::Yaml {
            message: e.to_string(),
        })?;
        if value.is_null() {
            return Ok((Behaviors::default(), QuirksJ2::default()));
        }
        let root = table(&value, "(racine)")?;
        verify_keys(
            root,
            "(racine)",
            &["graine", "latence", "pannes", "quirks"],
        )?;
        let mut behaviors = Behaviors::default();
        if let Some(v) = root.get("graine") {
            behaviors.seed = integer(v, "graine")?;
        }
        if let Some(v) = root.get("latence") {
            behaviors.latency = read_latency(v)?;
        }
        if let Some(v) = root.get("pannes") {
            behaviors.outages = read_failures(v)?;
        }
        let mut j2 = QuirksJ2::default();
        if let Some(v) = root.get("quirks") {
            if v.is_null() {
                return Ok((behaviors, j2));
            }
            let t = table(v, "quirks")?;
            verify_keys(
                t,
                "quirks",
                &[
                    "capacites",
                    "versions_base",
                    "avec_candidate",
                    "running_modifiable",
                    "prefixe_reponse",
                    "attributs_reponse",
                    "avec_confirmed_commit",
                    "avec_validate",
                    "ignorer_minuteur",
                ],
            )?;
            let mut standard = Mapping::new();
            for (k, value) in t {
                if !matches!(
                    k.as_str(),
                    Some("avec_confirmed_commit" | "avec_validate" | "ignorer_minuteur")
                ) {
                    standard.insert(k.clone(), value.clone());
                }
            }
            behaviors.quirks = read_quirks(&Value::Mapping(standard))?;
            if let Some(v) = t.get("avec_confirmed_commit") {
                j2.with_confirmed_commit =
                    Some(boolean(v, "particularites.avec_confirmed_commit")?);
            }
            if let Some(v) = t.get("avec_validate") {
                j2.with_validate = Some(boolean(v, "particularites.avec_validate")?);
            }
            if let Some(v) = t.get("ignorer_minuteur") {
                j2.ignore_timer = Some(boolean(v, "particularites.ignorer_minuteur")?);
            }
        }
        Ok((behaviors, j2))
    }

    /// Lit des comportements au format YAML.
    ///
    /// Clés fixées : `seed`, `latency` (`fixe_ms`, `gigue_ms`, `par_kio_ms`), `outages`
    /// (`trigger`, `effect`, `repetition`), `quirks` (`capabilities`,
    /// `versions_base`, `with_candidate`, `running_modifiable`, `prefix_response`,
    /// `attributes_response`). Toute clé absente prend la valeur neutre. Le `tag` d'une
    /// erreur RPC utilise les textes de l'annexe A de RFC 6241. Détail dans le contrat.
    ///
    /// # Erreurs
    ///
    /// [`BehaviorsError::Yaml`] (YAML invalide) ou [`BehaviorsError::DataValue`]
    /// (valeur inconnue : tag, version de base, déclencheur...).
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::Behaviors;
    /// let c = Behaviors::from_yaml("graine: 7\nlatence:\n  fixe_ms: 20\n");
    /// assert!(c.is_ok());
    /// ```
    pub fn from_yaml(text: &str) -> Result<Behaviors, BehaviorsError> {
        let value: Value = yaml_serde::from_str(text).map_err(|e| BehaviorsError::Yaml {
            message: e.to_string(),
        })?;
        if value.is_null() {
            return Ok(Behaviors::default());
        }
        let root = table(&value, "(racine)")?;
        verify_keys(
            root,
            "(racine)",
            &["graine", "latence", "pannes", "quirks"],
        )?;
        let mut outcome = Behaviors::default();
        if let Some(v) = root.get("graine") {
            outcome.seed = integer(v, "graine")?;
        }
        if let Some(v) = root.get("latence") {
            outcome.latency = read_latency(v)?;
        }
        if let Some(v) = root.get("pannes") {
            outcome.outages = read_failures(v)?;
        }
        if let Some(v) = root.get("quirks") {
            outcome.quirks = read_quirks(v)?;
        }
        Ok(outcome)
    }
}

/// Erreur de lecture d'un fichier de comportements.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BehaviorsError {
    /// Le YAML est invalide.
    #[error("comportements : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Une valeur n'est pas permise.
    #[error("comportements : champ « {field} » : {reason}")]
    DataValue {
        /// Le champ fautif.
        field: String,
        /// Pourquoi la valeur est refusée.
        reason: String,
    },
}

/// Générateur de configuration synthétique, de taille réglable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigGenerator {
    /// Nombre de lignes visé (lignes de `NodeXml::serialize_indented`).
    pub target_lines: usize,
    /// Graine : même graine, même sortie.
    pub seed: u64,
}

impl ConfigGenerator {
    /// Génère une configuration et son schéma léger.
    ///
    /// La configuration est un élément `<data>` (espace de noms de base NETCONF) prêt pour
    /// `ConfigSimulator.config_initial` (après `Arc::new`).
    ///
    /// Espace de noms : `urn:nosopensource:testkit:synthetique`. Le nombre de lignes de
    /// `serialize_indented` est compris entre `target_lines` et `target_lines + 9`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_behaviors::ConfigGenerator;
    /// let (config, _schema) = ConfigGenerator { target_lines: 1000, seed: 1 }.generate();
    /// assert!(config.serialize_indented().lines().count() >= 1000);
    /// ```
    pub fn generate(&self) -> (NodeXml, LightSchema) {
        let config = NodeXml::element(Some(NS_NETCONF_BASE), "data");
        let schema = LightSchema {
            lists: vec![ListDefinition {
                path: LightPath {
                    segments: vec![
                        (Some(NS_SYNTHETIC.to_string()), "interfaces".to_string()),
                        (Some(NS_SYNTHETIC.to_string()), "interface".to_string()),
                    ],
                },
                keys: vec!["name".to_string()],
            }],
            leaf_lists: Vec::new(),
        };
        // 0 et 1 : configuration vide (une ligne).
        if self.target_lines <= 1 {
            return (config, schema);
        }
        // `<data>` + `<interfaces>` = 4 lignes ; une entrée de `f` feuilles en prend `2 + f`.
        // Une entrée minimale (une feuille, 3 lignes) est toujours présente : de 2 à 7 lignes
        // demandées, le résultat en a 7 (dépassement au plus de 5).
        let remains = self.target_lines.saturating_sub(4);
        let full_entries = remains / LINES_FULL_ENTRY;
        let residue = remains % LINES_FULL_ENTRY;
        let mut leaves = vec![FULL_ENTRY_LEAVES; full_entries];
        match residue {
            0 if full_entries > 0 => {}
            // Une entrée de `residue - 2` feuilles tombe juste.
            3..=5 => leaves.push(residue - 2),
            // 1 ou 2 lignes manquantes (ou rien du tout) : entrée minimale.
            _ => leaves.push(1),
        }
        let mut random = Random::new(self.seed);
        let mut list = NodeXml::element(Some(NS_SYNTHETIC), "interfaces");
        for (rank, count) in leaves.into_iter().enumerate() {
            list = list.with_child(entry(rank + 1, count, &mut random));
        }
        (config.with_child(list), schema)
    }
}

/// Espace de noms de la configuration synthétique.
const NS_SYNTHETIC: &str = "urn:nosopensource:testkit:synthetique";
/// Feuilles d'une entrée complète : `name`, `mtu`, `description`, `active`.
const FULL_ENTRY_LEAVES: usize = 4;
/// Lignes d'une entrée complète (ouverture, fermeture, feuilles).
const LINES_FULL_ENTRY: usize = FULL_ENTRY_LEAVES + 2;

/// Entrée de la liste `interface` ayant `leaves` feuilles (au moins la clé `name`).
fn entry(number_value: usize, leaves: usize, random: &mut Random) -> NodeXml {
    let ns = Some(NS_SYNTHETIC);
    let mut node = NodeXml::element(ns, "interface")
        .with_child(NodeXml::element(ns, "name").with_text(&format!("if-{number_value:06}")));
    if leaves > 1 {
        let mtu = random.between(576, 9216);
        node = node.with_child(NodeXml::element(ns, "mtu").with_text(&mtu.to_string()));
    }
    if leaves > 2 {
        let description = format!("liaison-{:08x}", random.between(0, u64::from(u32::MAX)));
        node = node.with_child(NodeXml::element(ns, "description").with_text(&description));
    }
    if leaves > 3 {
        let active = if random.between(0, 1) == 0 {
            "false"
        } else {
            "true"
        };
        node = node.with_child(NodeXml::element(ns, "actif").with_text(active));
    }
    node
}

fn invalid(field: &str, reason: impl Into<String>) -> BehaviorsError {
    BehaviorsError::DataValue {
        field: field.to_string(),
        reason: reason.into(),
    }
}

fn table<'a>(value: &'a Value, field: &str) -> Result<&'a Mapping, BehaviorsError> {
    value
        .as_mapping()
        .ok_or_else(|| invalid(field, "une table (clé: valeur) est attendue"))
}

/// Refuse les clés inconnues (une faute de frappe ne doit pas passer pour « neutre »).
fn verify_keys(
    table: &Mapping,
    field: &str,
    permitted_items: &[&str],
) -> Result<(), BehaviorsError> {
    for key in table.keys() {
        match key.as_str() {
            Some(name) if permitted_items.contains(&name) => {}
            Some(name) => return Err(invalid(&format!("{field}.{name}"), "clé inconnue")),
            None => return Err(invalid(field, "clé qui n'est pas un texte")),
        }
    }
    Ok(())
}

fn integer(value: &Value, field: &str) -> Result<u64, BehaviorsError> {
    value
        .as_u64()
        .ok_or_else(|| invalid(field, "un entier positif ou nul est attendu"))
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, BehaviorsError> {
    value
        .as_str()
        .ok_or_else(|| invalid(field, "un texte est attendu"))
}

fn boolean(value: &Value, field: &str) -> Result<bool, BehaviorsError> {
    value
        .as_bool()
        .ok_or_else(|| invalid(field, "un booléen est attendu"))
}

fn list<'a>(value: &'a Value, field: &str) -> Result<&'a [Value], BehaviorsError> {
    value
        .as_sequence()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(field, "une liste est attendue"))
}

fn read_latency(value: &Value) -> Result<Latency, BehaviorsError> {
    if value.is_null() {
        return Ok(Latency::default());
    }
    let t = table(value, "latence")?;
    verify_keys(t, "latence", &["fixe_ms", "gigue_ms", "par_kio_ms"])?;
    let duration = |key: &str| -> Result<Duration, BehaviorsError> {
        match t.get(key) {
            None => Ok(Duration::ZERO),
            Some(v) => Ok(Duration::from_millis(integer(v, &format!("latence.{key}"))?)),
        }
    };
    Ok(Latency {
        fixed: duration("fixe_ms")?,
        jitter: duration("gigue_ms")?,
        by_kio: duration("par_kio_ms")?,
    })
}

fn read_failures(value: &Value) -> Result<Vec<Failure>, BehaviorsError> {
    if value.is_null() {
        return Ok(Vec::new());
    }
    list(value, "pannes")?
        .iter()
        .enumerate()
        .map(|(i, v)| read_failure(v, &format!("pannes[{i}]")))
        .collect()
}

fn read_failure(value: &Value, field: &str) -> Result<Failure, BehaviorsError> {
    let t = table(value, field)?;
    verify_keys(t, field, &["declencheur", "effet", "repetition"])?;
    let trigger = t
        .get("declencheur")
        .ok_or_else(|| invalid(&format!("{field}.declencheur"), "champ obligatoire"))?;
    let effect = t
        .get("effet")
        .ok_or_else(|| invalid(&format!("{field}.effet"), "champ obligatoire"))?;
    // Défaut prudent : une panne qui n'a pas dit « toujours » ne se déclenche qu'une fois.
    let repetition = match t.get("repetition") {
        None => Repetition::Once,
        Some(v) => match text(v, &format!("{field}.repetition"))? {
            "une_fois" => Repetition::Once,
            "toujours" => Repetition::Always,
            other => {
                return Err(invalid(
                    &format!("{field}.repetition"),
                    format!("« {other} » inconnu (une_fois ou toujours)"),
                ));
            }
        },
    };
    Ok(Failure {
        trigger: read_trigger(trigger, &format!("{field}.declencheur"))?,
        effect: read_effect(effect, &format!("{field}.effet"))?,
        repetition,
    })
}

/// Lit une valeur de la forme `name` ou `{name: argument}` : renvoie le nom et l'argument.
fn form<'a>(
    value: &'a Value,
    field: &str,
) -> Result<(&'a str, Option<&'a Value>), BehaviorsError> {
    match value {
        Value::String(name) => Ok((name.as_str(), None)),
        Value::Mapping(t) if t.len() == 1 => {
            let (key, argument) = t
                .iter()
                .next()
                .ok_or_else(|| invalid(field, "table vide"))?;
            let name = key
                .as_str()
                .ok_or_else(|| invalid(field, "le nom doit être un texte"))?;
            Ok((name, Some(argument)))
        }
        _ => Err(invalid(
            field,
            "un nom ou une table à une seule clé est attendu",
        )),
    }
}

fn read_trigger(value: &Value, field: &str) -> Result<Trigger, BehaviorsError> {
    match form(value, field)? {
        ("toujours", None) => Ok(Trigger::Always),
        ("apres_messages", Some(v)) => Ok(Trigger::AfterMessages(integer(v, field)?)),
        ("apres_connexions", Some(v)) => Ok(Trigger::AfterConnections(integer(v, field)?)),
        ("operation", Some(v)) => {
            let name = text(v, field)?;
            if name.trim().is_empty() {
                Err(invalid(field, "le nom d'opération est vide"))
            } else {
                Ok(Trigger::Operation(name.to_string()))
            }
        }
        ("etape", Some(v)) => read_step(v, field),
        (name, _) => Err(invalid(field, format!("« {name} » inconnu ou mal formé"))),
    }
}

fn read_step(value: &Value, field: &str) -> Result<Trigger, BehaviorsError> {
    let t = table(value, field)?;
    verify_keys(t, field, &["operation", "etape"])?;
    let operation = text(
        t.get("operation")
            .ok_or_else(|| invalid(&format!("{field}.operation"), "champ obligatoire"))?,
        &format!("{field}.operation"),
    )?;
    if operation.trim().is_empty() {
        return Err(invalid(
            &format!("{field}.operation"),
            "le nom d'opération est vide",
        ));
    }
    let step_name = text(
        t.get("etape")
            .ok_or_else(|| invalid(&format!("{field}.etape"), "champ obligatoire"))?,
        &format!("{field}.etape"),
    )?;
    let step = match step_name {
        "recu" => OperationStep::Received,
        "applique" => OperationStep::Applied,
        "avant_reponse" => OperationStep::BeforeResponse,
        other => {
            return Err(invalid(
                &format!("{field}.etape"),
                format!("étape « {other} » inconnue"),
            ));
        }
    };
    Ok(Trigger::Step {
        operation: operation.to_string(),
        step,
    })
}

fn read_effect(value: &Value, field: &str) -> Result<Effect, BehaviorsError> {
    match form(value, field)? {
        ("couper_connexion", None) => Ok(Effect::CutConnection),
        ("muet", None) => Ok(Effect::Silent),
        ("refuser_connexion", None) => Ok(Effect::RefuseConnection),
        ("fermer_apres_reponse", None) => Ok(Effect::CloseAfterResponse),
        ("delai_ms", Some(v)) => Ok(Effect::Timeout(Duration::from_millis(integer(
            v,
            &format!("{field}.delai_ms"),
        )?))),
        ("erreur_rpc", Some(v)) => {
            let path = format!("{field}.erreur_rpc");
            let t = table(v, &path)?;
            verify_keys(t, &path, &["tag", "message"])?;
            let field_tag = format!("{path}.tag");
            let text_tag = text(
                t.get("tag")
                    .ok_or_else(|| invalid(&field_tag, "champ obligatoire"))?,
                &field_tag,
            )?;
            let tag = TagError::from_text(text_tag).ok_or_else(|| {
                invalid(
                    &field_tag,
                    format!("« {text_tag} » n'est pas un code de l'annexe A de RFC 6241"),
                )
            })?;
            let message = match t.get("message") {
                None => String::new(),
                Some(m) => text(m, &format!("{path}.message"))?.to_string(),
            };
            Ok(Effect::RpcError { tag, message })
        }
        (name, _) => Err(invalid(field, format!("« {name} » inconnu ou mal formé"))),
    }
}

fn read_quirks(value: &Value) -> Result<Quirks, BehaviorsError> {
    if value.is_null() {
        return Ok(Quirks::default());
    }
    let t = table(value, "quirks")?;
    verify_keys(
        t,
        "quirks",
        &[
            "capacites",
            "versions_base",
            "avec_candidate",
            "running_modifiable",
            "prefixe_reponse",
            "attributs_reponse",
        ],
    )?;
    let mut p = Quirks::default();
    if let Some(v) = t.get("capacites") {
        let field = "particularites.capacites";
        p.capabilities = Some(
            list(v, field)?
                .iter()
                .map(|c| text(c, field).map(str::to_string))
                .collect::<Result<_, _>>()?,
        );
    }
    if let Some(v) = t.get("versions_base") {
        let field = "particularites.versions_base";
        p.versions_base = Some(
            list(v, field)?
                .iter()
                .map(|e| read_version(e, field))
                .collect::<Result<_, _>>()?,
        );
    }
    if let Some(v) = t.get("avec_candidate") {
        p.with_candidate = Some(boolean(v, "particularites.avec_candidate")?);
    }
    if let Some(v) = t.get("running_modifiable") {
        p.running_modifiable = Some(boolean(v, "particularites.running_modifiable")?);
    }
    if let Some(v) = t.get("prefixe_reponse") {
        p.prefix_response = Some(text(v, "particularites.prefixe_reponse")?.to_string());
    }
    if let Some(v) = t.get("attributs_reponse") {
        let field = "particularites.attributs_reponse";
        p.attributes_response = list(v, field)?
            .iter()
            .map(|pair| match list(pair, field)? {
                [name, value] => Ok((
                    text(name, field)?.to_string(),
                    text(value, field)?.to_string(),
                )),
                _ => Err(invalid(
                    field,
                    "chaque élément doit être une paire [nom, valeur]",
                )),
            })
            .collect::<Result<_, _>>()?;
    }
    Ok(p)
}

fn read_version(value: &Value, field: &str) -> Result<VersionBase, BehaviorsError> {
    // `1.0` écrit sans guillemets est un nombre pour YAML : on l'accepte aussi.
    let version = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(invalid(
                field,
                "une version (« 1.0 » ou « 1.1 ») est attendue",
            ));
        }
    };
    match version.as_str() {
        "1.0" => Ok(VersionBase::V1_0),
        "1.1" => Ok(VersionBase::V1_1),
        other => Err(invalid(
            field,
            format!("version de base « {other} » inconnue (1.0 ou 1.1)"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_error(text: &str) -> Option<String> {
        match Behaviors::from_yaml(text) {
            Err(BehaviorsError::DataValue { field, .. }) => Some(field),
            _ => None,
        }
    }

    #[test]
    fn random_reference_sequence_splitmix64() {
        // Valeurs publiées de SplitMix64 pour la graine 0 : l'aléa ne change pas d'une version
        // à l'autre, donc les gigues et les configurations générées restent reproductibles.
        let mut a = Random::new(0);
        assert_eq!(a.next(), 0xE220_A839_7B1D_CDAF);
        assert_eq!(a.next(), 0x6E78_9E6A_A1B9_65F4);
        assert_eq!(a.next(), 0x06C4_5D18_8009_454F);
    }

    #[test]
    fn random_between_full_and_exchanged_bound() {
        let mut a = Random::new(3);
        // Intervalle complet de u64 : pas de débordement.
        let _ = a.between(0, u64::MAX);
        let v = a.between(10, 5);
        assert!((5..=10).contains(&v));
        assert_eq!(a.between(7, 7), 7);
        assert_ne!(Random::new(0).next(), 0);
    }

    #[test]
    fn latency_without_jitter_does_not_consume_random() {
        let l = Latency {
            fixed: Duration::from_millis(5),
            jitter: Duration::ZERO,
            by_kio: Duration::ZERO,
        };
        let mut a = Random::new(9);
        assert_eq!(l.compute(100_000, &mut a), Duration::from_millis(5));
        assert_eq!(a.next(), Random::new(9).next());
    }

    #[test]
    fn latency_jitter_bounded() {
        let l = Latency {
            jitter: Duration::from_nanos(7),
            ..Latency::default()
        };
        let mut a = Random::new(1);
        for _ in 0..200 {
            assert!(l.compute(0, &mut a) <= Duration::from_nanos(7));
        }
    }

    #[test]
    fn after_zero_messages_triggers_first() {
        let p = Failure {
            trigger: Trigger::AfterMessages(0),
            effect: Effect::Silent,
            repetition: Repetition::Once,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_message("get"), Some(Effect::Silent));
        assert_eq!(e.on_message("get"), None);
    }

    #[test]
    fn after_connections_no_trigger_on_message() {
        let p = Failure {
            trigger: Trigger::AfterConnections(0),
            effect: Effect::Silent,
            repetition: Repetition::Always,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_message("get"), None);
        assert_eq!(e.on_connection(), Some(Effect::Silent));
    }

    #[test]
    fn failure_operation_ignored_on_connection() {
        let p = Failure {
            trigger: Trigger::Operation("commit".into()),
            effect: Effect::Silent,
            repetition: Repetition::Always,
        };
        let mut e = FailuresState::new(&[p]);
        assert_eq!(e.on_connection(), None);
    }

    #[test]
    fn yaml_empty_or_null() {
        assert_eq!(
            Behaviors::from_yaml("").ok(),
            Some(Behaviors::default())
        );
        assert_eq!(
            Behaviors::from_yaml("latence:\npannes:\nquirks:\n").ok(),
            Some(Behaviors::default())
        );
    }

    #[test]
    fn yaml_trigger_forms_and_effects() {
        let text = "pannes:
  - {declencheur: toujours, effet: muet}
  - {declencheur: {apres_connexions: 4}, effet: {delai_ms: 0}, repetition: toujours}
  - {declencheur: {operation: lock}, effet: {erreur_rpc: {tag: lock-denied}}}
";
        let c = Behaviors::from_yaml(text).ok();
        let outages = c.map(|c| c.outages).unwrap_or_default();
        assert_eq!(outages.len(), 3);
        assert_eq!(outages[0].repetition, Repetition::Once);
        assert_eq!(outages[0].trigger, Trigger::Always);
        assert_eq!(outages[1].trigger, Trigger::AfterConnections(4));
        assert_eq!(outages[1].effect, Effect::Timeout(Duration::ZERO));
        assert_eq!(
            outages[2].effect,
            Effect::RpcError {
                tag: TagError::LockDenied,
                message: String::new()
            }
        );
    }

    #[test]
    fn yaml_versions_without_quotes() {
        let c = Behaviors::from_yaml("quirks:\n  versions_base: [1.0, 1.1]\n").ok();
        assert_eq!(
            c.and_then(|c| c.quirks.versions_base),
            Some(vec![VersionBase::V1_0, VersionBase::V1_1])
        );
    }

    #[test]
    fn yaml_value_errors() {
        let case = [
            ("autre: 1\n", "autre"),
            ("[1, 2]\n", "racine"),
            ("graine: -1\n", "graine"),
            ("graine: abc\n", "graine"),
            ("latence: 3\n", "latence"),
            ("latence:\n  vitesse: 3\n", "vitesse"),
            ("pannes: 3\n", "pannes"),
            ("pannes: [3]\n", "pannes[0]"),
            ("pannes:\n  - {effet: muet}\n", "declencheur"),
            ("pannes:\n  - {declencheur: toujours}\n", "effet"),
            (
                "pannes:\n  - {declencheur: toujours, effet: muet, x: 1}\n",
                "x",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: muet, repetition: 3}\n",
                "repetition",
            ),
            (
                "pannes:\n  - {declencheur: {apres_messages: x}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {a: 1, b: 2}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: 3, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {operation: 3}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {toujours: 1}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {muet: 1}}\n",
                "effet",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: 3}}\n",
                "erreur_rpc",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {message: m}}}\n",
                "tag",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: 3}}}\n",
                "tag",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: in-use, message: 3}}}\n",
                "message",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: in-use, z: 3}}}\n",
                "z",
            ),
            ("quirks: 3\n", "quirks"),
            ("quirks:\n  zzz: 3\n", "zzz"),
            ("quirks:\n  capacites: 3\n", "capacites"),
            ("quirks:\n  capacites: [3]\n", "capacites"),
            (
                "quirks:\n  versions_base: [true]\n",
                "versions_base",
            ),
            ("quirks:\n  avec_candidate: oui\n", "avec_candidate"),
            (
                "quirks:\n  running_modifiable: 1\n",
                "running_modifiable",
            ),
            ("quirks:\n  prefixe_reponse: 1\n", "prefixe_reponse"),
            (
                "quirks:\n  attributs_reponse: [[a]]\n",
                "attributs_reponse",
            ),
            (
                "quirks:\n  attributs_reponse: [[a, 1]]\n",
                "attributs_reponse",
            ),
            (
                "quirks:\n  attributs_reponse: [a]\n",
                "attributs_reponse",
            ),
        ];
        for (text, fragment) in case {
            let field = value_error(text);
            assert!(
                field.as_deref().is_some_and(|c| c.contains(fragment)),
                "{text:?} -> {field:?}, attendu un champ contenant {fragment:?}"
            );
        }
    }

    #[test]
    fn generator_small_targets() {
        for target in 0..=40usize {
            let (config, schema) = ConfigGenerator {
                target_lines: target,
                seed: 5,
            }
            .generate();
            let lines = config.serialize_indented().lines().count();
            assert!(
                lines >= target.min(7) && lines <= target + 9,
                "cible {target} : {lines}"
            );
            assert_eq!(schema.lists.len(), 1);
            if target <= 1 {
                assert!(config.children.is_empty());
                assert_eq!(lines, 1);
            } else {
                assert_eq!(config.children.len(), 1);
            }
        }
    }

    #[test]
    fn generator_line_count_exact_or_minor_excess() {
        // Une entrée complète prend 6 lignes, `<data>` et `<interfaces>` 4 : le reste de la
        // division par 6 donne le dépassement (0 pour un reste de 0, 3, 4 ou 5).
        for target in 10..=70usize {
            let (config, _) = ConfigGenerator {
                target_lines: target,
                seed: 8,
            }
            .generate();
            let lines = config.serialize_indented().lines().count();
            let expected = match (target - 4) % 6 {
                1 | 2 => target + 3 - (target - 4) % 6,
                _ => target,
            };
            assert_eq!(lines, expected, "cible {target}");
        }
    }

    #[test]
    fn generator_leaves_of_entries() {
        // 4 + 6 (pleine) + 3 (reste 3 : une entrée à une feuille) lignes.
        let (config, _) = ConfigGenerator {
            target_lines: 13,
            seed: 1,
        }
        .generate();
        let entries = &config.children[0].children;
        let leaves: Vec<usize> = entries.iter().map(|e| e.children.len()).collect();
        assert_eq!(leaves, vec![4, 1]);
        let names: Vec<&str> = entries[0].children.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["name", "mtu", "description", "actif"]);
        // Reste de 4 : une entrée de 2 feuilles (nom, mtu) ; reste de 5 : 3 feuilles.
        for (target, expected) in [(8usize, vec![2usize]), (9, vec![3])] {
            let (config, _) = ConfigGenerator {
                target_lines: target,
                seed: 1,
            }
            .generate();
            let f: Vec<usize> = config.children[0]
                .children
                .iter()
                .map(|e| e.children.len())
                .collect();
            assert_eq!(f, expected, "cible {target}");
        }
    }

    #[test]
    fn generator_distinct_keys() {
        let (config, _) = ConfigGenerator {
            target_lines: 500,
            seed: 2,
        }
        .generate();
        let names: Vec<Option<&str>> = config.children[0]
            .children
            .iter()
            .map(|e| e.children.first().and_then(|n| n.text.as_deref()))
            .collect();
        let uniques: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(uniques.len(), names.len());
        assert!(names.iter().all(Option::is_some));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn yaml_j2_reads_quirks_and_step() {
        let outcome = Behaviors::from_yaml_j2(
            "pannes:\n  - {declencheur: {etape: {operation: commit, etape: applique}}, effet: muet}\nquirks:\n  avec_confirmed_commit: false\n  avec_validate: false\n  ignorer_minuteur: true\n",
        );
        let (c, j2) = outcome.unwrap();
        assert_eq!(
            c.outages[0].trigger,
            Trigger::Step {
                operation: "commit".into(),
                step: OperationStep::Applied
            }
        );
        assert_eq!(
            j2,
            QuirksJ2 {
                with_confirmed_commit: Some(false),
                with_validate: Some(false),
                ignore_timer: Some(true)
            }
        );
    }
}
