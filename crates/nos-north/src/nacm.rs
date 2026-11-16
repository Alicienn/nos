//! Modèle public du contrôle d'accès NACM (RFC 8341, WP703).
//!
//! Cette API décrit l'instantané de règles et les requêtes évaluées par le moteur de WP710.
//! Les opérations inconnues ou non encore raccordées refusent l'accès (échec fermé).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub use crate::errors::NacmError;
use nos_data::tree::DataTree;

/// Type d'opération contrôlée par NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessType {
    /// Lecture de données ou d'un événement.
    Read,
    /// Création d'un nœud.
    Create,
    /// Modification d'un nœud.
    Update,
    /// Suppression d'un nœud.
    Delete,
    /// Exécution d'une opération ou commande.
    Exec,
}

/// Verdict d'autorisation rendu par NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionNacm {
    /// L'opération est autorisée par les règles en vigueur.
    Permitted,
    /// L'opération est refusée, sans divulguer le motif ni l'existence du nœud.
    Refused,
}

/// Session locale de récupération, créée uniquement par l'option de démarrage locale.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySession {
    _sealed: (),
}

impl RecoverySession {
    /// Crée le sceau après lecture de l'option locale de démarrage, jamais depuis un paquet réseau.
    pub(crate) fn from_local_startup() -> Self {
        Self { _sealed: () }
    }
}

impl std::fmt::Debug for RecoverySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionRecuperation([expurgée])")
    }
}

/// Identité et groupes figés pour toute la durée d'une requête nord.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionNacm {
    /// Nom de l'utilisateur authentifié.
    pub user: String,
    /// Groupes connus au début de la requête.
    pub groups: Vec<String>,
    /// Groupes du transport, ignorés si `enable-external-groups` est désactivé.
    transport_groups: Vec<String>,
    /// Indique une session de récupération locale; une valeur réseau est toujours ignorée.
    local_recovery: bool,
}

impl std::fmt::Debug for SessionNacm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionNacm")
            .field("utilisateur", &"[expurgé]")
            .field("groupes", &"[expurgés]")
            .field("recuperation_locale", &self.local_recovery)
            .finish()
    }
}

impl SessionNacm {
    /// Construit une session authentifiée sans privilège de récupération.
    pub fn authenticated(user: String, groups: Vec<String>) -> Self {
        Self {
            user,
            groups,
            transport_groups: Vec::new(),
            local_recovery: false,
        }
    }

    /// Construit une identité avec les groupes fournis par l'authentificateur de transport.
    pub fn authenticated_with_transport_groups(
        user: String,
        groups: Vec<String>,
        transport_groups: Vec<String>,
    ) -> Self {
        Self {
            user,
            groups,
            transport_groups,
            local_recovery: false,
        }
    }

    /// Marque la session avec un sceau de récupération réservé au démarrage local.
    pub fn recovery(mut self, seal: &RecoverySession) -> Self {
        let _ = seal;
        self.local_recovery = true;
        self
    }
}

/// Règle ordonnée d'autorisation sur une opération et un chemin YANG.
#[derive(Clone, PartialEq, Eq)]
pub struct NacmRule {
    /// Nom de la règle, unique dans sa liste.
    pub name: String,
    /// Motif de module ou `*`.
    pub module: String,
    /// Motif de chemin; `None` vise une opération RPC.
    pub path: Option<String>,
    /// Nom RPC ou `*` pour une opération protocole.
    pub rpc: Option<String>,
    /// Opérations couvertes par la règle.
    pub access: Vec<AccessType>,
    /// Valeur NACM spéciale `*`, distincte d'une liste de bits vide.
    pub all_access: bool,
    /// Groupes auxquels la règle s'applique.
    pub groups: Vec<String>,
    /// Motif de commande déjà tokenisée; `*` correspond à un token complet seulement.
    pub command: Option<Vec<String>>,
    /// Décision de la première règle correspondante.
    pub decision: DecisionNacm,
    /// Type de cible; `None` applique la règle aux opérations RPC et aux nœuds de données.
    pub rule_type: Option<NacmRuleType>,
}

impl std::fmt::Debug for NacmRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegleNacm")
            .field("nom", &"[expurgé]")
            .field("module", &"[expurgé]")
            .field("chemin", &self.path.as_ref().map(|_| "[expurgé]"))
            .field("rpc", &self.rpc.as_ref().map(|_| "[expurgé]"))
            .field("acces", &"[bits expurgés]")
            .field("groupes", &"[expurgés]")
            .field("commande", &self.command.as_ref().map(|_| "[expurgée]"))
            .field("decision", &self.decision)
            .field("type_regle", &self.rule_type)
            .finish()
    }
}

/// Portée d'une règle NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NacmRuleType {
    /// RPC ou commande protégée par `exec`.
    ProtocolOperation,
    /// Nœud de données, action ou notification.
    NodeData,
}

/// Liste ordonnée de règles NACM.
#[derive(Clone, PartialEq, Eq)]
pub struct NacmRuleList {
    /// Groupes couverts; vide signifie tous les groupes.
    pub groups: Vec<String>,
    /// Règles évaluées dans l'ordre du vecteur.
    pub rules: Vec<NacmRule>,
    /// Groupes locaux liés explicitement à des utilisateurs.
    pub users: Vec<String>,
    /// Groupes issus de l'identité transport, utilisables seulement si activés.
    pub external_groups: Vec<String>,
}

impl std::fmt::Debug for NacmRuleList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListeReglesNacm")
            .field("groupes", &"[expurgés]")
            .field("utilisateurs", &"[expurgés]")
            .field("groupes_externes", &"[expurgés]")
            .field("nombre_regles", &self.rules.len())
            .finish()
    }
}

/// Instantané immuable de la configuration NACM au début d'une requête.
#[derive(Clone, PartialEq, Eq)]
pub struct RulesInForce {
    /// Numéro de génération monotone du chargement.
    pub generation: u64,
    /// Active ou désactive NACM selon `enable-nacm`.
    pub active: bool,
    /// Distingue `enable-nacm=false` d'une configuration non encore opérationnelle.
    pub operational_configuration: bool,
    /// Autorise l'ajout des groupes fournis par le transport à l'identité locale.
    pub active_external_groups: bool,
    /// Valeurs de repli pour les opérations sans règle correspondante.
    pub exec_default: DecisionNacm,
    /// Valeur de repli pour les lectures sans règle correspondante.
    pub reading_default: DecisionNacm,
    /// Valeur de repli pour les écritures sans règle correspondante.
    pub default_write: DecisionNacm,
    /// Listes évaluées strictement dans leur ordre de configuration.
    pub lists: Vec<NacmRuleList>,
}

impl std::fmt::Debug for RulesInForce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReglesEnVigueur")
            .field("generation", &self.generation)
            .field("actif", &self.active)
            .field("groupes_externes_actifs", &self.active_external_groups)
            .field("regles", &"[expurgées]")
            .finish()
    }
}

/// Opération nord à autoriser avant tout effet observable.
#[derive(Clone, PartialEq, Eq)]
pub struct NacmRequest {
    /// Nom du module YANG, ou chaîne vide pour une commande globale.
    pub module: String,
    /// Chemin YANG ou nom RPC/commande déjà tokenisée.
    pub path_or_operation: String,
    /// Type de contrôle demandé.
    pub access: AccessType,
    /// Extension NACM `default-deny-all` applicable à la cible.
    pub default_deny_all: bool,
    /// Indique une commande CLI dont les tokens sont séparés et sûrs.
    pub command_tokenized: Option<Vec<String>>,
    /// Type exact de règle recherché; `None` utilise la portée de `access`.
    pub rule_type: Option<NacmRuleType>,
    /// Marqueur YANG `default-deny-write` sur la cible.
    pub default_deny_write: bool,
    /// Opération NETCONF fermée : exception normative, toujours permise après recovery.
    pub close_session: bool,
    /// Opération NETCONF qui est refusée par défaut (`kill-session`/`delete-config`).
    pub protected_operation: bool,
    /// Le RPC est défini dans un module annoncé par les capacités serveur.
    pub module_announcement: bool,
}

impl std::fmt::Debug for NacmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandeNacm")
            .field("cible", &"[expurgée]")
            .field("acces", &self.access)
            .field(
                "commande_tokenisee",
                &self.command_tokenized.as_ref().map(|_| "[expurgée]"),
            )
            .finish()
    }
}

/// Nombre de refus observés par catégorie.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NacmCounters {
    /// Opérations RPC ou commandes refusées.
    pub refused_operations: u64,
    /// Écritures de données refusées.
    pub writes_refused: u64,
    /// Notifications masquées ou refusées.
    pub refused_notifications: u64,
}

/// Moteur NACM lié à un instantané immuable.
#[derive(Debug, Clone)]
pub struct NacmEngine {
    rules: Arc<RulesInForce>,
    recovery: Option<RecoverySession>,
    refused_operations: Arc<AtomicU64>,
    writes_refused: Arc<AtomicU64>,
    refused_notifications: Arc<AtomicU64>,
}

impl NacmEngine {
    /// Crée un moteur à partir des règles publiées et d'une éventuelle récupération locale.
    pub fn do_load(
        rules: RulesInForce,
        recovery: Option<RecoverySession>,
    ) -> Result<Self, NacmError> {
        // Référence interne au constructeur local; aucune interface réseau ne peut l'appeler.
        let _local_builder: fn() -> RecoverySession =
            RecoverySession::from_local_startup;
        if rules.generation == 0 {
            return Err(NacmError::InvalidConfiguration);
        }
        Ok(Self {
            rules: Arc::new(rules),
            recovery,
            refused_operations: Arc::new(AtomicU64::new(0)),
            writes_refused: Arc::new(AtomicU64::new(0)),
            refused_notifications: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Retourne l'instantané conservé pour toute la requête courante.
    pub fn rules(&self) -> &RulesInForce {
        &self.rules
    }

    /// Renvoie un instantané des compteurs monotones de refus observés par ce moteur.
    pub fn counters(&self) -> NacmCounters {
        NacmCounters {
            refused_operations: self.refused_operations.load(Ordering::Relaxed),
            writes_refused: self.writes_refused.load(Ordering::Relaxed),
            refused_notifications: self.refused_notifications.load(Ordering::Relaxed),
        }
    }

    /// Évalue une opération en mode refus par défaut; l'ordre des règles est conservé.
    pub fn authorize_operation(
        &self,
        session: &SessionNacm,
        request: &NacmRequest,
    ) -> Result<DecisionNacm, NacmError> {
        let outcome = self.evaluate_operation(session, request);
        if outcome == Ok(DecisionNacm::Refused) {
            match request.access {
                AccessType::Create | AccessType::Update | AccessType::Delete => {
                    Self::increment(&self.writes_refused);
                }
                AccessType::Exec => Self::increment(&self.refused_operations),
                AccessType::Read => {}
            }
        }
        outcome
    }

    fn evaluate_operation(
        &self,
        session: &SessionNacm,
        request: &NacmRequest,
    ) -> Result<DecisionNacm, NacmError> {
        if session.local_recovery && self.recovery.is_some() {
            return Ok(DecisionNacm::Permitted);
        }
        if !self.rules.active {
            return Ok(DecisionNacm::Permitted);
        }
        if request.close_session {
            return Ok(DecisionNacm::Permitted);
        }
        if !self.rules.operational_configuration
            && matches!(
                request.access,
                AccessType::Create | AccessType::Update | AccessType::Delete
            )
            && !(session.local_recovery && self.recovery.is_some())
        {
            return Ok(DecisionNacm::Refused);
        }
        if request.path_or_operation.trim().is_empty() {
            return Err(NacmError::InvalidRule);
        }
        if request.path_or_operation.starts_with('/')
            && request.rule_type != Some(NacmRuleType::ProtocolOperation)
        {
            let path = nos_data::path::DataPath::parse(&request.path_or_operation)
                .map_err(|_| NacmError::InvalidRule)?;
            if path.is_root() {
                return Err(NacmError::InvalidRule);
            }
        }
        let access = request.access;
        let group_present = |group: &str| {
            session.groups.iter().any(|g| g == group)
                || self.rules.active_external_groups
                    && session.transport_groups.iter().any(|g| g == group)
        };
        let has_groups = self.rules.lists.iter().any(|list| {
            list.users.iter().any(|u| u == &session.user)
                || list.groups.iter().any(|g| group_present(g))
                || (self.rules.active_external_groups
                    && list.external_groups.iter().any(|g| group_present(g)))
        });
        if !has_groups {
            return Ok(self.default_operation(access, request));
        }
        for list in &self.rules.lists {
            if !list.users.iter().any(|u| u == &session.user)
                && !list.groups.iter().any(|g| group_present(g))
                && !(self.rules.active_external_groups
                    && list.external_groups.iter().any(|g| group_present(g)))
            {
                continue;
            }
            for rule in &list.rules {
                let module = rule.module == "*" || rule.module == request.module;
                let operation = rule.path.as_deref().is_none_or(|p| {
                    p == request.path_or_operation
                        || request
                            .path_or_operation
                            .strip_prefix(p)
                            .is_some_and(|remains| remains.starts_with('/') || remains.starts_with('['))
                });
                let rpc = rule
                    .rpc
                    .as_deref()
                    .is_none_or(|name| name == "*" || name == request.path_or_operation);
                let group =
                    rule.groups.is_empty() || rule.groups.iter().any(|g| group_present(g));
                let rule_type = request.rule_type.is_none_or(|type_demande| {
                    rule
                        .rule_type
                        .is_none_or(|rule_type| rule_type == type_demande)
                });
                let command = rule.command.as_ref().is_none_or(|pattern| {
                    request.command_tokenized.as_ref().is_some_and(|tokens| {
                        pattern.len() == tokens.len()
                            && pattern.iter().zip(tokens).all(|(m, t)| m == "*" || m == t)
                    })
                });
                if module
                    && operation
                    && rpc
                    && group
                    && command
                    && rule_type
                    && (rule.all_access || rule.access.contains(&access))
                {
                    return Ok(rule.decision);
                }
            }
        }
        Ok(self.default_operation(access, request))
    }

    fn increment(counter: &AtomicU64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(1))
        });
    }

    fn default_operation(&self, access: AccessType, request: &NacmRequest) -> DecisionNacm {
        if request.protected_operation
            || (request.default_deny_all && (access != AccessType::Exec || request.module_announcement))
        {
            return DecisionNacm::Refused;
        }
        let writing = matches!(
            access,
            AccessType::Create | AccessType::Update | AccessType::Delete
        );
        if writing && request.default_deny_write {
            return DecisionNacm::Refused;
        }
        match access {
            AccessType::Read => self.rules.reading_default,
            AccessType::Exec => self.rules.exec_default,
            AccessType::Create | AccessType::Update | AccessType::Delete => {
                self.rules.default_write
            }
        }
    }

    /// Élague les nœuds non lisibles et conserve les ancêtres nécessaires aux nœuds autorisés.
    pub fn filter_read(
        &self,
        session: &SessionNacm,
        tree: &DataTree,
    ) -> Result<DataTree, NacmError> {
        if !self.rules.active || (session.local_recovery && self.recovery.is_some()) {
            return Ok(tree.clone());
        }
        let mut authorized_list = Vec::new();
        for (path, view) in tree.browse() {
            let request = NacmRequest {
                module: view.module().to_owned(),
                path_or_operation: path.to_string(),
                access: AccessType::Read,
                default_deny_all: false,
                command_tokenized: None,
                rule_type: Some(NacmRuleType::NodeData),
                default_deny_write: false,
                close_session: false,
                protected_operation: false,
                module_announcement: true,
            };
            // `extract` conserve tout le sous-arbre d'un chemin choisi. Ne choisir que les
            // feuilles autorisées (et les nœuds vides) empêche qu'un conteneur lisible ne
            // réintroduise ses descendants refusés.
            if self.evaluate_operation(session, &request)? == DecisionNacm::Permitted
                && view.children().is_empty()
            {
                authorized_list.push(path);
            }
        }
        Ok(tree.extract(&authorized_list))
    }

    /// Vérifie les droits de lecture portant sur une notification.
    pub fn authorize_notification(
        &self,
        session: &SessionNacm,
        notification: &crate::notifications::NorthboundNotification,
    ) -> Result<DecisionNacm, NacmError> {
        let outcome = self.evaluate_operation(
            session,
            &NacmRequest {
                module: notification.module.clone(),
                path_or_operation: format!("/{}:{}", notification.module, notification.name),
                access: AccessType::Read,
                default_deny_all: false,
                command_tokenized: None,
                rule_type: Some(NacmRuleType::NodeData),
                default_deny_write: false,
                close_session: false,
                protected_operation: false,
                module_announcement: true,
            },
        );
        if outcome == Ok(DecisionNacm::Refused) {
            Self::increment(&self.refused_notifications);
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DecisionNacm, NacmRequest, NacmError, NacmRuleList, NacmEngine, NacmRule,
        RulesInForce, SessionNacm, AccessType, NacmRuleType,
    };
    use std::sync::Arc;

    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_yang::context::{ContextBuilder, FormatSource};

    fn configuration() -> RulesInForce {
        RulesInForce {
            generation: 1,
            active: true,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: DecisionNacm::Refused,
            reading_default: DecisionNacm::Refused,
            default_write: DecisionNacm::Refused,
            lists: Vec::new(),
        }
    }

    fn request(access: AccessType, target: &str) -> NacmRequest {
        NacmRequest {
            module: "exemple".to_owned(),
            path_or_operation: target.to_owned(),
            access,
            default_deny_all: false,
            command_tokenized: None,
            rule_type: None,
            default_deny_write: false,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        }
    }

    #[test]
    fn generation_zero_is_refused() {
        let rules = RulesInForce {
            generation: 0,
            active: true,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: DecisionNacm::Refused,
            reading_default: DecisionNacm::Refused,
            default_write: DecisionNacm::Refused,
            lists: Vec::new(),
        };
        assert!(matches!(
            NacmEngine::do_load(rules, None),
            Err(NacmError::InvalidConfiguration)
        ));
    }

    #[test]
    fn authenticated_session_cannot_activate_recovery() {
        let session = SessionNacm::authenticated("operateur".to_owned(), Vec::new());
        assert!(!session.local_recovery);
    }

    #[test]
    fn empty_or_malformed_paths_refused() {
        let engine = NacmEngine::do_load(configuration(), None).expect("configuration valide");
        let session = SessionNacm::authenticated("utilisateur".to_owned(), Vec::new());
        assert_eq!(
            engine.authorize_operation(&session, &request(AccessType::Read, "")),
            Err(NacmError::InvalidRule)
        );
        assert_eq!(
            engine.authorize_operation(&session, &request(AccessType::Read, "/module:chemin[")),
            Err(NacmError::InvalidRule)
        );
    }

    #[test]
    fn counters_saturate_per_denial_category() {
        let engine = NacmEngine::do_load(configuration(), None).expect("configuration valide");
        let session = SessionNacm::authenticated("utilisateur".to_owned(), Vec::new());
        assert_eq!(
            engine.authorize_operation(&session, &request(AccessType::Exec, "redemarrer")),
            Ok(DecisionNacm::Refused)
        );
        assert_eq!(
            engine.authorize_operation(
                &session,
                &request(AccessType::Update, "/exemple:systeme/secret"),
            ),
            Ok(DecisionNacm::Refused)
        );
        let counters = engine.counters();
        assert_eq!(counters.refused_operations, 1);
        assert_eq!(counters.writes_refused, 1);
        assert_eq!(counters.refused_notifications, 0);
    }

    #[test]
    fn injected_names_not_displayed() {
        let secret = "admin\\n\"cache";
        let session = SessionNacm::authenticated(secret.to_owned(), vec![secret.to_owned()]);
        let request = request(AccessType::Exec, secret);
        assert!(!format!("{session:?} {request:?}").contains(secret));
    }

    #[test]
    fn container_readable_does_not_reveal_refused_leaf() {
        let schema = ContextBuilder::new()
            .add_module_text(
                r#"
module nacm-interne {
  yang-version 1.1;
  namespace "urn:nos:test:nacm-interne";
  prefix ni;
  container top {
    leaf visible { type string; }
    leaf secret { type string; }
  }
}
"#,
                FormatSource::Yang,
            )
            .expect("module valide")
            .compile()
            .expect("modèle compilé");
        let mut tree = DataTree::new(Arc::new(schema));
        let visible = DataPath::parse("/nacm-interne:top/visible").expect("chemin valide");
        let secret = DataPath::parse("/nacm-interne:top/secret").expect("chemin valide");
        tree
            .define_text(&visible, "public")
            .expect("feuille créée");
        tree
            .define_text(&secret, "privé")
            .expect("feuille créée");

        let mut rules = configuration();
        rules.lists.push(NacmRuleList {
            groups: vec!["lecture".to_owned()],
            rules: vec![
                NacmRule {
                    name: "refuser-feuille".to_owned(),
                    module: "*".to_owned(),
                    path: Some("/nacm-interne:top/secret".to_owned()),
                    rpc: None,
                    access: vec![AccessType::Read],
                    all_access: false,
                    groups: Vec::new(),
                    command: None,
                    decision: DecisionNacm::Refused,
                    rule_type: Some(NacmRuleType::NodeData),
                },
                NacmRule {
                    name: "autoriser-conteneur".to_owned(),
                    module: "*".to_owned(),
                    path: Some("/nacm-interne:top".to_owned()),
                    rpc: None,
                    access: vec![AccessType::Read],
                    all_access: false,
                    groups: Vec::new(),
                    command: None,
                    decision: DecisionNacm::Permitted,
                    rule_type: Some(NacmRuleType::NodeData),
                },
            ],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = NacmEngine::do_load(rules, None).expect("configuration valide");
        let session = SessionNacm::authenticated("lecteur".to_owned(), vec!["lecture".to_owned()]);

        let filter = engine
            .filter_read(&session, &tree)
            .expect("filtrage réussi");
        assert!(filter.obtain(&visible).is_some());
        assert!(filter.obtain(&secret).is_none());
    }

    #[test]
    fn filtering_big_tree_does_not_reveal_refused_target() {
        use std::time::Instant;

        let schema = ContextBuilder::new()
            .add_module_text(
                r#"
module nacm-bench {
  yang-version 1.1;
  namespace "urn:nos:test:nacm-bench";
  prefix nb;
  container records {
    list item {
      key "id";
      leaf id { type string; }
      leaf visible { type string; }
      leaf secret { type string; }
    }
  }
}
"#,
                FormatSource::Yang,
            )
            .expect("module valide")
            .compile()
            .expect("modèle compilé");
        let mut tree = DataTree::new(Arc::new(schema));
        for index in 0..2_000 {
            let identifier = format!("device-{index:05}");
            for (name, value) in [("visible", "état-public"), ("secret", "état-privé")] {
                let path = format!("/nacm-bench:records/item[id='{identifier}']/{name}");
                let path = DataPath::parse(&path).expect("chemin valide");
                tree.define_text(&path, value).expect("feuille créée");
            }
        }

        let secret_rejected =
            DataPath::parse("/nacm-bench:records/item[id='device-00000']/secret")
                .expect("chemin valide");
        let mut rules = configuration();
        rules.reading_default = DecisionNacm::Permitted;
        rules.lists.push(NacmRuleList {
            groups: vec!["lecture".to_owned()],
            rules: vec![NacmRule {
                name: "refuser-une-feuille".to_owned(),
                module: "*".to_owned(),
                path: Some(secret_rejected.to_string()),
                rpc: None,
                access: vec![AccessType::Read],
                all_access: false,
                groups: Vec::new(),
                command: None,
                decision: DecisionNacm::Refused,
                rule_type: Some(NacmRuleType::NodeData),
            }],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = NacmEngine::do_load(rules, None).expect("configuration valide");
        let session = SessionNacm::authenticated("lecteur".to_owned(), vec!["lecture".to_owned()]);

        let start = Instant::now();
        let filter = engine
            .filter_read(&session, &tree)
            .expect("filtrage réussi");
        let duration = start.elapsed();

        assert!(filter.obtain(&secret_rejected).is_none());
        assert!(filter.size() < tree.size());
        eprintln!("filtrage de 2 000 entrées: {duration:?}");
    }
}
