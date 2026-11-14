//! Modèle public du contrôle d'accès NACM (RFC 8341, WP703).
//!
//! Cette API décrit l'instantané de règles et les requêtes évaluées par le moteur de WP710.
//! Les opérations inconnues ou non encore raccordées refusent l'accès (échec fermé).

use std::sync::Arc;

pub use crate::erreurs::ErreurNacm;
use nos_data::arbre::ArbreDonnees;

/// Type d'opération contrôlée par NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeAcces {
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
    Permis,
    /// L'opération est refusée, sans divulguer le motif ni l'existence du nœud.
    Refuse,
}

/// Session locale de récupération, créée uniquement par l'option de démarrage locale.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionRecuperation {
    _scelle: (),
}

impl SessionRecuperation {
    /// Crée le sceau après lecture de l'option locale de démarrage, jamais depuis un paquet réseau.
    pub(crate) fn depuis_demarrage_local() -> Self {
        Self { _scelle: () }
    }
}

impl std::fmt::Debug for SessionRecuperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionRecuperation([expurgée])")
    }
}

/// Identité et groupes figés pour toute la durée d'une requête nord.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionNacm {
    /// Nom de l'utilisateur authentifié.
    pub utilisateur: String,
    /// Groupes connus au début de la requête.
    pub groupes: Vec<String>,
    /// Groupes du transport, ignorés si `enable-external-groups` est désactivé.
    groupes_transport: Vec<String>,
    /// Indique une session de récupération locale; une valeur réseau est toujours ignorée.
    recuperation_locale: bool,
}

impl std::fmt::Debug for SessionNacm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionNacm")
            .field("utilisateur", &"[expurgé]")
            .field("groupes", &"[expurgés]")
            .field("recuperation_locale", &self.recuperation_locale)
            .finish()
    }
}

impl SessionNacm {
    /// Construit une session authentifiée sans privilège de récupération.
    pub fn authentifiee(utilisateur: String, groupes: Vec<String>) -> Self {
        Self {
            utilisateur,
            groupes,
            groupes_transport: Vec::new(),
            recuperation_locale: false,
        }
    }

    /// Construit une identité avec les groupes fournis par l'authentificateur de transport.
    pub fn authentifiee_avec_groupes_transport(
        utilisateur: String,
        groupes: Vec<String>,
        groupes_transport: Vec<String>,
    ) -> Self {
        Self {
            utilisateur,
            groupes,
            groupes_transport,
            recuperation_locale: false,
        }
    }

    /// Marque la session avec un sceau de récupération réservé au démarrage local.
    pub fn en_recuperation(mut self, sceau: &SessionRecuperation) -> Self {
        let _ = sceau;
        self.recuperation_locale = true;
        self
    }
}

/// Règle ordonnée d'autorisation sur une opération et un chemin YANG.
#[derive(Clone, PartialEq, Eq)]
pub struct RegleNacm {
    /// Nom de la règle, unique dans sa liste.
    pub nom: String,
    /// Motif de module ou `*`.
    pub module: String,
    /// Motif de chemin; `None` vise une opération RPC.
    pub chemin: Option<String>,
    /// Nom RPC ou `*` pour une opération protocole.
    pub rpc: Option<String>,
    /// Opérations couvertes par la règle.
    pub acces: Vec<TypeAcces>,
    /// Valeur NACM spéciale `*`, distincte d'une liste de bits vide.
    pub tous_acces: bool,
    /// Groupes auxquels la règle s'applique.
    pub groupes: Vec<String>,
    /// Motif de commande déjà tokenisée; `*` correspond à un token complet seulement.
    pub commande: Option<Vec<String>>,
    /// Décision de la première règle correspondante.
    pub decision: DecisionNacm,
    /// Type de cible; `None` applique la règle aux opérations RPC et aux nœuds de données.
    pub type_regle: Option<TypeRegleNacm>,
}

impl std::fmt::Debug for RegleNacm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegleNacm")
            .field("nom", &"[expurgé]")
            .field("module", &"[expurgé]")
            .field("chemin", &self.chemin.as_ref().map(|_| "[expurgé]"))
            .field("rpc", &self.rpc.as_ref().map(|_| "[expurgé]"))
            .field("acces", &"[bits expurgés]")
            .field("groupes", &"[expurgés]")
            .field("commande", &self.commande.as_ref().map(|_| "[expurgée]"))
            .field("decision", &self.decision)
            .field("type_regle", &self.type_regle)
            .finish()
    }
}

/// Portée d'une règle NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeRegleNacm {
    /// RPC ou commande protégée par `exec`.
    OperationProtocole,
    /// Nœud de données, action ou notification.
    NoeudDonnees,
}

/// Liste ordonnée de règles NACM.
#[derive(Clone, PartialEq, Eq)]
pub struct ListeReglesNacm {
    /// Groupes couverts; vide signifie tous les groupes.
    pub groupes: Vec<String>,
    /// Règles évaluées dans l'ordre du vecteur.
    pub regles: Vec<RegleNacm>,
    /// Groupes locaux liés explicitement à des utilisateurs.
    pub utilisateurs: Vec<String>,
    /// Groupes issus de l'identité transport, utilisables seulement si activés.
    pub groupes_externes: Vec<String>,
}

impl std::fmt::Debug for ListeReglesNacm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListeReglesNacm")
            .field("groupes", &"[expurgés]")
            .field("utilisateurs", &"[expurgés]")
            .field("groupes_externes", &"[expurgés]")
            .field("nombre_regles", &self.regles.len())
            .finish()
    }
}

/// Instantané immuable de la configuration NACM au début d'une requête.
#[derive(Clone, PartialEq, Eq)]
pub struct ReglesEnVigueur {
    /// Numéro de génération monotone du chargement.
    pub generation: u64,
    /// Active ou désactive NACM selon `enable-nacm`.
    pub actif: bool,
    /// Distingue `enable-nacm=false` d'une configuration non encore opérationnelle.
    pub configuration_operationnelle: bool,
    /// Autorise l'ajout des groupes fournis par le transport à l'identité locale.
    pub groupes_externes_actifs: bool,
    /// Valeurs de repli pour les opérations sans règle correspondante.
    pub exec_defaut: DecisionNacm,
    /// Valeur de repli pour les lectures sans règle correspondante.
    pub lecture_defaut: DecisionNacm,
    /// Valeur de repli pour les écritures sans règle correspondante.
    pub ecriture_defaut: DecisionNacm,
    /// Listes évaluées strictement dans leur ordre de configuration.
    pub listes: Vec<ListeReglesNacm>,
}

impl std::fmt::Debug for ReglesEnVigueur {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReglesEnVigueur")
            .field("generation", &self.generation)
            .field("actif", &self.actif)
            .field("groupes_externes_actifs", &self.groupes_externes_actifs)
            .field("regles", &"[expurgées]")
            .finish()
    }
}

/// Opération nord à autoriser avant tout effet observable.
#[derive(Clone, PartialEq, Eq)]
pub struct DemandeNacm {
    /// Nom du module YANG, ou chaîne vide pour une commande globale.
    pub module: String,
    /// Chemin YANG ou nom RPC/commande déjà tokenisée.
    pub chemin_ou_operation: String,
    /// Type de contrôle demandé.
    pub acces: TypeAcces,
    /// Extension NACM `default-deny-all` applicable à la cible.
    pub default_deny_all: bool,
    /// Indique une commande CLI dont les tokens sont séparés et sûrs.
    pub commande_tokenisee: Option<Vec<String>>,
    /// Type exact de règle recherché; `None` utilise la portée de `acces`.
    pub type_regle: Option<TypeRegleNacm>,
    /// Marqueur YANG `default-deny-write` sur la cible.
    pub default_deny_write: bool,
    /// Opération NETCONF fermée : exception normative, toujours permise après recovery.
    pub close_session: bool,
    /// Opération NETCONF qui est refusée par défaut (`kill-session`/`delete-config`).
    pub operation_protegee: bool,
    /// Le RPC est défini dans un module annoncé par les capacités serveur.
    pub module_annonce: bool,
}

impl std::fmt::Debug for DemandeNacm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandeNacm")
            .field("cible", &"[expurgée]")
            .field("acces", &self.acces)
            .field(
                "commande_tokenisee",
                &self.commande_tokenisee.as_ref().map(|_| "[expurgée]"),
            )
            .finish()
    }
}

/// Nombre de refus observés par catégorie.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CompteursNacm {
    /// Opérations RPC ou commandes refusées.
    pub operations_refusees: u64,
    /// Écritures de données refusées.
    pub ecritures_refusees: u64,
    /// Notifications masquées ou refusées.
    pub notifications_refusees: u64,
}

/// Moteur NACM lié à un instantané immuable.
#[derive(Debug, Clone)]
pub struct MoteurNacm {
    regles: Arc<ReglesEnVigueur>,
    recuperation: Option<SessionRecuperation>,
}

impl MoteurNacm {
    /// Crée un moteur à partir des règles publiées et d'une éventuelle récupération locale.
    pub fn charger(
        regles: ReglesEnVigueur,
        recuperation: Option<SessionRecuperation>,
    ) -> Result<Self, ErreurNacm> {
        if regles.generation == 0 {
            return Err(ErreurNacm::ConfigurationInvalide);
        }
        Ok(Self {
            regles: Arc::new(regles),
            recuperation,
        })
    }

    /// Retourne l'instantané conservé pour toute la requête courante.
    pub fn regles(&self) -> &ReglesEnVigueur {
        &self.regles
    }

    /// Évalue une opération en mode refus par défaut; l'ordre des règles est conservé.
    pub fn autoriser_operation(
        &self,
        session: &SessionNacm,
        demande: &DemandeNacm,
    ) -> Result<DecisionNacm, ErreurNacm> {
        if session.recuperation_locale && self.recuperation.is_some() {
            return Ok(DecisionNacm::Permis);
        }
        if !self.regles.actif {
            return Ok(DecisionNacm::Permis);
        }
        if demande.close_session {
            return Ok(DecisionNacm::Permis);
        }
        if !self.regles.configuration_operationnelle
            && matches!(
                demande.acces,
                TypeAcces::Create | TypeAcces::Update | TypeAcces::Delete
            )
            && !(session.recuperation_locale && self.recuperation.is_some())
        {
            return Ok(DecisionNacm::Refuse);
        }
        if demande.module.is_empty() && demande.chemin_ou_operation.is_empty() {
            return Err(ErreurNacm::RegleInvalide);
        }
        let acces = demande.acces;
        let mut groupes = session.groupes.clone();
        if self.regles.groupes_externes_actifs {
            groupes.extend(session.groupes_transport.iter().cloned());
        }
        let a_groupes = self.regles.listes.iter().any(|liste| {
            liste.utilisateurs.iter().any(|u| u == &session.utilisateur)
                || liste.groupes.iter().any(|g| groupes.contains(g))
                || (self.regles.groupes_externes_actifs
                    && liste.groupes_externes.iter().any(|g| groupes.contains(g)))
        });
        if !a_groupes {
            return Ok(self.defaut_operation(acces, demande));
        }
        for liste in &self.regles.listes {
            if !liste.utilisateurs.iter().any(|u| u == &session.utilisateur)
                && !liste.groupes.is_empty()
                && !liste.groupes.iter().any(|g| groupes.contains(g))
                && !(self.regles.groupes_externes_actifs
                    && liste.groupes_externes.iter().any(|g| groupes.contains(g)))
            {
                continue;
            }
            for regle in &liste.regles {
                let module = regle.module == "*" || regle.module == demande.module;
                let operation = regle.chemin.as_deref().is_none_or(|p| {
                    p == demande.chemin_ou_operation
                        || demande
                            .chemin_ou_operation
                            .strip_prefix(p)
                            .is_some_and(|reste| reste.starts_with('/') || reste.starts_with('['))
                });
                let rpc = regle
                    .rpc
                    .as_deref()
                    .is_none_or(|nom| nom == "*" || nom == demande.chemin_ou_operation);
                let groupe =
                    regle.groupes.is_empty() || regle.groupes.iter().any(|g| groupes.contains(g));
                let type_regle = demande.type_regle.is_none_or(|type_demande| {
                    regle
                        .type_regle
                        .is_none_or(|type_regle| type_regle == type_demande)
                });
                let commande = regle.commande.as_ref().is_none_or(|motif| {
                    demande.commande_tokenisee.as_ref().is_some_and(|tokens| {
                        motif.len() == tokens.len()
                            && motif.iter().zip(tokens).all(|(m, t)| m == "*" || m == t)
                    })
                });
                if module
                    && operation
                    && rpc
                    && groupe
                    && commande
                    && type_regle
                    && (regle.tous_acces || regle.acces.contains(&acces))
                {
                    return Ok(regle.decision);
                }
            }
        }
        Ok(self.defaut_operation(acces, demande))
    }

    fn defaut_operation(&self, acces: TypeAcces, demande: &DemandeNacm) -> DecisionNacm {
        if demande.operation_protegee
            || (demande.default_deny_all && (acces != TypeAcces::Exec || demande.module_annonce))
        {
            return DecisionNacm::Refuse;
        }
        let ecriture = matches!(
            acces,
            TypeAcces::Create | TypeAcces::Update | TypeAcces::Delete
        );
        if ecriture && demande.default_deny_write {
            return DecisionNacm::Refuse;
        }
        match acces {
            TypeAcces::Read => self.regles.lecture_defaut,
            TypeAcces::Exec => self.regles.exec_defaut,
            TypeAcces::Create | TypeAcces::Update | TypeAcces::Delete => {
                self.regles.ecriture_defaut
            }
        }
    }

    /// Élague les données non lisibles; tant que WP710 n'est pas raccordé, refuse sans fuite.
    pub fn filtrer_lecture(
        &self,
        _session: &SessionNacm,
        _arbre: &ArbreDonnees,
    ) -> Result<ArbreDonnees, ErreurNacm> {
        Err(ErreurNacm::LectureRefusee)
    }

    /// Vérifie les droits de lecture portant sur une notification.
    pub fn autoriser_notification(
        &self,
        session: &SessionNacm,
        notification: &crate::notifications::NotificationNord,
    ) -> Result<DecisionNacm, ErreurNacm> {
        self.autoriser_operation(
            session,
            &DemandeNacm {
                module: notification.module.clone(),
                chemin_ou_operation: notification.nom.clone(),
                acces: TypeAcces::Read,
                default_deny_all: false,
                commande_tokenisee: None,
                type_regle: Some(TypeRegleNacm::NoeudDonnees),
                default_deny_write: false,
                close_session: false,
                operation_protegee: false,
                module_annonce: true,
                type_regle: Some(TypeRegleNacm::NoeudDonnees),
                default_deny_write: false,
                close_session: false,
                operation_protegee: false,
                module_annonce: true,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{DecisionNacm, ErreurNacm, MoteurNacm, ReglesEnVigueur, SessionNacm};

    #[test]
    fn la_generation_zero_est_refusee() {
        let regles = ReglesEnVigueur {
            generation: 0,
            actif: true,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut: DecisionNacm::Refuse,
            lecture_defaut: DecisionNacm::Refuse,
            ecriture_defaut: DecisionNacm::Refuse,
            listes: Vec::new(),
        };
        assert!(matches!(
            MoteurNacm::charger(regles, None),
            Err(ErreurNacm::ConfigurationInvalide)
        ));
    }

    #[test]
    fn une_session_authentifiee_ne_peut_pas_activer_la_recuperation() {
        let session = SessionNacm::authentifiee("operateur".to_owned(), Vec::new());
        assert!(!session.recuperation_locale);
    }
}
