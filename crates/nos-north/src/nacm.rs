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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecuperation {
    _scelle: (),
}

impl SessionRecuperation {
    /// Crée le sceau après lecture de l'option locale de démarrage, jamais depuis un paquet réseau.
    pub fn depuis_demarrage_local() -> Self {
        Self { _scelle: () }
    }
}

/// Identité et groupes figés pour toute la durée d'une requête nord.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNacm {
    /// Nom de l'utilisateur authentifié.
    pub utilisateur: String,
    /// Groupes connus au début de la requête.
    pub groupes: Vec<String>,
    /// Indique une session de récupération locale; une valeur réseau est toujours ignorée.
    recuperation_locale: bool,
}

impl SessionNacm {
    /// Construit une session authentifiée sans privilège de récupération.
    pub fn authentifiee(utilisateur: String, groupes: Vec<String>) -> Self {
        Self {
            utilisateur,
            groupes,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegleNacm {
    /// Nom de la règle, unique dans sa liste.
    pub nom: String,
    /// Motif de module ou `*`.
    pub module: String,
    /// Motif de chemin; `None` vise une opération RPC.
    pub chemin: Option<String>,
    /// Opérations couvertes par la règle.
    pub acces: Vec<TypeAcces>,
    /// Groupes auxquels la règle s'applique.
    pub groupes: Vec<String>,
    /// Motif de commande déjà tokenisée; `*` correspond à un token complet seulement.
    pub commande: Option<Vec<String>>,
    /// Décision de la première règle correspondante.
    pub decision: DecisionNacm,
}

/// Liste ordonnée de règles NACM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeReglesNacm {
    /// Groupes couverts; vide signifie tous les groupes.
    pub groupes: Vec<String>,
    /// Règles évaluées dans l'ordre du vecteur.
    pub regles: Vec<RegleNacm>,
}

/// Instantané immuable de la configuration NACM au début d'une requête.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglesEnVigueur {
    /// Numéro de génération monotone du chargement.
    pub generation: u64,
    /// Active ou désactive NACM selon `enable-nacm`.
    pub actif: bool,
    /// Valeurs de repli pour les opérations sans règle correspondante.
    pub exec_defaut: DecisionNacm,
    /// Valeur de repli pour les lectures sans règle correspondante.
    pub lecture_defaut: DecisionNacm,
    /// Valeur de repli pour les écritures sans règle correspondante.
    pub ecriture_defaut: DecisionNacm,
    /// Listes évaluées strictement dans leur ordre de configuration.
    pub listes: Vec<ListeReglesNacm>,
}

/// Opération nord à autoriser avant tout effet observable.
#[derive(Debug, Clone, PartialEq, Eq)]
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
            return Err(ErreurNacm::ConfigurationInvalide(
                "la génération doit être strictement positive".to_owned(),
            ));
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
        if demande.module.is_empty() && demande.chemin_ou_operation.is_empty() {
            return Err(ErreurNacm::RegleInvalide("cible absente".to_owned()));
        }
        let acces = demande.acces;
        for liste in &self.regles.listes {
            if !liste.groupes.is_empty()
                && !liste.groupes.iter().any(|g| session.groupes.contains(g))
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
                let groupe = regle.groupes.is_empty()
                    || regle.groupes.iter().any(|g| session.groupes.contains(g));
                let commande = regle.commande.as_ref().is_none_or(|motif| {
                    demande.commande_tokenisee.as_ref().is_some_and(|tokens| {
                        motif.len() == tokens.len()
                            && motif.iter().zip(tokens).all(|(m, t)| m == "*" || m == t)
                    })
                });
                if module && operation && groupe && commande && regle.acces.contains(&acces) {
                    return Ok(regle.decision);
                }
            }
        }
        if demande.default_deny_all {
            return Ok(DecisionNacm::Refuse);
        }
        let defaut = match acces {
            TypeAcces::Read => self.regles.lecture_defaut,
            TypeAcces::Exec => self.regles.exec_defaut,
            TypeAcces::Create | TypeAcces::Update | TypeAcces::Delete => {
                self.regles.ecriture_defaut
            }
        };
        Ok(defaut)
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
            exec_defaut: DecisionNacm::Refuse,
            lecture_defaut: DecisionNacm::Refuse,
            ecriture_defaut: DecisionNacm::Refuse,
            listes: Vec::new(),
        };
        assert!(matches!(
            MoteurNacm::charger(regles, None),
            Err(ErreurNacm::ConfigurationInvalide(_))
        ));
    }

    #[test]
    fn une_session_authentifiee_ne_peut_pas_activer_la_recuperation() {
        let session = SessionNacm::authentifiee("operateur".to_owned(), Vec::new());
        assert!(!session.recuperation_locale);
    }
}
