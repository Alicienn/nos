//! Modèle public du contrôle d'accès NACM (RFC 8341, WP703).
//!
//! Cette API décrit l'instantané de règles et les requêtes évaluées par le moteur de WP710.
//! Les opérations inconnues ou non encore raccordées refusent l'accès (échec fermé).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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
    operations_refusees: Arc<AtomicU64>,
    ecritures_refusees: Arc<AtomicU64>,
    notifications_refusees: Arc<AtomicU64>,
}

impl MoteurNacm {
    /// Crée un moteur à partir des règles publiées et d'une éventuelle récupération locale.
    pub fn charger(
        regles: ReglesEnVigueur,
        recuperation: Option<SessionRecuperation>,
    ) -> Result<Self, ErreurNacm> {
        // Référence interne au constructeur local; aucune interface réseau ne peut l'appeler.
        let _constructeur_local: fn() -> SessionRecuperation =
            SessionRecuperation::depuis_demarrage_local;
        if regles.generation == 0 {
            return Err(ErreurNacm::ConfigurationInvalide);
        }
        Ok(Self {
            regles: Arc::new(regles),
            recuperation,
            operations_refusees: Arc::new(AtomicU64::new(0)),
            ecritures_refusees: Arc::new(AtomicU64::new(0)),
            notifications_refusees: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Retourne l'instantané conservé pour toute la requête courante.
    pub fn regles(&self) -> &ReglesEnVigueur {
        &self.regles
    }

    /// Renvoie un instantané des compteurs monotones de refus observés par ce moteur.
    pub fn compteurs(&self) -> CompteursNacm {
        CompteursNacm {
            operations_refusees: self.operations_refusees.load(Ordering::Relaxed),
            ecritures_refusees: self.ecritures_refusees.load(Ordering::Relaxed),
            notifications_refusees: self.notifications_refusees.load(Ordering::Relaxed),
        }
    }

    /// Évalue une opération en mode refus par défaut; l'ordre des règles est conservé.
    pub fn autoriser_operation(
        &self,
        session: &SessionNacm,
        demande: &DemandeNacm,
    ) -> Result<DecisionNacm, ErreurNacm> {
        let resultat = self.evaluer_operation(session, demande);
        if resultat == Ok(DecisionNacm::Refuse) {
            match demande.acces {
                TypeAcces::Create | TypeAcces::Update | TypeAcces::Delete => {
                    Self::incrementer(&self.ecritures_refusees);
                }
                TypeAcces::Exec => Self::incrementer(&self.operations_refusees),
                TypeAcces::Read => {}
            }
        }
        resultat
    }

    fn evaluer_operation(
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
        if demande.chemin_ou_operation.trim().is_empty() {
            return Err(ErreurNacm::RegleInvalide);
        }
        if demande.chemin_ou_operation.starts_with('/')
            && demande.type_regle != Some(TypeRegleNacm::OperationProtocole)
        {
            let chemin = nos_data::chemin::CheminDonnees::analyser(&demande.chemin_ou_operation)
                .map_err(|_| ErreurNacm::RegleInvalide)?;
            if chemin.est_racine() {
                return Err(ErreurNacm::RegleInvalide);
            }
        }
        let acces = demande.acces;
        let groupe_present = |groupe: &str| {
            session.groupes.iter().any(|g| g == groupe)
                || self.regles.groupes_externes_actifs
                    && session.groupes_transport.iter().any(|g| g == groupe)
        };
        let a_groupes = self.regles.listes.iter().any(|liste| {
            liste.utilisateurs.iter().any(|u| u == &session.utilisateur)
                || liste.groupes.iter().any(|g| groupe_present(g))
                || (self.regles.groupes_externes_actifs
                    && liste.groupes_externes.iter().any(|g| groupe_present(g)))
        });
        if !a_groupes {
            return Ok(self.defaut_operation(acces, demande));
        }
        for liste in &self.regles.listes {
            if !liste.utilisateurs.iter().any(|u| u == &session.utilisateur)
                && !liste.groupes.iter().any(|g| groupe_present(g))
                && !(self.regles.groupes_externes_actifs
                    && liste.groupes_externes.iter().any(|g| groupe_present(g)))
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
                    regle.groupes.is_empty() || regle.groupes.iter().any(|g| groupe_present(g));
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

    fn incrementer(compteur: &AtomicU64) {
        let _ = compteur.try_update(Ordering::Relaxed, Ordering::Relaxed, |valeur| {
            Some(valeur.saturating_add(1))
        });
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

    /// Élague les nœuds non lisibles et conserve les ancêtres nécessaires aux nœuds autorisés.
    pub fn filtrer_lecture(
        &self,
        session: &SessionNacm,
        arbre: &ArbreDonnees,
    ) -> Result<ArbreDonnees, ErreurNacm> {
        if !self.regles.actif || (session.recuperation_locale && self.recuperation.is_some()) {
            return Ok(arbre.clone());
        }
        let mut autorises = Vec::new();
        for (chemin, vue) in arbre.parcourir() {
            let demande = DemandeNacm {
                module: vue.module().to_owned(),
                chemin_ou_operation: chemin.to_string(),
                acces: TypeAcces::Read,
                default_deny_all: false,
                commande_tokenisee: None,
                type_regle: Some(TypeRegleNacm::NoeudDonnees),
                default_deny_write: false,
                close_session: false,
                operation_protegee: false,
                module_annonce: true,
            };
            // `extraire` conserve tout le sous-arbre d'un chemin choisi. Ne choisir que les
            // feuilles autorisées (et les nœuds vides) empêche qu'un conteneur lisible ne
            // réintroduise ses descendants refusés.
            if self.evaluer_operation(session, &demande)? == DecisionNacm::Permis
                && vue.enfants().is_empty()
            {
                autorises.push(chemin);
            }
        }
        Ok(arbre.extraire(&autorises))
    }

    /// Vérifie les droits de lecture portant sur une notification.
    pub fn autoriser_notification(
        &self,
        session: &SessionNacm,
        notification: &crate::notifications::NotificationNord,
    ) -> Result<DecisionNacm, ErreurNacm> {
        let resultat = self.evaluer_operation(
            session,
            &DemandeNacm {
                module: notification.module.clone(),
                chemin_ou_operation: format!("/{}:{}", notification.module, notification.nom),
                acces: TypeAcces::Read,
                default_deny_all: false,
                commande_tokenisee: None,
                type_regle: Some(TypeRegleNacm::NoeudDonnees),
                default_deny_write: false,
                close_session: false,
                operation_protegee: false,
                module_annonce: true,
            },
        );
        if resultat == Ok(DecisionNacm::Refuse) {
            Self::incrementer(&self.notifications_refusees);
        }
        resultat
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DecisionNacm, DemandeNacm, ErreurNacm, ListeReglesNacm, MoteurNacm, RegleNacm,
        ReglesEnVigueur, SessionNacm, TypeAcces, TypeRegleNacm,
    };
    use std::sync::Arc;

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    fn configuration() -> ReglesEnVigueur {
        ReglesEnVigueur {
            generation: 1,
            actif: true,
            configuration_operationnelle: true,
            groupes_externes_actifs: false,
            exec_defaut: DecisionNacm::Refuse,
            lecture_defaut: DecisionNacm::Refuse,
            ecriture_defaut: DecisionNacm::Refuse,
            listes: Vec::new(),
        }
    }

    fn demande(acces: TypeAcces, cible: &str) -> DemandeNacm {
        DemandeNacm {
            module: "exemple".to_owned(),
            chemin_ou_operation: cible.to_owned(),
            acces,
            default_deny_all: false,
            commande_tokenisee: None,
            type_regle: None,
            default_deny_write: false,
            close_session: false,
            operation_protegee: false,
            module_annonce: true,
        }
    }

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

    #[test]
    fn les_chemins_vides_ou_mal_formes_sont_refuses() {
        let moteur = MoteurNacm::charger(configuration(), None).expect("configuration valide");
        let session = SessionNacm::authentifiee("utilisateur".to_owned(), Vec::new());
        assert_eq!(
            moteur.autoriser_operation(&session, &demande(TypeAcces::Read, "")),
            Err(ErreurNacm::RegleInvalide)
        );
        assert_eq!(
            moteur.autoriser_operation(&session, &demande(TypeAcces::Read, "/module:chemin[")),
            Err(ErreurNacm::RegleInvalide)
        );
    }

    #[test]
    fn les_compteurs_saturent_par_categorie_de_refus() {
        let moteur = MoteurNacm::charger(configuration(), None).expect("configuration valide");
        let session = SessionNacm::authentifiee("utilisateur".to_owned(), Vec::new());
        assert_eq!(
            moteur.autoriser_operation(&session, &demande(TypeAcces::Exec, "redemarrer")),
            Ok(DecisionNacm::Refuse)
        );
        assert_eq!(
            moteur.autoriser_operation(
                &session,
                &demande(TypeAcces::Update, "/exemple:systeme/secret"),
            ),
            Ok(DecisionNacm::Refuse)
        );
        let compteurs = moteur.compteurs();
        assert_eq!(compteurs.operations_refusees, 1);
        assert_eq!(compteurs.ecritures_refusees, 1);
        assert_eq!(compteurs.notifications_refusees, 0);
    }

    #[test]
    fn les_noms_injectes_ne_sont_pas_affiches() {
        let secret = "admin\\n\"cache";
        let session = SessionNacm::authentifiee(secret.to_owned(), vec![secret.to_owned()]);
        let demande = demande(TypeAcces::Exec, secret);
        assert!(!format!("{session:?} {demande:?}").contains(secret));
    }

    #[test]
    fn un_conteneur_lisible_ne_revele_pas_une_feuille_refusee() {
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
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
            .compiler()
            .expect("modèle compilé");
        let mut arbre = ArbreDonnees::nouveau(Arc::new(schema));
        let visible = CheminDonnees::analyser("/nacm-interne:top/visible").expect("chemin valide");
        let secret = CheminDonnees::analyser("/nacm-interne:top/secret").expect("chemin valide");
        arbre
            .definir_texte(&visible, "public")
            .expect("feuille créée");
        arbre
            .definir_texte(&secret, "privé")
            .expect("feuille créée");

        let mut regles = configuration();
        regles.listes.push(ListeReglesNacm {
            groupes: vec!["lecture".to_owned()],
            regles: vec![
                RegleNacm {
                    nom: "refuser-feuille".to_owned(),
                    module: "*".to_owned(),
                    chemin: Some("/nacm-interne:top/secret".to_owned()),
                    rpc: None,
                    acces: vec![TypeAcces::Read],
                    tous_acces: false,
                    groupes: Vec::new(),
                    commande: None,
                    decision: DecisionNacm::Refuse,
                    type_regle: Some(TypeRegleNacm::NoeudDonnees),
                },
                RegleNacm {
                    nom: "autoriser-conteneur".to_owned(),
                    module: "*".to_owned(),
                    chemin: Some("/nacm-interne:top".to_owned()),
                    rpc: None,
                    acces: vec![TypeAcces::Read],
                    tous_acces: false,
                    groupes: Vec::new(),
                    commande: None,
                    decision: DecisionNacm::Permis,
                    type_regle: Some(TypeRegleNacm::NoeudDonnees),
                },
            ],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let moteur = MoteurNacm::charger(regles, None).expect("configuration valide");
        let session = SessionNacm::authentifiee("lecteur".to_owned(), vec!["lecture".to_owned()]);

        let filtre = moteur
            .filtrer_lecture(&session, &arbre)
            .expect("filtrage réussi");
        assert!(filtre.obtenir(&visible).is_some());
        assert!(filtre.obtenir(&secret).is_none());
    }

    #[test]
    fn filtrage_grand_arbre_ne_revele_pas_la_cible_refusee() {
        use std::time::Instant;

        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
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
            .compiler()
            .expect("modèle compilé");
        let mut arbre = ArbreDonnees::nouveau(Arc::new(schema));
        for index in 0..2_000 {
            let identifiant = format!("device-{index:05}");
            for (nom, valeur) in [("visible", "état-public"), ("secret", "état-privé")] {
                let chemin = format!("/nacm-bench:records/item[id='{identifiant}']/{nom}");
                let chemin = CheminDonnees::analyser(&chemin).expect("chemin valide");
                arbre.definir_texte(&chemin, valeur).expect("feuille créée");
            }
        }

        let secret_refuse =
            CheminDonnees::analyser("/nacm-bench:records/item[id='device-00000']/secret")
                .expect("chemin valide");
        let mut regles = configuration();
        regles.lecture_defaut = DecisionNacm::Permis;
        regles.listes.push(ListeReglesNacm {
            groupes: vec!["lecture".to_owned()],
            regles: vec![RegleNacm {
                nom: "refuser-une-feuille".to_owned(),
                module: "*".to_owned(),
                chemin: Some(secret_refuse.to_string()),
                rpc: None,
                acces: vec![TypeAcces::Read],
                tous_acces: false,
                groupes: Vec::new(),
                commande: None,
                decision: DecisionNacm::Refuse,
                type_regle: Some(TypeRegleNacm::NoeudDonnees),
            }],
            utilisateurs: Vec::new(),
            groupes_externes: Vec::new(),
        });
        let moteur = MoteurNacm::charger(regles, None).expect("configuration valide");
        let session = SessionNacm::authentifiee("lecteur".to_owned(), vec!["lecture".to_owned()]);

        let debut = Instant::now();
        let filtre = moteur
            .filtrer_lecture(&session, &arbre)
            .expect("filtrage réussi");
        let duree = debut.elapsed();

        assert!(filtre.obtenir(&secret_refuse).is_none());
        assert!(filtre.taille() < arbre.taille());
        eprintln!("filtrage de 2 000 entrées: {duree:?}");
    }
}
