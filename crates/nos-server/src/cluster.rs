//! Cycle de vie du nœud serveur membre d'une grappe Raft.

use std::{
    collections::HashSet,
    fmt,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use nos_store::{
    erreurs::ErreurStockage,
    moteur::{Magasin, NumeroCommit},
    replication::{ConfigGrappe, EvenementGrappe, Grappe, Role, StatutGrappe},
};

/// Configuration de la grappe et version maximale de protocole annoncée localement.
#[derive(Debug, Clone)]
pub struct ConfigNoeud {
    /// Paramètres du nœud Raft local.
    pub grappe: ConfigGrappe,
    /// Version maximale annoncée par ce binaire.
    pub protocole_max: u16,
    /// Crée une nouvelle grappe au démarrage si vrai.
    pub creer: bool,
}

/// Résumé de la reprise des intentions de transactions après élection.
#[derive(Debug, Clone, Default)]
pub struct RapportReprise {
    /// Nombre de transactions inachevées ramenées à la copie de référence.
    pub transactions_reprises: u32,
    /// Nombre d'éléments de file vérifiés pendant la reprise.
    pub elements_file_verifies: u32,
}

/// Catégories sûres retournées par les tâches de meneur; aucun texte libre n'est propagé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategorieErreurTache {
    /// La reprise d'une intention a échoué.
    Reprise,
    /// La vérification de file a échoué.
    File,
    /// Le démarrage des tâches a échoué.
    Demarrage,
}

/// Tâches applicatives qui suivent l'état de meneur.
pub trait TachesMeneur: Send + Sync {
    /// Termine les intentions laissées par l'ancien meneur sans renvoi aveugle.
    fn conclure_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<RapportReprise, CategorieErreurTache>> + Send + '_>>;
    /// Démarre les tâches réservées au meneur pour le mandat donné.
    fn demarrer(
        &self,
        terme: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), CategorieErreurTache>> + Send + '_>>;
    /// Arrête les tâches réservées au meneur.
    fn arreter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// Interface d'émission et d'effacement des alarmes de grappe.
pub trait SignalAlarmeGrappe: Send + Sync {
    /// Lève une alarme avec son type, le membre optionnel et un texte sans secret.
    fn lever(&self, type_alarme: &'static str, noeud: Option<u64>, texte: &str);
    /// Efface l'alarme de ce type pour le membre optionnel.
    fn effacer(&self, type_alarme: &'static str, noeud: Option<u64>);
}

/// Identité d'alarme lorsque le nœud est perdu.
pub const ALARME_NOEUD_PERDU: &str = "nos-grappe-noeud-perdu";
/// Identité d'alarme lorsque la majorité est perdue.
pub const ALARME_QUORUM_PERDU: &str = "nos-grappe-quorum-perdu";
/// Identité d'alarme lorsque le journal d'un membre est en retard.
pub const ALARME_NOEUD_EN_RETARD: &str = "nos-grappe-noeud-en-retard";
/// Identité d'alarme lorsque l'admission d'un membre est refusée.
pub const ALARME_NOEUD_REFUSE: &str = "nos-grappe-noeud-refuse";

/// Erreur exposée par la gestion de grappe du serveur.
#[derive(Debug)]
pub enum ErreurCluster {
    /// Le nœud local n'est pas meneur; l'adresse connue est donnée si possible.
    PasMeneur {
        /// Adresse du meneur connue localement.
        meneur_connu: Option<String>,
    },
    /// La majorité des membres n'est pas disponible.
    QuorumPerdu,
    /// Un ou plusieurs membres sont injoignables pendant une mise à jour.
    GrappeIncomplete {
        /// Identifiants des membres injoignables.
        injoignables: Vec<u64>,
    },
    /// Le membre redémarré n'est pas revenu synchronisé dans le délai prévu.
    NoeudNonRevenu {
        /// Identifiant du membre qui n'est pas revenu.
        id: u64,
    },
    /// Une orchestration a été annulée avant l'activation du protocole cible.
    Annulee,
    /// L'activation est déjà validée et ne peut plus être annulée.
    DejaActivee,
    /// Une tâche applicative de transition de meneur a échoué.
    Taches(CategorieErreurTache),
    /// Une opération du magasin ou de Raft a échoué.
    Stockage(ErreurStockage),
}

impl fmt::Display for ErreurCluster {
    /// Formate l'erreur avec son contexte utile à l'opérateur.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasMeneur { meneur_connu } => write!(
                f,
                "ce nœud n'est pas meneur (meneur connu : {meneur_connu:?})"
            ),
            Self::QuorumPerdu => f.write_str("quorum de grappe perdu"),
            Self::GrappeIncomplete { injoignables } => write!(
                f,
                "grappe incomplète, membres injoignables : {injoignables:?}"
            ),
            Self::NoeudNonRevenu { id } => write!(f, "le nœud {id} n'est pas revenu synchronisé"),
            Self::Annulee => f.write_str("mise à jour annulée"),
            Self::DejaActivee => f.write_str("la version de protocole est déjà activée"),
            Self::Taches(_) => f.write_str("échec des tâches de meneur (détail expurgé)"),
            Self::Stockage(erreur) => write!(f, "{erreur}"),
        }
    }
}

impl std::error::Error for ErreurCluster {}

impl From<ErreurStockage> for ErreurCluster {
    /// Enveloppe une erreur du magasin sans perdre sa variante typée.
    fn from(erreur: ErreurStockage) -> Self {
        Self::Stockage(erreur)
    }
}

/// Jeton opaque associé au mandat de meneur courant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JetonMeneur {
    /// Mandat Raft au moment de l'émission du jeton.
    pub terme: u64,
}

/// Serveur local qui relie les tâches d'application à la grappe Raft.
struct EtatNoeud {
    grappe: Mutex<Option<Arc<Grappe>>>,
    magasin: Arc<Magasin>,
    taches: Arc<dyn TachesMeneur>,
    alarmes: Arc<dyn SignalAlarmeGrappe>,
    delai: Duration,
    alarmes_actives: Mutex<HashSet<(&'static str, Option<u64>)>>,
    arrete: std::sync::atomic::AtomicBool,
    meneur_actif: std::sync::atomic::AtomicBool,
    transition: tokio::sync::Mutex<()>,
}

/// Serveur local qui relie les tâches d'application à la grappe Raft.
pub struct NoeudGrappe {
    etat: Arc<EtatNoeud>,
    surveillant: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl fmt::Debug for NoeudGrappe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoeudGrappe")
            .field("statut", &self.statut())
            .finish_non_exhaustive()
    }
}

impl NoeudGrappe {
    /// Démarre le nœud, branche les écritures sur Raft et traite les changements de rôle.
    pub async fn demarrer(
        mut config: ConfigNoeud,
        magasin: Arc<Magasin>,
        taches: Arc<dyn TachesMeneur>,
        alarmes: Arc<dyn SignalAlarmeGrappe>,
    ) -> Result<Self, ErreurCluster> {
        let delai = config.grappe.delais.delai_reseau;
        // L'API du magasin décrit dans `pairs` les autres votants. Certains
        // appelants fournissent la liste complète, nœud local inclus.
        config.grappe.pairs.retain(|pair| {
            pair.id != config.grappe.id_noeud && pair.adresse != config.grappe.adresse
        });
        let moteur = if config.creer {
            match tokio::time::timeout(
                delai,
                Grappe::creer(config.grappe.clone(), Arc::clone(&magasin)),
            )
            .await
            .map_err(|_| ErreurCluster::QuorumPerdu)?
            {
                Ok(grappe) => grappe,
                Err(ErreurStockage::GrappeExistante) => tokio::time::timeout(
                    delai,
                    Grappe::demarrer(config.grappe, Arc::clone(&magasin)),
                )
                .await
                .map_err(|_| ErreurCluster::QuorumPerdu)??,
                Err(erreur) => return Err(erreur.into()),
            }
        } else {
            tokio::time::timeout(delai, Grappe::demarrer(config.grappe, Arc::clone(&magasin)))
                .await
                .map_err(|_| ErreurCluster::QuorumPerdu)??
        };
        let etat = Arc::new(EtatNoeud {
            grappe: Mutex::new(Some(Arc::new(moteur))),
            magasin,
            taches,
            alarmes,
            delai,
            alarmes_actives: Mutex::new(HashSet::new()),
            arrete: std::sync::atomic::AtomicBool::new(false),
            meneur_actif: std::sync::atomic::AtomicBool::new(false),
            transition: tokio::sync::Mutex::new(()),
        });
        let mut recepteur = {
            let garde = etat.grappe.lock().map_err(|_| ErreurCluster::QuorumPerdu)?;
            garde.as_ref().ok_or(ErreurCluster::QuorumPerdu)?.abonner()
        };
        let etat_tache = Arc::clone(&etat);
        let surveillant = tokio::spawn(async move {
            loop {
                match recepteur.recv().await {
                    Ok(EvenementGrappe::DevientMeneur { terme }) => {
                        transition_meneur(&etat_tache, terme).await;
                    }
                    Ok(EvenementGrappe::DevientSuiveur { meneur, .. }) => {
                        transition_suiveur(
                            &etat_tache,
                            meneur.as_ref().map(|p| p.adresse.as_str()),
                        )
                        .await;
                    }
                    Ok(EvenementGrappe::QuorumPerdu) => alarme(
                        &etat_tache,
                        ALARME_QUORUM_PERDU,
                        None,
                        true,
                        "la majorité de la grappe est perdue",
                    ),
                    Ok(EvenementGrappe::QuorumRetrouve) => {
                        alarme(&etat_tache, ALARME_QUORUM_PERDU, None, false, "")
                    }
                    Ok(EvenementGrappe::NoeudPerdu { id }) => alarme(
                        &etat_tache,
                        ALARME_NOEUD_PERDU,
                        Some(id),
                        true,
                        "un membre de la grappe ne répond plus",
                    ),
                    Ok(EvenementGrappe::NoeudRetrouve { id }) => {
                        alarme(&etat_tache, ALARME_NOEUD_PERDU, Some(id), false, "")
                    }
                    Ok(EvenementGrappe::MembresChanges) => maj_alarmes_retard(&etat_tache),
                    Ok(EvenementGrappe::NoeudDesactive { .. }) => alarme(
                        &etat_tache,
                        ALARME_NOEUD_REFUSE,
                        None,
                        true,
                        "ce nœud est désactivé par la grappe",
                    ),
                    Ok(EvenementGrappe::ProtocoleActive(_) | EvenementGrappe::LectureSeule(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        maj_alarmes_retard(&etat_tache)
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
                if etat_tache.arrete.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
            }
        });
        let noeud = Self {
            etat,
            surveillant: Mutex::new(Some(surveillant)),
        };
        let statut = noeud.statut();
        if statut.role == Role::Meneur {
            transition_meneur(&noeud.etat, statut.terme).await;
        }
        Ok(noeud)
    }
    /// Rend un jeton seulement si le nœud est meneur et détient le quorum.
    pub fn jeton(&self) -> Result<JetonMeneur, ErreurCluster> {
        let statut = self.statut();
        if statut.role != Role::Meneur {
            return Err(ErreurCluster::PasMeneur {
                meneur_connu: statut.meneur.map(|m| m.adresse),
            });
        }
        if statut.connectes.len() <= statut.membres.len() / 2 {
            return Err(ErreurCluster::QuorumPerdu);
        }
        Ok(JetonMeneur {
            terme: statut.terme,
        })
    }
    /// Refuse une écriture sur un suiveur avant tout travail applicatif.
    pub fn refuser_si_suiveur(&self) -> Result<(), ErreurCluster> {
        self.jeton().map(|_| ())
    }
    /// Rend le statut des membres et du journal local.
    pub fn statut(&self) -> StatutGrappe {
        match self.etat.grappe.lock() {
            Ok(garde) => garde
                .as_ref()
                .map(|grappe| grappe.statut())
                .unwrap_or_else(|| StatutGrappe {
                    id_noeud: 0,
                    role: Role::Desactive,
                    meneur: None,
                    terme: 0,
                    membres: Vec::new(),
                    connectes: Vec::new(),
                    dernier_applique: NumeroCommit(0),
                    protocole_actif: 0,
                    lecture_seule: true,
                }),
            Err(_) => StatutGrappe {
                id_noeud: 0,
                role: Role::Desactive,
                meneur: None,
                terme: 0,
                membres: Vec::new(),
                connectes: Vec::new(),
                dernier_applique: NumeroCommit(0),
                protocole_actif: 0,
                lecture_seule: true,
            },
        }
    }
    pub(crate) async fn activer_version(&self, version: u16) -> Result<(), ErreurCluster> {
        let moteur = {
            let garde = self
                .etat
                .grappe
                .lock()
                .map_err(|_| ErreurCluster::QuorumPerdu)?;
            Arc::clone(garde.as_ref().ok_or(ErreurCluster::QuorumPerdu)?)
        };
        tokio::time::timeout(self.etat.delai, async move {
            moteur.activer_version_protocole(version).await
        })
        .await
        .map_err(|_| ErreurCluster::QuorumPerdu)??;
        Ok(())
    }
    /// Attend une lecture confirmée par le quorum et rend le numéro de commit courant.
    pub async fn lecture_a_jour(&self) -> Result<NumeroCommit, ErreurCluster> {
        let moteur = {
            let garde = self
                .etat
                .grappe
                .lock()
                .map_err(|_| ErreurCluster::QuorumPerdu)?;
            Arc::clone(garde.as_ref().ok_or(ErreurCluster::QuorumPerdu)?)
        };
        tokio::time::timeout(
            self.etat.delai,
            async move { moteur.lecture_lineaire().await },
        )
        .await
        .map_err(|_| ErreurCluster::QuorumPerdu)?
        .map_err(Into::into)
    }
    /// Arrête les tâches de meneur puis le moteur Raft.
    pub async fn arreter(self) -> Result<(), ErreurCluster> {
        self.etat
            .arrete
            .store(true, std::sync::atomic::Ordering::Release);
        transition_suiveur(&self.etat, None).await;
        self.etat.magasin.debrancher_replication();
        let moteur = self
            .etat
            .grappe
            .lock()
            .map_err(|_| ErreurCluster::QuorumPerdu)?
            .take();
        if let Some(moteur) = moteur {
            let moteur = Arc::try_unwrap(moteur).map_err(|_| ErreurCluster::QuorumPerdu)?;
            tokio::time::timeout(self.etat.delai, moteur.arreter())
                .await
                .map_err(|_| ErreurCluster::QuorumPerdu)??;
        }
        if let Ok(mut garde) = self.surveillant.lock()
            && let Some(tache) = garde.take()
        {
            tache.abort();
        }
        Ok(())
    }
}

async fn transition_meneur(etat: &Arc<EtatNoeud>, terme: u64) {
    let _transition = etat.transition.lock().await;
    if etat.arrete.load(std::sync::atomic::Ordering::Acquire) {
        return;
    }
    if etat
        .meneur_actif
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    if tokio::time::timeout(etat.delai, etat.taches.conclure_intentions())
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        etat.meneur_actif
            .store(false, std::sync::atomic::Ordering::Release);
        alarme(
            etat,
            ALARME_NOEUD_REFUSE,
            None,
            true,
            "la reprise des intentions a échoué",
        );
        return;
    }
    if tokio::time::timeout(etat.delai, etat.taches.demarrer(terme))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        etat.meneur_actif
            .store(false, std::sync::atomic::Ordering::Release);
        let _ = tokio::time::timeout(etat.delai, etat.taches.arreter()).await;
        alarme(
            etat,
            ALARME_NOEUD_REFUSE,
            None,
            true,
            "le démarrage des tâches de meneur a échoué",
        );
        let grappe = etat
            .grappe
            .lock()
            .ok()
            .and_then(|garde| garde.as_ref().map(Arc::clone));
        if let Some(grappe) = grappe {
            let _ =
                tokio::time::timeout(
                    etat.delai,
                    async move { grappe.transferer_meneur(None).await },
                )
                .await;
        }
    } else {
        alarme(etat, ALARME_NOEUD_REFUSE, None, false, "");
    }
}

async fn transition_suiveur(etat: &Arc<EtatNoeud>, _meneur: Option<&str>) {
    let _transition = etat.transition.lock().await;
    etat.meneur_actif
        .store(false, std::sync::atomic::Ordering::Release);
    etat.taches.arreter().await;
}

fn alarme(etat: &EtatNoeud, nom: &'static str, noeud: Option<u64>, active: bool, texte: &str) {
    if let Ok(mut actives) = etat.alarmes_actives.lock() {
        if active {
            if actives.insert((nom, noeud)) {
                etat.alarmes.lever(nom, noeud, texte);
            }
        } else if actives.remove(&(nom, noeud)) {
            etat.alarmes.effacer(nom, noeud);
        }
    }
}

fn maj_alarmes_retard(etat: &EtatNoeud) {
    if let Ok(garde) = etat.grappe.lock()
        && let Some(grappe) = garde.as_ref()
    {
        for membre in grappe.statut().membres {
            alarme(
                etat,
                ALARME_NOEUD_EN_RETARD,
                Some(membre.id),
                membre.etat_journal != nos_store::replication::EtatJournal::ASynchronise,
                "le journal du membre est en retard",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-HA-REPLICATION-02
    #[test]
    fn refus_suiveur_indique_une_erreur_typable() {
        let erreur = ErreurCluster::PasMeneur {
            meneur_connu: Some("127.0.0.1:9000".to_owned()),
        };
        assert!(erreur.to_string().contains("127.0.0.1:9000"));
        assert!(matches!(erreur, ErreurCluster::PasMeneur { .. }));
    }
}
