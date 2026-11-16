//! Orchestration d'une mise à jour nœud par nœud sans interruption de la grappe.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use nos_store::replication::{EtatJournal, Role, StatutGrappe};

use crate::cluster::{ErreurCluster, NoeudGrappe};

/// Version de protocole cible de l'orchestration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VersionProtocole(pub u16);

/// Nœud et position dans la séquence de redémarrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtapeNoeud {
    /// Identifiant du nœud à redémarrer.
    pub id_noeud: u64,
    /// Position de l'étape, à partir de zéro.
    pub etape: usize,
}

/// Étapes ordonnées de redémarrage d'une grappe complète.
#[derive(Debug, Clone)]
pub struct PlanMiseAJour {
    /// Suiveurs en ordre croissant puis meneur en dernier.
    pub etapes: Vec<EtapeNoeud>,
    /// Version à activer après le retour synchronisé de tous les nœuds.
    pub version_cible: VersionProtocole,
}

impl PlanMiseAJour {
    /// Calcule un ordre déterministe et refuse une grappe incomplète ou sans meneur.
    pub fn calculer(
        statut: &StatutGrappe,
        version_cible: VersionProtocole,
    ) -> Result<Self, ErreurCluster> {
        let injoignables = statut
            .membres
            .iter()
            .filter(|m| !m.joignable || m.etat_journal == EtatJournal::Injoignable)
            .map(|m| m.id)
            .collect::<Vec<_>>();
        if !injoignables.is_empty() {
            return Err(ErreurCluster::GrappeIncomplete { injoignables });
        }
        let meneur = statut
            .membres
            .iter()
            .find(|m| m.role == Role::Meneur)
            .map(|m| m.id)
            .or_else(|| statut.meneur.as_ref().map(|m| m.id))
            .ok_or(ErreurCluster::PasMeneur { meneur_connu: None })?;
        let mut ids = statut
            .membres
            .iter()
            .filter(|m| m.id != meneur)
            .map(|m| m.id)
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.push(meneur);
        let etapes = ids
            .into_iter()
            .enumerate()
            .map(|(etape, id_noeud)| EtapeNoeud { id_noeud, etape })
            .collect();
        Ok(Self {
            etapes,
            version_cible,
        })
    }
}

/// Opérations de remplacement de binaire fournies par l'outil d'administration.
pub trait RedemarrageNoeud: Send + Sync {
    /// Installe la version cible sur le nœud puis le redémarre.
    fn mettre_a_jour(
        &self,
        id_noeud: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
    /// Restaure la version précédente sur le nœud.
    fn restaurer(
        &self,
        id_noeud: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>>;
}

/// État observable de l'orchestration de mise à jour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatMiseAJour {
    /// Aucun nœud n'a encore été modifié.
    EnAttente,
    /// Une étape est en cours.
    NoeudEnCours {
        /// Identifiant du membre redémarré.
        id: u64,
        /// Position dans le plan courant.
        etape: usize,
    },
    /// La nouvelle version de protocole est activée dans la grappe.
    ProtocoleActive,
    /// L'orchestration a été annulée et les changements restaurés.
    Annulee,
    /// L'étape a échoué.
    Echec {
        /// Nœud où l'échec a été constaté.
        noeud: u64,
        /// Cause de l'échec, sans secret.
        raison: String,
    },
}

/// Exécute séquentiellement un plan en attendant le rattrapage de chaque nœud.
struct EtatOrchestration {
    etat: EtatMiseAJour,
    modifie: Vec<u64>,
    lancee: bool,
}

/// Coordonne le redémarrage successif des membres et l'activation finale.
pub struct OrchestrationMiseAJour {
    noeud: Arc<NoeudGrappe>,
    plan: PlanMiseAJour,
    redemarrage: Arc<dyn RedemarrageNoeud>,
    etat: Mutex<EtatOrchestration>,
}

impl std::fmt::Debug for OrchestrationMiseAJour {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestrationMiseAJour")
            .field("plan", &self.plan)
            .field("etat", &self.etat())
            .finish_non_exhaustive()
    }
}

impl OrchestrationMiseAJour {
    /// Crée l'orchestration avec le nœud local et le mécanisme de redémarrage.
    pub fn nouvelle(
        noeud: Arc<NoeudGrappe>,
        plan: PlanMiseAJour,
        redemarrage: Arc<dyn RedemarrageNoeud>,
    ) -> Self {
        Self {
            noeud,
            plan,
            redemarrage,
            etat: Mutex::new(EtatOrchestration {
                etat: EtatMiseAJour::EnAttente,
                modifie: Vec::new(),
                lancee: false,
            }),
        }
    }
    /// Met à jour chaque membre puis active la version compatible commune.
    pub async fn lancer(&self) -> Result<(), ErreurCluster> {
        {
            let mut etat = self.etat.lock().map_err(|_| ErreurCluster::QuorumPerdu)?;
            if etat.lancee || etat.etat != EtatMiseAJour::EnAttente {
                return Err(ErreurCluster::Annulee);
            }
            etat.lancee = true;
        }
        const DELAI_NOEUD: Duration = Duration::from_secs(60);
        for etape in &self.plan.etapes {
            if let Ok(mut etat) = self.etat.lock() {
                etat.etat = EtatMiseAJour::NoeudEnCours {
                    id: etape.id_noeud,
                    etape: etape.etape,
                };
            }
            if !attendre_synchronisation(&self.noeud, etape.id_noeud, DELAI_NOEUD).await {
                fixer_echec(
                    &self.etat,
                    etape.id_noeud,
                    "le nœud n'était pas synchronisé avant le redémarrage",
                );
                return Err(ErreurCluster::NoeudNonRevenu { id: etape.id_noeud });
            }
            match tokio::time::timeout(DELAI_NOEUD, self.redemarrage.mettre_a_jour(etape.id_noeud))
                .await
            {
                Ok(Ok(())) => {}
                _ => {
                    fixer_echec(&self.etat, etape.id_noeud, "échec du redémarrage du nœud");
                    let _ = tokio::time::timeout(
                        DELAI_NOEUD,
                        self.redemarrage.restaurer(etape.id_noeud),
                    )
                    .await;
                    restaurer_commences(&self.redemarrage, &self.etat).await;
                    return Err(ErreurCluster::NoeudNonRevenu { id: etape.id_noeud });
                }
            }
            if let Ok(mut etat) = self.etat.lock() {
                etat.modifie.push(etape.id_noeud);
            }
            if !attendre_synchronisation(&self.noeud, etape.id_noeud, DELAI_NOEUD).await {
                fixer_echec(
                    &self.etat,
                    etape.id_noeud,
                    "le nœud redémarré n'est pas revenu synchronisé",
                );
                restaurer_commences(&self.redemarrage, &self.etat).await;
                return Err(ErreurCluster::NoeudNonRevenu { id: etape.id_noeud });
            }
        }
        if let Err(erreur) = self.noeud.activer_version(self.plan.version_cible.0).await {
            fixer_echec(
                &self.etat,
                self.plan.etapes.last().map_or(0, |etape| etape.id_noeud),
                "échec de l'activation du protocole",
            );
            return Err(erreur);
        }
        if let Ok(mut etat) = self.etat.lock() {
            etat.etat = EtatMiseAJour::ProtocoleActive;
        }
        Ok(())
    }
    /// Rend l'état de l'étape courante.
    pub fn etat(&self) -> EtatMiseAJour {
        self.etat
            .lock()
            .map(|e| e.etat.clone())
            .unwrap_or(EtatMiseAJour::Echec {
                noeud: 0,
                raison: "état indisponible".to_owned(),
            })
    }
    /// Annule avant activation et restaure le nœud déjà modifié.
    pub async fn annuler(&self) -> Result<(), ErreurCluster> {
        let (modifie, active) = self
            .etat
            .lock()
            .map(|e| (e.modifie.clone(), e.etat == EtatMiseAJour::ProtocoleActive))
            .map_err(|_| ErreurCluster::QuorumPerdu)?;
        if active {
            return Err(ErreurCluster::DejaActivee);
        }
        for id in modifie.into_iter().rev() {
            if tokio::time::timeout(Duration::from_secs(60), self.redemarrage.restaurer(id))
                .await
                .map_or(true, |r| r.is_err())
            {
                fixer_echec(&self.etat, id, "échec de restauration du nœud");
                return Err(ErreurCluster::NoeudNonRevenu { id });
            }
        }
        if let Ok(mut etat) = self.etat.lock() {
            etat.etat = EtatMiseAJour::Annulee;
        }
        Ok(())
    }
}

async fn attendre_synchronisation(noeud: &NoeudGrappe, id: u64, delai: Duration) -> bool {
    tokio::time::timeout(delai, async {
        loop {
            if noeud
                .statut()
                .membres
                .iter()
                .any(|m| m.id == id && m.joignable && m.etat_journal == EtatJournal::ASynchronise)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}

fn fixer_echec(etat: &Mutex<EtatOrchestration>, noeud: u64, raison: &str) {
    if let Ok(mut etat) = etat.lock() {
        etat.etat = EtatMiseAJour::Echec {
            noeud,
            raison: raison.to_owned(),
        };
    }
}

async fn restaurer_commences(
    redemarrage: &Arc<dyn RedemarrageNoeud>,
    etat: &Mutex<EtatOrchestration>,
) {
    let ids = etat.lock().map(|e| e.modifie.clone()).unwrap_or_default();
    for id in ids.into_iter().rev() {
        let _ = tokio::time::timeout(Duration::from_secs(60), redemarrage.restaurer(id)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::{
        moteur::NumeroCommit,
        replication::{EtatJournal, PairConfigure, StatutNoeud},
    };

    fn statut() -> StatutGrappe {
        StatutGrappe {
            id_noeud: 9,
            role: Role::Meneur,
            meneur: Some(PairConfigure {
                id: 9,
                adresse: "127.0.0.1:9".into(),
                nom: "n9".into(),
            }),
            terme: 1,
            membres: vec![
                StatutNoeud {
                    id: 9,
                    adresse: "127.0.0.1:9".into(),
                    role: Role::Meneur,
                    etat_journal: EtatJournal::ASynchronise,
                    retard: 0,
                    joignable: true,
                },
                StatutNoeud {
                    id: 4,
                    adresse: "127.0.0.1:4".into(),
                    role: Role::Suiveur,
                    etat_journal: EtatJournal::ASynchronise,
                    retard: 0,
                    joignable: true,
                },
                StatutNoeud {
                    id: 2,
                    adresse: "127.0.0.1:2".into(),
                    role: Role::Suiveur,
                    etat_journal: EtatJournal::ASynchronise,
                    retard: 0,
                    joignable: true,
                },
            ],
            connectes: vec![2, 4, 9],
            dernier_applique: NumeroCommit(0),
            protocole_actif: 1,
            lecture_seule: false,
        }
    }

    // exigence: NSO-HA-MAJ-01
    #[test]
    fn plan_trie_les_suiveurs_et_garde_le_meneur_en_dernier() {
        let plan = PlanMiseAJour::calculer(&statut(), VersionProtocole(2));
        assert_eq!(
            plan.map(|p| p.etapes.iter().map(|e| e.id_noeud).collect::<Vec<_>>())
                .unwrap_or_default(),
            vec![2, 4, 9]
        );
    }

    // exigence: NSO-HA-MAJ-01
    #[test]
    fn plan_refuse_un_pair_non_joignable() {
        let mut statut = statut();
        statut.membres[0].joignable = false;
        assert!(matches!(
            PlanMiseAJour::calculer(&statut, VersionProtocole(2)),
            Err(ErreurCluster::GrappeIncomplete { .. })
        ));
    }
}
