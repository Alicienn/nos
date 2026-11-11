//! Assemblage des contrats de stockage et de commandes de J1.

use std::sync::Arc;

use anyhow::{Context, Result};
use nos_connect::profil::RegistreProfils;
use nos_connect::schemas::CacheSchemas;
use nos_data::arbre::ArbreDonnees;
use nos_devices::ecarts::RapportEcarts;
use nos_devices::inventaire::{Equipement, Inventaire};
use nos_devices::synchro::RapportSynchro;
use nos_north::commandes::Moteur;
use nos_north::erreurs::ErreurNord;
use nos_store::historique::{DetailCommit, FiltreJournal, ResumeCommit};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit, OptionsMagasin};
use nos_txn::application::RapportApplication;
use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
use nos_txn::suivi::TransactionInachevee;
use nos_yang::contexte::ContexteYang;

use crate::config::Configuration;

/// Moteur J1 tenant ouvert le magasin et les chemins configurés.
pub struct Serveur {
    magasin: Magasin,
    profils: RegistreProfils,
    _cache: CacheSchemas,
}

impl Serveur {
    /// Ouvre le magasin NOS dans le répertoire de données configuré.
    pub fn ouvrir(configuration: &Configuration) -> Result<Self> {
        std::fs::create_dir_all(&configuration.donnees).with_context(|| {
            format!(
                "création du répertoire de données {}",
                configuration.donnees.display()
            )
        })?;
        let magasin = Magasin::ouvrir(
            &configuration.donnees.join("store.redb"),
            OptionsMagasin::default(),
        )
        .with_context(|| {
            format!(
                "ouverture du magasin dans {}",
                configuration.donnees.display()
            )
        })?;
        let profils =
            RegistreProfils::depuis_repertoire(&configuration.profils).with_context(|| {
                format!(
                    "chargement des profils depuis {}",
                    configuration.profils.display()
                )
            })?;
        let cache = CacheSchemas::nouveau(configuration.cache_schemas.clone())
            .context("initialisation du cache des modèles")?;
        Ok(Self {
            magasin,
            profils,
            _cache: cache,
        })
    }

    fn indisponible<T>(&self, operation: &str) -> Result<T, ErreurNord> {
        Err(ErreurNord::ConfigServeur {
            raison: format!(
                "l'opération « {operation} » requiert un profil et un contexte YANG chargés"
            ),
        })
    }
}

impl Moteur for Serveur {
    fn auteur_par_defaut(&self) -> String {
        std::env::var("USER")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "inconnu".to_owned())
    }

    fn lister_equipements(
        &self,
    ) -> impl std::future::Future<Output = Result<Vec<Equipement>, ErreurNord>> + Send {
        std::future::ready(
            Inventaire::sur(&self.magasin)
                .lister()
                .map_err(|e| ErreurNord::Equipement(Box::new(e))),
        )
    }

    fn ajouter_equipement(
        &self,
        equipement: Equipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<NumeroCommit, ErreurNord>> + Send {
        let profils: Vec<String> = self.profils.noms().into_iter().map(str::to_owned).collect();
        std::future::ready(
            Inventaire::sur(&self.magasin)
                .ajouter(equipement, &profils, auteur, maintenant())
                .map_err(|e| ErreurNord::Equipement(Box::new(e))),
        )
    }

    fn retirer_equipement(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl std::future::Future<Output = Result<NumeroCommit, ErreurNord>> + Send {
        std::future::ready(
            Inventaire::sur(&self.magasin)
                .retirer(id, auteur, maintenant())
                .map_err(|e| ErreurNord::Equipement(Box::new(e))),
        )
    }

    fn charger_modeles(
        &self,
        _id: &IdEquipement,
        _auteur: &str,
    ) -> impl std::future::Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send {
        std::future::ready(self.indisponible("charger-modeles"))
    }

    fn modeles(
        &self,
        _id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send {
        std::future::ready(self.indisponible("modèles"))
    }

    fn synchroniser_depuis(
        &self,
        _id: &IdEquipement,
        _auteur: &str,
    ) -> impl std::future::Future<Output = Result<RapportSynchro, ErreurNord>> + Send {
        std::future::ready(self.indisponible("sync-from"))
    }

    fn cloturer_transactions(
        &self,
        id: &IdEquipement,
        auteur: &str,
        raison: &str,
    ) -> impl std::future::Future<Output = Result<Vec<NumeroCommit>, ErreurNord>> + Send {
        std::future::ready(
            nos_txn::suivi::cloturer_transactions_inachevees(
                &self.magasin,
                id,
                auteur,
                maintenant(),
                raison,
            )
            .map_err(|e| ErreurNord::Transaction(Box::new(e))),
        )
    }

    fn transactions_a_resoudre(
        &self,
        id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<Vec<TransactionInachevee>, ErreurNord>> + Send
    {
        std::future::ready(
            nos_txn::suivi::transactions_inachevees(&self.magasin, Some(id))
                .map_err(|e| ErreurNord::Transaction(Box::new(e))),
        )
    }

    fn verifier_ecarts(
        &self,
        _id: &IdEquipement,
    ) -> impl std::future::Future<Output = Result<RapportEcarts, ErreurNord>> + Send {
        std::future::ready(self.indisponible("vérification des écarts"))
    }

    fn lire_config(
        &self,
        _id: &IdEquipement,
        _version: Option<NumeroCommit>,
    ) -> impl std::future::Future<Output = Result<Option<ArbreDonnees>, ErreurNord>> + Send {
        std::future::ready(self.indisponible("lecture de configuration"))
    }

    fn calculer_plan(
        &self,
        _id: &IdEquipement,
        _cible: CibleModification,
    ) -> impl std::future::Future<Output = Result<Plan, ErreurNord>> + Send {
        std::future::ready(self.indisponible("calcul de plan"))
    }

    fn appliquer_plan(
        &self,
        _plan: &Plan,
        _empreinte: Option<EmpreintePlan>,
        _message: &str,
        _auteur: &str,
    ) -> impl std::future::Future<Output = Result<RapportApplication, ErreurNord>> + Send {
        std::future::ready(self.indisponible("application de plan"))
    }

    fn journal(
        &self,
        equipement: Option<&IdEquipement>,
    ) -> impl std::future::Future<Output = Result<Vec<ResumeCommit>, ErreurNord>> + Send {
        std::future::ready(
            self.magasin
                .journal(&FiltreJournal {
                    equipement: equipement.cloned(),
                    ..FiltreJournal::default()
                })
                .map_err(|e| ErreurNord::Stockage(Box::new(e))),
        )
    }

    fn detail_commit(
        &self,
        _numero: NumeroCommit,
    ) -> impl std::future::Future<Output = Result<Option<DetailCommit>, ErreurNord>> + Send {
        std::future::ready(self.indisponible("détail de commit"))
    }
}

/// Horodatage Unix en millisecondes pour les écritures du magasin.
pub fn maintenant() -> Horodatage {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0);
    Horodatage(millis)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn assemblage_magasin_neuf_et_liste_vide() {
        let dossier = std::env::temp_dir().join(format!("nos-server-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        let config = Configuration {
            donnees: dossier.clone(),
            cache_schemas: PathBuf::from("/tmp/nos-cache-test"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
        };
        let serveur = Serveur::ouvrir(&config).expect("magasin neuf ouvert");
        let liste = serveur
            .lister_equipements()
            .await
            .expect("inventaire listé");
        assert!(liste.is_empty());
        let _ = std::fs::remove_dir_all(dossier);
    }

    #[test]
    fn horloge_ne_retourne_pas_zero_en_execution_normale() {
        assert!(maintenant().0 > 0);
    }
}
