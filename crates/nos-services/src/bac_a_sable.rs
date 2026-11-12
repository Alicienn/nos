//! Bac à sable : exécuter des services sans réseau, sans magasin, sans fichier (contrat de WP302,
//! corps de WP319, `BRIEF-SIG-2`).
//!
//! Aucune `async`, aucune socket, aucune dépendance de connexion dans ce fichier : le bac à sable
//! appelle **le même** `CycleServices::calculer` que la production. Le bac lui-même n'a aucun effet
//! réseau, disque ou magasin. Les [`RappelService`](crate::servicepoint::RappelService) enregistrés
//! s'exécutent cependant sans confinement : ils peuvent effectuer des effets externes et conserver
//! leur propre état. Utilisez de préférence un registre dédié au bac à sable.
//!
//! Le cycle applique par défaut les limites de template de
//! [`crate::template::evaluation::LimitesTemplate`]. Il n'expose pas de
//! réglage de ces limites à `BacASable` ; le temps d'exécution d'un rappel Rust n'est pas borné.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::validation::{OptionsValidationComplete, valider_complet};
use nos_yang::contexte::ContexteYang;

use crate::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{EtatEquipements, MemoireService};
use crate::servicepoint::RegistreServicePoint;
use crate::template::evaluation::FournisseurSchemas;

#[derive(Clone)]
struct SchemasBac {
    equipements: BTreeMap<String, (String, Arc<ContexteYang>)>,
}

impl FournisseurSchemas for SchemasBac {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.equipements
            .get(equipement)
            .map(|(_, schema)| Arc::clone(schema))
    }

    fn profil(&self, equipement: &str) -> Option<String> {
        self.equipements
            .get(equipement)
            .map(|(profil, _)| profil.clone())
    }

    fn equipements(&self) -> Vec<String> {
        self.equipements.keys().cloned().collect()
    }
}

/// Résultat d'une exécution du bac à sable.
///
/// ```no_run
/// # fn exemple(r: &nos_services::bac_a_sable::ResultatBac) {
/// println!("{}", r.plan.est_vide());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ResultatBac {
    /// Le plan calculé (celui qui a servi à mettre le bac à jour).
    pub plan: PlanService,
}

/// Équipements virtuels, données de service et mémoire, en mémoire vive.
///
/// Le bac garantit qu'il ne fait lui-même aucun effet réseau, disque ou magasin. Les rappels Rust
/// du registre ne sont pas confinés : ils peuvent effectuer ces effets et garder leur propre état.
/// Pour isoler les tests, créez un registre dédié au bac. Le cycle emploie les valeurs par défaut de
/// [`crate::template::evaluation::LimitesTemplate`] (64 niveaux, 100 000 itérations et 1 000 000 effets). L'API actuelle du cycle
/// ne permet pas de régler ces limites depuis le bac. Le temps d'exécution d'un rappel Rust n'est
/// pas borné.
///
/// ```
/// use std::sync::Arc;
/// use nos_services::bac_a_sable::BacASable;
/// use nos_services::servicepoint::RegistreServicePoint;
///
/// let bac = BacASable::nouveau(Arc::new(RegistreServicePoint::nouveau()));
/// let _m = bac.memoire();
/// ```
pub struct BacASable {
    registre: Arc<RegistreServicePoint>,
    equipements: Arc<SchemasBac>,
    configs: EtatEquipements,
    donnees: Option<ArbreDonnees>,
    memoire: MemoireService,
}

impl BacASable {
    /// Bac vide. Fonction écrite.
    pub fn nouveau(registre: Arc<RegistreServicePoint>) -> BacASable {
        BacASable {
            registre,
            equipements: Arc::new(SchemasBac {
                equipements: BTreeMap::new(),
            }),
            configs: BTreeMap::new(),
            donnees: None,
            memoire: MemoireService::nouvelle(),
        }
    }

    /// Ajoute un équipement virtuel. Erreurs, dans l'ordre : `EquipementInvalide` si l'identifiant est
    /// vide ou déjà ajouté, si le profil est vide, ou si `config` n'est pas bâtie sur `schema` (`Arc::ptr_eq` entre `config.schema()` et `schema`). Le bac
    /// n'est pas modifié en cas d'erreur.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::bac_a_sable::BacASable, s: std::sync::Arc<nos_yang::contexte::ContexteYang>, c: nos_data::arbre::ArbreDonnees) -> Result<(), nos_services::erreurs::ErreurService> {
    /// b.ajouter_equipement("r1", "nokia-sros", s, c)?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_equipement(
        &mut self,
        id: &str,
        profil: &str,
        schema: Arc<ContexteYang>,
        config: ArbreDonnees,
    ) -> Result<(), ErreurService> {
        let raison = if id.is_empty() {
            Some("l'identifiant est vide")
        } else if self.equipements.equipements.contains_key(id) {
            Some("l'identifiant est déjà utilisé")
        } else if profil.is_empty() {
            Some("le profil est vide")
        } else if !Arc::ptr_eq(config.schema(), &schema) {
            Some("la configuration n'utilise pas le schéma fourni")
        } else {
            None
        };
        if let Some(raison) = raison {
            return Err(ErreurService::EquipementInvalide {
                equipement: id.to_owned(),
                raison: raison.to_owned(),
            });
        }

        Arc::make_mut(&mut self.equipements)
            .equipements
            .insert(id.to_owned(), (profil.to_owned(), schema));
        self.configs.insert(id.to_owned(), config);
        Ok(())
    }

    /// Remplace la vue de données (instances de service et `/ncs:devices`). Sans elle, toute
    /// création rend `InstanceInconnue`. Si une instance conservée en mémoire n'a plus son nœud
    /// dans la nouvelle vue, une modification la traite également comme inconnue et rend
    /// `InstanceInconnue` ; une suppression reste possible tant que l'instance est en mémoire.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::bac_a_sable::BacASable, d: nos_data::arbre::ArbreDonnees) {
    /// b.charger_donnees(d);
    /// # }
    /// ```
    pub fn charger_donnees(&mut self, donnees: ArbreDonnees) {
        self.donnees = Some(donnees);
    }

    /// Exécute des opérations : `calculer`, puis validation complète (`valider_complet`, portée config)
    /// de chaque config à différence non vide, puis mise à jour **atomique** des configs et de la
    /// mémoire. **Synchrone**, sans entrée-sortie. En cas d'erreur le bac est inchangé.
    ///
    /// # Erreurs
    ///
    /// Celles de `CycleServices::calculer` (`SchemaEquipementAbsent` pour un équipement jamais ajouté,
    /// `InstanceInconnue` si une instance mémorisée n'a plus de nœud dans les données rechargées),
    /// puis `Donnees(Validation(..))`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::bac_a_sable::BacASable, ops: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let resultat = b.executer(ops)?;
    /// println!("{:?}", resultat.plan.equipements_touches());
    /// # Ok(()) }
    /// ```
    pub fn executer(
        &mut self,
        operations: &[OperationService],
    ) -> Result<ResultatBac, ErreurService> {
        let donnees_vide;
        let donnees = if let Some(donnees) = self.donnees.as_ref() {
            donnees
        } else if let Some((_, schema)) = self.equipements.equipements.values().next() {
            donnees_vide = ArbreDonnees::nouveau(Arc::clone(schema));
            &donnees_vide
        } else {
            // Sans données ni équipement, aucun schéma n'est disponible pour construire l'arbre
            // vide requis par le cycle. Cette situation minimale conserve le résultat du cycle :
            // une opération désigne nécessairement une instance absente.
            if operations.len() > 1_000_000 {
                return Err(ErreurService::LimiteDepassee {
                    limite: crate::erreurs::LimiteTemplate::Operations,
                });
            }
            let mut instances = BTreeSet::new();
            for operation in operations {
                if !instances.insert(operation.instance()) {
                    return Err(ErreurService::ConflitOperations {
                        instance: operation.instance().clone(),
                    });
                }
            }
            if let Some(instance) = instances.first() {
                return Err(ErreurService::InstanceInconnue {
                    instance: (*instance).clone(),
                });
            }
            return Ok(ResultatBac {
                plan: PlanService::depuis_parties(
                    Vec::new(),
                    BTreeMap::new(),
                    BTreeMap::new(),
                    self.memoire.clone(),
                    false,
                    Vec::new(),
                    BTreeMap::new(),
                ),
            });
        };
        let fournisseur = Arc::clone(&self.equipements);
        let cycle = CycleServices::nouveau(Arc::clone(&self.registre), fournisseur);
        let plan = cycle.calculer(&EntreeCycle {
            donnees,
            configs: &self.configs,
            memoire: &self.memoire,
            operations,
        })?;

        for cible in plan.cibles().values() {
            let options = OptionsValidationComplete::default();
            valider_complet(cible, &options).map_err(|rapport| {
                ErreurService::Donnees(Box::new(nos_data::erreurs::ErreurDonnees::Validation(
                    rapport,
                )))
            })?;
        }

        for (id, cible) in plan.cibles() {
            self.configs.insert(id.clone(), cible.clone());
        }
        self.memoire = plan.memoire_apres().clone();
        Ok(ResultatBac { plan })
    }

    /// Config courante d'un équipement.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_services::bac_a_sable::BacASable) {
    /// let _c = b.config("r1");
    /// # }
    /// ```
    pub fn config(&self, id: &str) -> Option<&ArbreDonnees> {
        self.configs.get(id)
    }

    /// Mémoire de service courante. Fonction écrite.
    ///
    /// ```
    /// # fn exemple(b: &nos_services::bac_a_sable::BacASable) {
    /// let _m = b.memoire();
    /// # }
    /// ```
    pub fn memoire(&self) -> &MemoireService {
        &self.memoire
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cycle::OperationService;
    use crate::memoire::IdInstance;
    use nos_data::chemin::CheminDonnees;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    fn compiler_schema(namespace: &str) -> Arc<ContexteYang> {
        let source = format!(
            "module bac-test {{ yang-version 1.1; namespace \"{namespace}\"; prefix bt; leaf valeur {{ type string; }} }}"
        );
        Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(&source, FormatSource::Yang)
                .expect("module de test valide")
                .compiler()
                .expect("contexte de test compilable"),
        )
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn ajout_equipement_refuse_les_entrees_invalides_sans_mutation() {
        let schema = compiler_schema("urn:nos:test:bac-a");
        let autre_schema = compiler_schema("urn:nos:test:bac-b");
        let config = ArbreDonnees::nouveau(Arc::clone(&schema));
        let mut bac = BacASable::nouveau(Arc::new(RegistreServicePoint::nouveau()));

        assert!(matches!(
            bac.ajouter_equipement("", "profil", Arc::clone(&schema), config.clone()),
            Err(ErreurService::EquipementInvalide { .. })
        ));
        assert!(matches!(
            bac.ajouter_equipement("r1", "", Arc::clone(&schema), config.clone()),
            Err(ErreurService::EquipementInvalide { .. })
        ));
        assert!(matches!(
            bac.ajouter_equipement("r1", "profil", autre_schema, config.clone()),
            Err(ErreurService::EquipementInvalide { .. })
        ));
        assert!(bac.config("r1").is_none());

        bac.ajouter_equipement("r1", "profil", Arc::clone(&schema), config.clone())
            .expect("premier ajout valide");
        assert!(matches!(
            bac.ajouter_equipement("r1", "profil", schema, config),
            Err(ErreurService::EquipementInvalide { .. })
        ));
        assert!(bac.config("r1").is_some());

        let fournisseur = Arc::clone(&bac.equipements);
        assert!(fournisseur.schema("r1").is_some());
        assert_eq!(fournisseur.profil("r1").as_deref(), Some("profil"));
        assert_eq!(fournisseur.profil("absent"), None);
        assert_eq!(fournisseur.equipements(), vec!["r1"]);
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn execution_sans_donnees_refuse_l_instance_et_accepte_le_noop() {
        let mut bac = BacASable::nouveau(Arc::new(RegistreServicePoint::nouveau()));
        let chemin = CheminDonnees::analyser("/bac-test:valeur").expect("chemin de test valide");
        let operation = OperationService::Creer {
            instance: IdInstance::depuis_chemin(&chemin),
            point: "p".to_owned(),
        };

        assert!(matches!(
            bac.executer(std::slice::from_ref(&operation)),
            Err(ErreurService::InstanceInconnue { .. })
        ));
        assert!(matches!(
            bac.executer(&[operation.clone(), operation]),
            Err(ErreurService::ConflitOperations { .. })
        ));
        let resultat = bac
            .executer(&[])
            .expect("un no-op ne requiert pas de données");
        assert!(resultat.plan.est_vide());
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn limite_operations_est_verifiee_avant_les_conflits_sans_donnees() {
        let chemin = CheminDonnees::analyser("/bac-test:valeur").expect("chemin de test valide");
        let operation = OperationService::Creer {
            instance: IdInstance::depuis_chemin(&chemin),
            point: "p".to_owned(),
        };
        let operations = vec![operation; 1_000_001];
        let mut bac = BacASable::nouveau(Arc::new(RegistreServicePoint::nouveau()));

        let debut = std::time::Instant::now();
        let refus = bac.executer(&operations);
        let duree = debut.elapsed();
        eprintln!(
            "mesure WP319: executer avec {} opérations a pris {duree:?}",
            operations.len()
        );
        assert!(matches!(
            refus,
            Err(ErreurService::LimiteDepassee {
                limite: crate::erreurs::LimiteTemplate::Operations
            })
        ));
    }
}
