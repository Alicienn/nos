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
//! [`crate::template::evaluation::LimitesTemplate`], configurables avec [`BacASable::avec_limites`].
//! Le nombre d'opérations est limité par [`crate::cycle::LIMITE_OPERATIONS`]. La mémoire consommée
//! et le temps de `valider_complet` ne sont pas bornés ici. `executer` copie les configs cibles et la
//! mémoire du plan pour conserver le plan dans [`ResultatBac`] tout en mettant à jour le bac ; ce
//! coût de copie complet est connu et reporté à J8. Un rappel Rust qui panique fait tomber le fil
//! appelant ; comme le bac n'est modifié qu'après le calcul et la validation, son état reste intact.

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::validation::{OptionsValidationComplete, valider_complet};
use nos_yang::contexte::ContexteYang;

use crate::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{EtatEquipements, MemoireService};
use crate::servicepoint::RegistreServicePoint;
use crate::template::evaluation::{FournisseurSchemas, LimitesTemplate};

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
/// Pour isoler les tests, créez un registre dédié au bac. `executer` requiert une vue de données déjà
/// chargée ou un schéma de service fourni à [`BacASable::avec_schema_donnees`]. La limite
/// d'opérations est [`crate::cycle::LIMITE_OPERATIONS`]. Les limites de template sont configurables
/// avec [`BacASable::avec_limites`]. La mémoire consommée et le temps de `valider_complet` ne sont
/// pas bornés ici. Le bac copie les configs cibles et la mémoire du plan pour retourner le plan
/// complet ; ce coût connu est renvoyé à J8. Un rappel qui panique fait tomber le fil appelant et
/// laisse le bac intact.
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
    schema_donnees: Option<Arc<ContexteYang>>,
    limites: LimitesTemplate,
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
            schema_donnees: None,
            limites: LimitesTemplate::default(),
            configs: BTreeMap::new(),
            donnees: None,
            memoire: MemoireService::nouvelle(),
        }
    }

    /// Construit un bac avec le schéma de la vue de données de service. Ce schéma est utilisé pour
    /// l'arbre vide lorsque `executer` est appelé avant [`BacASable::charger_donnees`].
    pub fn avec_schema_donnees(
        registre: Arc<RegistreServicePoint>,
        schema_donnees: Arc<ContexteYang>,
    ) -> BacASable {
        let mut bac = BacASable::nouveau(registre);
        bac.schema_donnees = Some(schema_donnees);
        bac
    }

    /// Remplace les limites de template utilisées par le cycle de service.
    pub fn avec_limites(mut self, limites: LimitesTemplate) -> Self {
        self.limites = limites;
        self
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

    /// Remplace la vue de données (instances de service et `/ncs:devices`). Sans elle, le schéma
    /// fourni à `avec_schema_donnees` est requis pour que le cycle valide les opérations. Si une
    /// instance conservée en mémoire n'a plus son nœud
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
    /// de chaque config à différence non vide, puis mise à jour des configs et de la mémoire.
    /// **Synchrone**, sans entrée-sortie. En cas d'erreur le bac est inchangé. La demande est limitée
    /// à [`crate::cycle::LIMITE_OPERATIONS`]. `valider_complet`, la mémoire et le temps d'un rappel
    /// Rust ne sont pas bornés ici. Les configs cibles et la mémoire sont copiées afin de garder le
    /// plan complet dans le résultat ; ce coût est connu et renvoyé à J8. Un rappel Rust qui panique
    /// fait tomber le fil appelant, sans modifier le bac.
    ///
    /// # Erreurs
    ///
    /// Sans donnée chargée ni schéma de service : `InstanceInconnue` pour la première création ou
    /// modification (aucune instance n'existe), sinon
    /// `EquipementInvalide` si aucune donnée n'a été chargée et qu'aucun schéma de service n'a été
    /// fourni avec `avec_schema_donnees`. Puis celles de `CycleServices::calculer`
    /// (`SchemaEquipementAbsent` pour un équipement jamais ajouté,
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
        } else if let Some(schema) = self.schema_donnees.as_ref() {
            donnees_vide = ArbreDonnees::nouveau(Arc::clone(schema));
            &donnees_vide
        } else {
            // Sans données, aucune instance n'existe : une création ou une modification vise une
            // instance inconnue (même réponse que le cycle sur une vue de données vide).
            if let Some(instance) = operations.iter().find_map(|op| match op {
                OperationService::Creer { instance, .. }
                | OperationService::Modifier { instance, .. } => Some(instance.clone()),
                _ => None,
            }) {
                return Err(ErreurService::InstanceInconnue { instance });
            }
            return Err(ErreurService::EquipementInvalide {
                equipement: "vue de données de service".to_owned(),
                raison:
                    "charger_donnees ou fournir un schéma avec avec_schema_donnees avant executer"
                        .to_owned(),
            });
        };
        let fournisseur = Arc::clone(&self.equipements);
        let cycle = CycleServices::nouveau(Arc::clone(&self.registre), fournisseur)
            .avec_limites(self.limites);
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
        let mut bac = BacASable::avec_schema_donnees(
            Arc::new(RegistreServicePoint::nouveau()),
            compiler_schema("urn:nos:test:bac-test"),
        );
        let chemin = CheminDonnees::analyser("/bac-test:valeur").expect("chemin de test valide");
        let operation = OperationService::Creer {
            instance: IdInstance::depuis_chemin(&chemin),
            point: "p".to_owned(),
        };

        let refus = bac.executer(std::slice::from_ref(&operation));
        assert!(
            matches!(&refus, Err(ErreurService::InstanceInconnue { .. })),
            "{refus:?}"
        );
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
    fn executer_sans_donnees_ni_schema_exige_un_schema_de_service() {
        let mut bac = BacASable::nouveau(Arc::new(RegistreServicePoint::nouveau()));
        let refus = bac.executer(&[]);
        assert!(matches!(
            refus,
            Err(ErreurService::EquipementInvalide { raison, .. })
                if raison.contains("schéma")
        ));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn avec_limites_transmet_les_limites_personnalisees_au_rappel() {
        use crate::servicepoint::{Implementation, RappelService};
        use crate::template::evaluation::LimitesTemplate;
        use crate::template::evaluation::{ContexteTemplate, Effets};

        struct VerifieLimites(LimitesTemplate);
        impl RappelService for VerifieLimites {
            fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
                if contexte.limites() == self.0 {
                    Err(ErreurService::RappelEchoue {
                        point: "p".to_owned(),
                        raison: "limites transmises".to_owned(),
                    })
                } else {
                    Ok(Effets::nouveau(Vec::new()))
                }
            }
        }

        let source_ncs = "module tailf-ncs { yang-version 1.1; namespace \"urn:nos:test:ncs\"; prefix ncs; extension servicepoint { argument name; } }";
        let source_service = "module bac-svc { yang-version 1.1; namespace \"urn:nos:test:svc\"; prefix bs; import tailf-ncs { prefix ncs; } list service { key name; ncs:servicepoint \"p\"; leaf name { type string; } } }";
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(source_ncs, FormatSource::Yang)
                .expect("extension de test valide")
                .ajouter_module_texte(source_service, FormatSource::Yang)
                .expect("module service valide")
                .compiler()
                .expect("schéma service compilable"),
        );
        let limites = LimitesTemplate {
            profondeur: 2,
            iterations: 3,
            effets: 4,
        };
        let registre = Arc::new(RegistreServicePoint::nouveau());
        registre
            .enregistrer(
                "p",
                Implementation::Rappel(Arc::new(VerifieLimites(limites))),
            )
            .expect("rappel enregistré");
        let mut donnees = ArbreDonnees::nouveau(Arc::clone(&schema));
        let chemin = CheminDonnees::analyser("/bac-svc:service[name='s1']")
            .expect("chemin d'instance valide");
        donnees
            .definir_texte(
                &CheminDonnees::analyser("/bac-svc:service[name='s1']/name")
                    .expect("chemin de clé valide"),
                "s1",
            )
            .expect("instance créée");
        let mut bac = BacASable::avec_schema_donnees(registre, schema).avec_limites(limites);
        bac.charger_donnees(donnees);
        let operation = OperationService::Creer {
            instance: IdInstance::depuis_chemin(&chemin),
            point: "p".to_owned(),
        };

        assert!(matches!(
            bac.executer(&[operation]),
            Err(ErreurService::RappelEchoue { raison, .. }) if raison == "limites transmises"
        ));
    }
}
