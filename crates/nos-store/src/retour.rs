//! Retour en arrière : **préparation** d'un retour vers une version passée (J2, contrat WP202, corps
//! de WP213).
//!
//! Ce module ne fait que **lire**. Il calcule, pour chaque équipement, ce qu'il faudrait changer
//! pour retrouver la config d'une version passée, et vérifie plus tard que rien d'important n'a
//! bougé entre-temps. Il n'existe **aucune fonction qui écrit un retour dans le magasin** : le
//! magasin ne reçoit que ce que l'équipement a accepté, donc le retour est une transaction de M4
//! (`CibleModification::Voulue(cible)`), qui écrit un **nouveau** commit (message
//! [`message_retour`]). L'historique n'est jamais réécrit.
//!
//! **Ne jamais envoyer `RetourEquipement::cible` tel quel** : elle n'est valable que si la config de
//! l'équipement n'a pas changé depuis la préparation. Si une écriture a eu lieu ailleurs, l'envoyer
//! effacerait cette écriture. M4 envoie la cible rendue par [`PreparationRetour::verifier_fraicheur`]
//! ([`CibleRetour`]), calculée sur la config **trouvée** au moment du contrôle.
//!
//! Un équipement qui n'avait pas de config à la version visée, ou qui n'en a plus aujourd'hui, est
//! **ignoré et listé** (jamais effacé). Voir la proposition `WP202-contrat-j2-store.md`, §4.
//!
//! ```no_run
//! use nos_store::moteur::{Magasin, NumeroCommit};
//! use nos_store::retour::PorteeRetour;
//! # fn exemple(magasin: &Magasin, schemas: &dyn nos_store::format::FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let preparation = magasin.preparer_retour(NumeroCommit(3), &PorteeRetour::Tout, schemas)?;
//! for r in &preparation.equipements {
//!     println!("{} : {} changements", r.equipement, r.difference.changements().len());
//! }
//! let cibles = preparation.verifier_fraicheur(magasin, schemas)?;
//! for c in &cibles {
//!     println!("{} : base {}", c.equipement, c.base);
//! }
//! # Ok(()) }
//! ```

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{Difference, appliquer, diff};

use crate::empreintes::{EmpreinteBranche, empreinte_arbre};
use crate::erreurs::ErreurStockage;
use crate::format::FournisseurSchemas;
use crate::historique::FiltreJournal;
use crate::moteur::{IdEquipement, Instantane, Magasin, NumeroCommit};

/// Les équipements concernés par un retour.
///
/// ```
/// use nos_store::moteur::IdEquipement;
/// use nos_store::retour::PorteeRetour;
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let _tout = PorteeRetour::Tout;
/// let _deux = PorteeRetour::Equipements(vec![IdEquipement::nouveau("r1")?, IdEquipement::nouveau("r2")?]);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PorteeRetour {
    /// Tous les équipements que le magasin connaît (avec une fiche, ou avec une config à la version
    /// visée). Aucun n'est une erreur : ceux qui ne peuvent pas revenir sont listés dans
    /// `PreparationRetour::ignores`.
    Tout,
    /// Seulement ces équipements (doublons permis, comptés une fois). Liste vide : préparation vide,
    /// sans erreur. Un équipement de la liste qui ne peut pas revenir à la version visée donne
    /// [`ErreurStockage::RetourImpossible`].
    Equipements(Vec<IdEquipement>),
}

/// Pourquoi un équipement n'est pas ramené à la version visée.
///
/// ```
/// use nos_store::retour::RaisonIgnore;
/// assert_ne!(RaisonIgnore::SansConfigALaCible, RaisonIgnore::RetireDepuis);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaisonIgnore {
    /// L'équipement n'avait pas de config à la version visée (ajouté après, ou jamais configuré) :
    /// sa config d'aujourd'hui n'est **pas** effacée.
    SansConfigALaCible,
    /// L'équipement avait une config à la version visée mais n'en a plus aujourd'hui (fiche retirée
    /// depuis, ou remis dans l'inventaire sans config) : on ne le ressuscite pas.
    RetireDepuis,
}

/// Un équipement écarté du retour, avec la raison.
///
/// ```no_run
/// # use nos_store::retour::EquipementIgnore;
/// # fn exemple(i: &EquipementIgnore) { println!("{} ignoré : {:?}", i.equipement, i.raison); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquipementIgnore {
    /// Équipement écarté.
    pub equipement: IdEquipement,
    /// Pourquoi.
    pub raison: RaisonIgnore,
}

/// Ce qu'il faut faire pour un équipement : de sa config actuelle vers celle de la version visée.
///
/// ```no_run
/// # use nos_store::retour::RetourEquipement;
/// # fn exemple(r: &RetourEquipement) {
/// println!("{} (version {}) : {} changements", r.equipement, r.version_actuelle, r.difference.changements().len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct RetourEquipement {
    /// Équipement concerné.
    pub equipement: IdEquipement,
    /// Version de sa config au moment de la préparation (à donner comme `base` au commit).
    pub version_actuelle: NumeroCommit,
    /// Config complète à la version visée. **Valable seulement si la version de la config de
    /// l'équipement n'a pas changé depuis la préparation ; ne jamais l'envoyer telle quelle à M4.**
    /// La cible à envoyer (`CibleModification::Voulue`) est celle de [`CibleRetour`], rendue par
    /// [`PreparationRetour::verifier_fraicheur`].
    pub cible: ArbreDonnees,
    /// Différence **de l'actuelle vers la cible** : l'appliquer à la config actuelle donne `cible`.
    /// Vide si la config n'a pas changé depuis la version visée.
    pub difference: Difference,
    /// Empreinte de la racine de la config actuelle à la préparation (pour affichage et contrôle
    /// rapide).
    pub empreinte_actuelle: EmpreinteBranche,
}

/// Ce que M4 envoie à un équipement pour un retour : la config voulue et la version sur laquelle
/// elle est calculée. Rendu par [`PreparationRetour::verifier_fraicheur`].
///
/// `base` est la version **trouvée** de la config de l'équipement au moment du contrôle (c'est la
/// version attendue par la transaction). `cible` est la config trouvée sur laquelle la différence du
/// retour a été appliquée : les écritures faites sur d'autres branches depuis la préparation y
/// sont **conservées**. Si la version n'a pas bougé, `cible` est celle de la préparation.
///
/// ```no_run
/// # use nos_store::retour::CibleRetour;
/// # fn exemple(c: &CibleRetour) { println!("{} sur la base {} ({} nœuds)", c.equipement, c.base, c.cible.taille()); }
/// ```
#[derive(Debug, Clone)]
pub struct CibleRetour {
    /// Équipement concerné.
    pub equipement: IdEquipement,
    /// Version de la config sur laquelle `cible` est calculée.
    pub base: NumeroCommit,
    /// Config voulue : `appliquer(config trouvée à base, difference du retour)`.
    pub cible: ArbreDonnees,
}

/// Résultat de [`Magasin::preparer_retour`] : rien n'a été écrit.
///
/// ```no_run
/// # use nos_store::retour::PreparationRetour;
/// # fn exemple(p: &PreparationRetour) {
/// println!("retour vers {} : {} équipements, {} ignorés", p.commit_cible, p.equipements.len(), p.ignores.len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct PreparationRetour {
    /// Version visée.
    pub commit_cible: NumeroCommit,
    /// Équipements ramenés, **triés par identifiant**.
    pub equipements: Vec<RetourEquipement>,
    /// Équipements écartés, **triés par identifiant**.
    pub ignores: Vec<EquipementIgnore>,
}

impl PreparationRetour {
    /// `true` si rien n'est à appliquer : aucun équipement, ou toutes les différences vides (retour
    /// vers la version actuelle). Les ignorés ne comptent pas.
    ///
    /// ```no_run
    /// # use nos_store::retour::PreparationRetour;
    /// # fn exemple(p: &PreparationRetour) { if p.est_vide() { println!("rien à faire"); } }
    /// ```
    pub fn est_vide(&self) -> bool {
        self.equipements.iter().all(|e| e.difference.est_vide())
    }

    /// Vérifie que le retour est encore applicable, **sans rien écrire**, et rend, pour chaque
    /// équipement de `equipements` (même ordre), la cible à envoyer ([`CibleRetour`]).
    ///
    /// M4 appelle cette fonction **sous les verrous de l'équipement, juste avant le commit** : un
    /// contrôle fait plus tôt pourrait être périmé. `cible` = `appliquer(config trouvée,
    /// difference)` ; si la version n'a pas bougé, c'est `RetourEquipement::cible`.
    ///
    /// Pour chaque équipement de `equipements` (ordre trié), le premier en conflit arrête le
    /// contrôle. Règle : si la version de la config n'a pas changé depuis `version_actuelle`, c'est
    /// bon. Sinon, pour chaque chemin de `difference.chemins_touches()`, on compare l'empreinte de la
    /// branche à `version_actuelle` et maintenant : le retour reste applicable **si et seulement si**
    /// toutes sont égales (une écriture sur une autre branche, ou sur un autre équipement, ne gêne
    /// pas ; la différence s'applique alors avec `base` = la version trouvée).
    ///
    /// `schemas` fournit le schéma de chaque équipement (celui de sa config actuelle).
    ///
    /// # Erreurs, dans cet ordre de contrôle (équipement par équipement)
    ///
    /// 1. [`ErreurStockage::RetourImpossible`] si l'équipement n'a plus de config (retiré depuis la
    ///    préparation) ;
    /// 2. [`ErreurStockage::ConflitDeVersion`] si une branche touchée a changé (`branches` : celles
    ///    qui ont changé, triées) ;
    /// 3. [`ErreurStockage::SchemaAbsent`], [`ErreurStockage::SchemaIncompatible`],
    ///    [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`] (dont l'application de la
    ///    différence sur la config trouvée), [`ErreurStockage::Moteur`].
    ///
    /// Limite : le contrôle garantit le contenu des branches touchées, pas la position dans une
    /// liste `ordered-by user` ; si ces positions ont changé, l'application échoue ensuite en
    /// `Donnees(Conflit)` (aucune écriture).
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::Magasin;
    /// # use nos_store::retour::PreparationRetour;
    /// # fn exemple(p: &PreparationRetour, magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let cibles = p.verifier_fraicheur(magasin, schemas)?;
    /// # let _ = cibles;
    /// # Ok(()) }
    /// ```
    pub fn verifier_fraicheur(
        &self,
        magasin: &Magasin,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<Vec<CibleRetour>, ErreurStockage> {
        let vue = magasin.lecture()?;
        let mut cibles = Vec::with_capacity(self.equipements.len());
        for retour in &self.equipements {
            let empreinte_schema = retour.cible.empreinte_schema();
            let schema = schemas
                .schema(empreinte_schema)
                .ok_or(ErreurStockage::SchemaAbsent {
                    empreinte: empreinte_schema,
                })?;
            let actuelle = vue.lire_config(&retour.equipement, &schema)?;
            let Some(config) = actuelle else {
                return Err(ErreurStockage::RetourImpossible {
                    equipement: retour.equipement.clone(),
                    raison: "la configuration a été retirée depuis la préparation".to_owned(),
                });
            };

            let mut branches = Vec::new();
            if config.version != retour.version_actuelle {
                for chemin in retour.difference.chemins_touches() {
                    let avant = vue.empreinte_branche(
                        &retour.equipement,
                        retour.version_actuelle,
                        &chemin,
                        &schema,
                    )?;
                    let apres = empreinte_arbre(&config.arbre, &chemin);
                    if avant != apres {
                        branches.push(chemin);
                    }
                }
            }
            if !branches.is_empty() {
                return Err(ErreurStockage::ConflitDeVersion {
                    equipement: retour.equipement.clone(),
                    attendue: retour.version_actuelle,
                    trouvee: config.version,
                    branches,
                });
            }

            let cible = if config.version == retour.version_actuelle {
                retour.cible.clone()
            } else {
                let mut cible = config.arbre;
                appliquer(&mut cible, &retour.difference).map_err(ErreurStockage::Donnees)?;
                cible
            };
            cibles.push(CibleRetour {
                equipement: retour.equipement.clone(),
                base: config.version,
                cible,
            });
        }
        Ok(cibles)
    }
}

/// Texte standard du message du commit d'un retour : `retour vers la version <n>`.
///
/// ```no_run
/// use nos_store::moteur::NumeroCommit;
/// use nos_store::retour::message_retour;
/// assert_eq!(message_retour(NumeroCommit(1)), "retour vers la version 1");
/// ```
pub fn message_retour(cible: NumeroCommit) -> String {
    format!("retour vers la version {cible}")
}

impl Instantane<'_> {
    /// Prépare le retour des équipements de `portee` vers la version `cible`, sur l'état figé.
    /// Lecture seule.
    ///
    /// Pour chaque équipement (triés par identifiant), selon qu'il a une config **à la version
    /// visée** et **aujourd'hui** :
    ///
    /// | À la cible | Aujourd'hui | Portée `Tout` | Équipement nommé |
    /// |---|---|---|---|
    /// | oui | oui | `equipements` (différence actuelle vers cible) | pareil |
    /// | non | oui | `ignores` : `SansConfigALaCible` | `RetourImpossible` |
    /// | oui | non | `ignores` : `RetireDepuis` | `RetourImpossible` |
    /// | non | non | absent du résultat | `RetourImpossible` |
    ///
    /// Le schéma de chaque équipement est celui de sa config actuelle (`schemas.schema(empreinte)`) ;
    /// la config à la cible est lue avec ce schéma.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`ErreurStockage::CommitInconnu`] si `cible` est 0 ou plus grand que le dernier commit
    ///    (même si la portée est vide) ;
    /// 2. [`ErreurStockage::RetourImpossible`] pour le premier équipement nommé (ordre trié) qui ne
    ///    peut pas revenir (tableau ci-dessus) ;
    /// 3. [`ErreurStockage::SchemaAbsent`] si `schemas` ne connaît pas le schéma d'une config
    ///    actuelle ; [`ErreurStockage::SchemaIncompatible`] si la config à la cible a été écrite avec un
    ///    autre schéma que la config actuelle ;
    /// 4. [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`], [`ErreurStockage::Moteur`].
    ///
    /// Toute erreur annule la préparation entière : jamais de résultat partiel.
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::{Instantane, NumeroCommit};
    /// # use nos_store::retour::PorteeRetour;
    /// # fn exemple(vue: &Instantane<'_>, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let p = vue.preparer_retour(NumeroCommit(1), &PorteeRetour::Tout, schemas)?;
    /// # let _ = p;
    /// # Ok(()) }
    /// ```
    pub fn preparer_retour(
        &self,
        cible: NumeroCommit,
        portee: &PorteeRetour,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<PreparationRetour, ErreurStockage> {
        let dernier = self
            .dernier_commit()?
            .ok_or(ErreurStockage::CommitInconnu { numero: cible })?;
        if cible.0 == 0 || cible > dernier {
            return Err(ErreurStockage::CommitInconnu { numero: cible });
        }

        let nommee = matches!(portee, PorteeRetour::Equipements(_));
        let mut connues = std::collections::BTreeSet::new();
        match portee {
            PorteeRetour::Tout => {
                for resume in self.journal(&FiltreJournal::default())? {
                    connues.extend(resume.equipements);
                }
            }
            PorteeRetour::Equipements(equipements) => connues.extend(equipements.iter().cloned()),
        }

        // Première passe : appliquer seulement la table de décision aux empreintes d'index. Ainsi,
        // un équipement nommé impossible est signalé avant toute erreur de schéma/configuration.
        let mut candidats = Vec::with_capacity(connues.len());
        let mut ignores = Vec::new();
        for equipement in connues {
            let empreinte_cible = self.empreinte_schema_version(&equipement, cible)?;
            let empreinte_actuelle = self.empreinte_schema_version(&equipement, dernier)?;
            let Some(empreinte_cible) = empreinte_cible else {
                if nommee {
                    return Err(ErreurStockage::RetourImpossible {
                        equipement,
                        raison: format!("aucune configuration à la version {cible}"),
                    });
                }
                if empreinte_actuelle.is_some() {
                    ignores.push(EquipementIgnore {
                        equipement,
                        raison: RaisonIgnore::SansConfigALaCible,
                    });
                }
                continue;
            };
            let Some(empreinte_actuelle) = empreinte_actuelle else {
                if nommee {
                    return Err(ErreurStockage::RetourImpossible {
                        equipement,
                        raison: "la configuration a été retirée depuis la version cible".to_owned(),
                    });
                }
                ignores.push(EquipementIgnore {
                    equipement,
                    raison: RaisonIgnore::RetireDepuis,
                });
                continue;
            };
            candidats.push((equipement, empreinte_cible, empreinte_actuelle));
        }

        // Seconde passe : seuls les équipements réellement ramenés nécessitent le schéma et les
        // arbres. Les identifiants écartés en portée `Tout` ne provoquent aucun décodage de config.
        let mut resultats = Vec::with_capacity(candidats.len());
        for (equipement, empreinte_cible, empreinte_actuelle) in candidats {
            if empreinte_cible != empreinte_actuelle {
                return Err(ErreurStockage::SchemaIncompatible {
                    equipement,
                    enregistree: empreinte_actuelle,
                    demandee: empreinte_cible,
                });
            }
            let schema =
                schemas
                    .schema(empreinte_actuelle)
                    .ok_or(ErreurStockage::SchemaAbsent {
                        empreinte: empreinte_actuelle,
                    })?;
            let Some(actuelle) = self.lire_config(&equipement, &schema)? else {
                if matches!(portee, PorteeRetour::Equipements(_)) {
                    return Err(ErreurStockage::RetourImpossible {
                        equipement,
                        raison: "la configuration a été retirée depuis la version cible".to_owned(),
                    });
                }
                ignores.push(EquipementIgnore {
                    equipement,
                    raison: RaisonIgnore::RetireDepuis,
                });
                continue;
            };
            let cible_arbre = self
                .lire_version(&equipement, cible, &schema)?
                .ok_or_else(|| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: format!("({}, {})", equipement, cible),
                    raison: "empreinte de schéma présente mais configuration absente".to_owned(),
                })?;
            let difference =
                diff(&actuelle.arbre, &cible_arbre).map_err(ErreurStockage::Donnees)?;
            let empreinte_actuelle = empreinte_arbre(&actuelle.arbre, &CheminDonnees::racine())
                .ok_or_else(|| ErreurStockage::Corrompu {
                    table: "configs".to_owned(),
                    cle: equipement.to_string(),
                    raison: "l'empreinte de la racine de la configuration est absente".to_owned(),
                })?;
            resultats.push(RetourEquipement {
                equipement,
                version_actuelle: actuelle.version,
                cible: cible_arbre,
                difference,
                empreinte_actuelle,
            });
        }
        resultats.sort_by(|a, b| a.equipement.cmp(&b.equipement));
        ignores.sort_by(|a, b| a.equipement.cmp(&b.equipement));
        Ok(PreparationRetour {
            commit_cible: cible,
            equipements: resultats,
            ignores,
        })
    }
}

impl Magasin {
    /// Comme [`Instantane::preparer_retour`], sur un instantané pris pour l'occasion (mêmes erreurs,
    /// même ordre de contrôle).
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::{Magasin, NumeroCommit};
    /// # use nos_store::retour::PorteeRetour;
    /// # fn exemple(magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let p = magasin.preparer_retour(NumeroCommit(1), &PorteeRetour::Tout, schemas)?;
    /// # let _ = p;
    /// # Ok(()) }
    /// ```
    pub fn preparer_retour(
        &self,
        cible: NumeroCommit,
        portee: &PorteeRetour,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<PreparationRetour, ErreurStockage> {
        self.lecture()?.preparer_retour(cible, portee, schemas)
    }
}

// Les types publics de J2 sont `Send + Sync` (contrôle à la compilation).
const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<PorteeRetour>();
    envoyable::<RaisonIgnore>();
    envoyable::<EquipementIgnore>();
    envoyable::<RetourEquipement>();
    envoyable::<CibleRetour>();
    envoyable::<PreparationRetour>();
};

#[cfg(test)]
mod tests {
    use super::{PreparationRetour, message_retour};
    use std::sync::Arc;

    use nos_data::arbre::ArbreDonnees;
    use nos_data::diff::diff;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    use crate::moteur::{
        ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    };

    fn contexte(revision: &str) -> Arc<ContexteYang> {
        let texte = format!(
            "module retour-test {{ yang-version 1.1; namespace \"urn:nos:test:retour\"; prefix rt; revision {revision}; container config {{ leaf valeur {{ type string; }} }} }}"
        );
        Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(&texte, FormatSource::Yang)
                .expect("ajouter le schéma")
                .compiler()
                .expect("compiler le schéma"),
        )
    }

    #[test]
    fn preparation_sans_equipement_est_vide() {
        let preparation = PreparationRetour {
            commit_cible: NumeroCommit(1),
            equipements: Vec::new(),
            ignores: Vec::new(),
        };

        assert!(preparation.est_vide());
    }

    #[test]
    fn message_retour_inclut_le_numero_de_cible() {
        assert_eq!(
            message_retour(NumeroCommit(42)),
            "retour vers la version 42"
        );
    }

    #[test]
    fn retour_impossible_precede_les_erreurs_de_schema() {
        let ancien = contexte("2026-01-01");
        let actuel = contexte("2026-02-01");
        let magasin = Magasin::en_memoire().expect("magasin en mémoire");
        let r1 = IdEquipement::nouveau("r1").expect("identifiant r1");
        let arbre_ancien = ArbreDonnees::nouveau(Arc::clone(&ancien));
        let difference_ancienne = diff(&arbre_ancien, &arbre_ancien).expect("différence ancienne");
        magasin
            .valider_commit(NouveauCommit {
                auteur: "test".to_owned(),
                message: "ajout r1 en ancien schéma".to_owned(),
                horodatage: Horodatage(1),
                changements: vec![
                    ChangementEquipement::Fiche {
                        equipement: r1.clone(),
                        fiche: Some(Vec::new()),
                    },
                    ChangementEquipement::Config {
                        equipement: r1.clone(),
                        base: None,
                        difference: difference_ancienne,
                    },
                ],
            })
            .expect("premier commit");

        let arbre_actuel = ArbreDonnees::nouveau(Arc::clone(&actuel));
        let difference_actuelle = diff(&arbre_actuel, &arbre_actuel).expect("différence actuelle");
        magasin
            .valider_commit(NouveauCommit {
                auteur: "test".to_owned(),
                message: "réécriture de r1 en nouveau schéma".to_owned(),
                horodatage: Horodatage(2),
                changements: vec![
                    ChangementEquipement::Fiche {
                        equipement: r1.clone(),
                        fiche: None,
                    },
                    ChangementEquipement::Fiche {
                        equipement: r1.clone(),
                        fiche: Some(Vec::new()),
                    },
                    ChangementEquipement::Config {
                        equipement: r1,
                        base: None,
                        difference: difference_actuelle,
                    },
                ],
            })
            .expect("second commit");

        let erreur = magasin
            .preparer_retour(
                NumeroCommit(1),
                &super::PorteeRetour::Equipements(vec![
                    IdEquipement::nouveau("r1").expect("identifiant r1"),
                    IdEquipement::nouveau("r9").expect("identifiant r9"),
                ]),
                &actuel,
            )
            .expect_err("r9 est impossible à retourner");
        assert!(matches!(
            erreur,
            crate::erreurs::ErreurStockage::RetourImpossible { equipement, .. }
                if equipement == IdEquipement::nouveau("r9").expect("identifiant r9")
        ));
    }
}
