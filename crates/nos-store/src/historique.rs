//! Historique minimal : journal des commits et relecture d'une version passée (BRIEF-SIG-3).
//!
//! Chaque commit garde son numéro, son auteur, son heure, son message et les équipements touchés ;
//! on relit la config d'un équipement à n'importe quel commit. L'historique est en ajout seul : un
//! commit écrit ne change plus jamais. Recherche par date, « qui a changé ce chemin » et retour en
//! arrière : J2 (WP202, WP212, WP213).
//!
//! ```no_run
//! use nos_store::historique::FiltreJournal;
//! # fn exemple(magasin: &nos_store::moteur::Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let derniers = magasin.journal(&FiltreJournal { limite: Some(10), ..FiltreJournal::default() })?;
//! for c in derniers {
//!     println!("{} {} {}", c.numero, c.auteur, c.message);
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};

use crate::erreurs::ErreurStockage;
use crate::format::{
    ChangementEnregistre, FournisseurSchemas, decoder_config, decoder_entree, decoder_resume,
};
use crate::moteur::{
    Horodatage, IdEquipement, Instantane, Magasin, NumeroCommit, TABLE_JOURNAL, TABLE_VERSIONS,
};

/// Filtre de [`Magasin::journal`]. Tous les champs à `None` : tout le journal.
///
/// ```
/// use nos_store::historique::FiltreJournal;
/// let f = FiltreJournal::default();
/// assert!(f.equipement.is_none() && f.depuis.is_none() && f.limite.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiltreJournal {
    /// Ne garde que les commits qui touchent cet équipement (config ou fiche).
    pub equipement: Option<IdEquipement>,
    /// Ne garde que les commits de numéro supérieur ou égal (borne incluse). Une borne plus grande
    /// que le dernier commit rend une liste vide (sans erreur) ; `NumeroCommit(0)` équivaut à 1.
    pub depuis: Option<NumeroCommit>,
    /// Nombre maximal de commits rendus (les plus récents d'abord). Appliqué après les autres
    /// filtres. `Some(0)` rend une liste vide (sans erreur).
    pub limite: Option<usize>,
}

/// Résumé d'un commit, sans ses différences.
///
/// ```no_run
/// # use nos_store::historique::ResumeCommit;
/// # fn exemple(r: &ResumeCommit) {
/// println!("{} par {} : {}", r.numero, r.auteur, r.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeCommit {
    /// Numéro du commit.
    pub numero: NumeroCommit,
    /// Qui.
    pub auteur: String,
    /// Quand.
    pub horodatage: Horodatage,
    /// Pourquoi.
    pub message: String,
    /// Équipements touchés (config ou fiche), triés, sans doublon.
    pub equipements: Vec<IdEquipement>,
}

/// Détail d'un commit : le résumé et les changements enregistrés (avec les différences).
///
/// ```no_run
/// # use nos_store::historique::DetailCommit;
/// # fn exemple(d: &DetailCommit) {
/// for c in &d.changements {
///     println!("{} touché par le commit {}", c.equipement(), d.resume.numero);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DetailCommit {
    /// Résumé.
    pub resume: ResumeCommit,
    /// Changements dans l'ordre d'application.
    pub changements: Vec<ChangementEnregistre>,
}

/// Fournisseur de schéma simple pour un schéma unique connu.
struct SchemaUnique<'a>(&'a Arc<ContexteYang>);

impl FournisseurSchemas for SchemaUnique<'_> {
    fn schema(&self, empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        if empreinte == self.0.empreinte() {
            Some(Arc::clone(self.0))
        } else {
            None
        }
    }
}

impl Magasin {
    /// Journal des commits, **du plus récent au plus ancien**, selon le filtre.
    ///
    /// Un filtre `equipement` qui nomme un équipement inconnu rend une liste vide (sans erreur).
    ///
    /// Coût : proportionnel au nombre de commits rendus (index par équipement quand le filtre en
    /// nomme un), pas à la taille du journal.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`], [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use nos_store::historique::FiltreJournal;
    /// # use nos_store::moteur::{IdEquipement, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let filtre = FiltreJournal { equipement: Some(IdEquipement::nouveau("pe1")?), ..FiltreJournal::default() };
    /// let commits = magasin.journal(&filtre)?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn journal(&self, filtre: &FiltreJournal) -> Result<Vec<ResumeCommit>, ErreurStockage> {
        let vue = self.lecture()?;
        vue.journal(filtre)
    }

    /// Détail d'un commit (résumé et différences par équipement), ou `None` si ce numéro n'existe
    /// pas. `schemas` sert à relire les différences (par empreinte de schéma).
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::SchemaAbsent`], [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`].
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::{Magasin, NumeroCommit};
    /// # fn exemple(magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// if let Some(detail) = magasin.detail_commit(NumeroCommit(1), schemas)? {
    ///     println!("{} changements", detail.changements.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        numero: NumeroCommit,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<Option<DetailCommit>, ErreurStockage> {
        let vue = self.lecture()?;
        vue.detail_commit(numero, schemas)
    }

    /// Config de l'équipement **juste après** le commit `numero`, même si ce commit ne l'a pas
    /// touchée (dernière config écrite à ou avant ce numéro). Rend `None` si l'équipement n'avait
    /// pas encore de config à ce moment, ou si elle venait d'être retirée.
    ///
    /// Propriété testable : pour tout commit `n`, `lire_version(eq, n, s)` est égal à l'application
    /// successive, depuis un arbre vide, des différences de `eq` des commits `1..=n`.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`ErreurStockage::CommitInconnu`] si `numero` n'existe pas (0 ou plus grand que le
    ///    dernier), **même si l'équipement est inconnu** ;
    /// 2. `Ok(None)` si l'équipement n'a pas de config à ce moment (aucun contrôle de schéma) ;
    /// 3. [`ErreurStockage::SchemaIncompatible`] si la config à relire (instantané ou différences
    ///    rejouées) a été écrite avec une empreinte autre que celle de `schema` ;
    /// 4. [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`], [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{IdEquipement, Magasin, NumeroCommit};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let ancienne = magasin.lire_version(&IdEquipement::nouveau("pe1")?, NumeroCommit(3), &schema)?;
    /// # let _: Option<nos_data::arbre::ArbreDonnees> = ancienne;
    /// # Ok(()) }
    /// ```
    pub fn lire_version(
        &self,
        equipement: &IdEquipement,
        numero: NumeroCommit,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
        let vue = self.lecture()?;
        vue.lire_version(equipement, numero, schema)
    }
}

impl Instantane<'_> {
    /// Comme [`Magasin::journal`], sur l'état figé (cohérent avec les autres lectures du même
    /// instantané).
    ///
    /// ```no_run
    /// # use nos_store::historique::FiltreJournal;
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let commits = vue.journal(&FiltreJournal::default())?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn journal(&self, filtre: &FiltreJournal) -> Result<Vec<ResumeCommit>, ErreurStockage> {
        if filtre.limite == Some(0) {
            return Ok(Vec::new());
        }

        let dernier_opt = self.dernier_commit()?;
        let dernier = match dernier_opt {
            Some(n) => n.0,
            None => return Ok(Vec::new()),
        };

        let min_commit = match filtre.depuis {
            None => 1,
            Some(NumeroCommit(0)) => 1,
            Some(NumeroCommit(d)) => {
                if d > dernier {
                    return Ok(Vec::new());
                }
                d
            }
        };

        let table_journal =
            self.rx
                .open_table(TABLE_JOURNAL)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "journal".to_owned(),
                    raison: e.to_string(),
                })?;

        let mut resultat = Vec::new();

        if let Some(ref eq) = filtre.equipement {
            let table_versions =
                self.rx
                    .open_table(TABLE_VERSIONS)
                    .map_err(|e| ErreurStockage::Corrompu {
                        table: "versions".to_owned(),
                        cle: eq.to_string(),
                        raison: e.to_string(),
                    })?;

            let range = table_versions
                .range((eq.as_str(), min_commit)..=(eq.as_str(), dernier))
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: eq.to_string(),
                    raison: e.to_string(),
                })?;

            let mut commits_eq = Vec::new();
            for item in range {
                let (cle_guard, _) = item.map_err(|e| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: eq.to_string(),
                    raison: e.to_string(),
                })?;
                let (_, num) = cle_guard.value();
                commits_eq.push(num);
            }

            for num in commits_eq.into_iter().rev() {
                if filtre.limite.is_some_and(|lim| resultat.len() >= lim) {
                    break;
                }
                let val_guard = table_journal
                    .get(num)
                    .map_err(|e| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: num.to_string(),
                        raison: e.to_string(),
                    })?;
                if let Some(val) = val_guard {
                    let resume = decoder_resume(val.value())?;
                    resultat.push(resume);
                }
            }
        } else {
            let range = table_journal.range(min_commit..=dernier).map_err(|e| {
                ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "journal".to_owned(),
                    raison: e.to_string(),
                }
            })?;

            for item in range.rev() {
                if filtre.limite.is_some_and(|lim| resultat.len() >= lim) {
                    break;
                }
                let (_, val) = item.map_err(|e| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "ligne".to_owned(),
                    raison: e.to_string(),
                })?;
                let resume = decoder_resume(val.value())?;
                resultat.push(resume);
            }
        }

        Ok(resultat)
    }

    /// Comme [`Magasin::detail_commit`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::moteur::{Instantane, NumeroCommit};
    /// # fn exemple(vue: &Instantane<'_>, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let detail = vue.detail_commit(NumeroCommit(1), schemas)?;
    /// # let _ = detail;
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        numero: NumeroCommit,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<Option<DetailCommit>, ErreurStockage> {
        if numero.0 == 0 {
            return Ok(None);
        }

        let table_journal =
            self.rx
                .open_table(TABLE_JOURNAL)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "journal".to_owned(),
                    raison: e.to_string(),
                })?;

        let val_opt = table_journal
            .get(numero.0)
            .map_err(|e| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: numero.0.to_string(),
                raison: e.to_string(),
            })?;

        let val = match val_opt {
            Some(v) => v,
            None => return Ok(None),
        };

        let entree = decoder_entree(val.value(), schemas)?;

        let mut equipements_touches = Vec::new();
        for c in &entree.commit.changements {
            equipements_touches.push(c.equipement().clone());
        }
        equipements_touches.sort();
        equipements_touches.dedup();

        let resume = ResumeCommit {
            numero: NumeroCommit(entree.index),
            auteur: entree.commit.auteur,
            horodatage: entree.commit.horodatage,
            message: entree.commit.message,
            equipements: equipements_touches,
        };

        Ok(Some(DetailCommit {
            resume,
            changements: entree.commit.changements,
        }))
    }

    /// Comme [`Magasin::lire_version`], sur l'état figé (mêmes erreurs, même ordre de contrôle).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{IdEquipement, Instantane, NumeroCommit};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(vue: &Instantane<'_>, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let ancienne = vue.lire_version(&IdEquipement::nouveau("pe1")?, NumeroCommit(3), &schema)?;
    /// # let _ = ancienne;
    /// # Ok(()) }
    /// ```
    pub fn lire_version(
        &self,
        equipement: &IdEquipement,
        numero: NumeroCommit,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
        // 1. Contrôle du numéro demandé : ErreurStockage::CommitInconnu si numero == 0 ou > dernier commit
        let dernier = match self.dernier_commit()? {
            Some(d) => d.0,
            None => {
                return Err(ErreurStockage::CommitInconnu { numero });
            }
        };

        if numero.0 == 0 || numero.0 > dernier {
            return Err(ErreurStockage::CommitInconnu { numero });
        }

        // 2. Recherche dans TABLE_VERSIONS de la dernière écriture <= numero.0
        let table_versions =
            self.rx
                .open_table(TABLE_VERSIONS)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: equipement.to_string(),
                    raison: e.to_string(),
                })?;

        let range = table_versions
            .range((equipement.as_str(), 0)..=(equipement.as_str(), numero.0))
            .map_err(|e| ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;

        let mut versions = Vec::new();
        for item in range {
            let (cle_guard, val_guard) = item.map_err(|e| ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;
            let (_, num) = cle_guard.value();
            let octets = val_guard.value().to_vec();
            let balise = if octets.is_empty() { 0u8 } else { octets[0] };
            versions.push((num, balise, octets));
        }

        // Trouver la dernière version avec balise 0, 1 ou 2 (balise 3 ignorée car fiche seule)
        let derniere_balise = versions
            .iter()
            .rev()
            .find(|(_, b, _)| *b == 0 || *b == 1 || *b == 2);

        let (der_num, der_balise) = match derniere_balise {
            None => return Ok(None),
            Some((num, b, _)) => (*num, *b),
        };

        // Si la dernière version est un retrait (balise 2), l'équipement n'a pas de config
        if der_balise == 2 {
            return Ok(None);
        }

        // 3. Trouver le snapshot (balise 1) le plus récent <= der_num
        let mut index_snapshot = None;
        for (i, (num, b, _)) in versions.iter().enumerate().rev() {
            if *num > der_num {
                continue;
            }
            if *b == 1 {
                index_snapshot = Some(i);
                break;
            }
            if *b == 2 {
                // Début de période de vie après un retrait, ne devrait pas survenir avant balise 1
                break;
            }
        }

        let idx_snap = match index_snapshot {
            Some(i) => i,
            None => {
                return Err(ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: equipement.to_string(),
                    raison: format!(
                        "aucun instantané trouvé pour l'équipement {equipement} à la version {der_num}"
                    ),
                });
            }
        };

        let (snap_num, _, ref snap_octets) = versions[idx_snap];
        if snap_octets.len() < 2 {
            return Err(ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: equipement.to_string(),
                raison: format!("octets d'instantané trop courts pour {equipement} à {snap_num}"),
            });
        }

        let cfg_stockee = decoder_config(equipement, &snap_octets[1..], schema)?;
        let mut arbre = cfg_stockee.arbre;

        // 4. Rejouer les deltas intermédiaires (balise 0) de snap_num + 1 à numero.0
        let table_journal =
            self.rx
                .open_table(TABLE_JOURNAL)
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "journal".to_owned(),
                    raison: e.to_string(),
                })?;

        for (v_num, b, _) in &versions[idx_snap + 1..] {
            if *v_num > numero.0 {
                break;
            }
            if *b == 3 {
                continue;
            }
            if *b == 0 {
                let j_val = table_journal
                    .get(*v_num)
                    .map_err(|e| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: v_num.to_string(),
                        raison: e.to_string(),
                    })?
                    .ok_or_else(|| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: v_num.to_string(),
                        raison: format!("entrée de journal manquante pour le commit {v_num}"),
                    })?;

                let provider = SchemaUnique(schema);
                let entree = match decoder_entree(j_val.value(), &provider) {
                    Ok(e) => e,
                    Err(ErreurStockage::SchemaAbsent { empreinte }) => {
                        return Err(ErreurStockage::SchemaIncompatible {
                            equipement: equipement.clone(),
                            enregistree: empreinte,
                            demandee: schema.empreinte(),
                        });
                    }
                    Err(e) => return Err(e),
                };

                for chg in &entree.commit.changements {
                    match chg {
                        ChangementEnregistre::Fiche {
                            equipement: eq_ch,
                            fiche: None,
                        } if eq_ch == equipement => {
                            arbre = ArbreDonnees::nouveau(Arc::clone(schema));
                        }
                        ChangementEnregistre::Config {
                            difference,
                            equipement: eq_ch,
                            base,
                            ..
                        } if eq_ch == equipement => {
                            if base.is_none() {
                                arbre = ArbreDonnees::nouveau(Arc::clone(schema));
                            }
                            nos_data::diff::appliquer(&mut arbre, difference)?;
                        }
                        _ => {}
                    }
                }
            }
        }

        Ok(Some(arbre))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::moteur::{ChangementEquipement, NouveauCommit};
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::diff::diff;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    const MODULE_YANG: &str = r#"
module t-unit-histo {
  yang-version 1.1; namespace "urn:nos:test:unithisto"; prefix tuh;
  container systeme {
    leaf nom-hote { type string; }
    leaf description { type string; }
  }
}
"#;

    fn test_ctx() -> Arc<ContexteYang> {
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODULE_YANG, FormatSource::Yang)
            .expect("ajout module");
        Arc::new(b.compiler().expect("compilation"))
    }

    #[test]
    fn test_recherche_derniere_ecriture_aux_bornes() {
        let ctx = test_ctx();
        let m = Magasin::en_memoire().expect("magasin");
        let id_r1 = IdEquipement::nouveau("r1").expect("id");
        let id_r2 = IdEquipement::nouveau("r2").expect("id");

        // Équipement inconnu aux bornes
        assert!(matches!(
            m.lire_version(&id_r1, NumeroCommit(1), &ctx),
            Err(ErreurStockage::CommitInconnu { .. })
        ));

        // Commit 1 : r1 initial
        let mut a1 = ArbreDonnees::nouveau(Arc::clone(&ctx));
        a1.definir_texte(
            &CheminDonnees::analyser("/t-unit-histo:systeme/nom-hote").expect("ch"),
            "r1-v1",
        )
        .expect("set");
        let d1 = diff(&ArbreDonnees::nouveau(Arc::clone(&ctx)), &a1).expect("diff");

        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "c1".to_owned(),
            horodatage: Horodatage(100),
            changements: vec![
                ChangementEquipement::Fiche {
                    equipement: id_r1.clone(),
                    fiche: Some(b"f1".to_vec()),
                },
                ChangementEquipement::Config {
                    equipement: id_r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })
        .expect("commit 1");

        // Première version : r1 présent, r2 absent (sans écriture)
        assert!(
            m.lire_version(&id_r1, NumeroCommit(1), &ctx)
                .expect("lire")
                .is_some()
        );
        assert_eq!(
            m.lire_version(&id_r2, NumeroCommit(1), &ctx)
                .expect("lire r2"),
            None
        );

        // Commit 2 : modification de r1
        let mut a2 = a1.clone();
        a2.definir_texte(
            &CheminDonnees::analyser("/t-unit-histo:systeme/nom-hote").expect("ch"),
            "r1-v2",
        )
        .expect("set");
        let d2 = diff(&a1, &a2).expect("diff");

        m.valider_commit(NouveauCommit {
            auteur: "bob".to_owned(),
            message: "c2".to_owned(),
            horodatage: Horodatage(200),
            changements: vec![ChangementEquipement::Config {
                equipement: id_r1.clone(),
                base: Some(NumeroCommit(1)),
                difference: d2,
            }],
        })
        .expect("commit 2");

        // Dernière version : relue à la version 2
        let l2 = m
            .lire_version(&id_r1, NumeroCommit(2), &ctx)
            .expect("lire v2")
            .expect("arbre");
        assert_eq!(l2, a2);

        // Version intermédiaire toujours intègre à la version 1
        let l1 = m
            .lire_version(&id_r1, NumeroCommit(1), &ctx)
            .expect("lire v1")
            .expect("arbre");
        assert_eq!(l1, a1);
    }

    #[test]
    fn test_message_vide_et_message_long_64kio() {
        let m = Magasin::en_memoire().expect("magasin");
        let id = IdEquipement::nouveau("r1").expect("id");

        // Message vide
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "".to_owned(),
            horodatage: Horodatage(1000),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"fiche".to_vec()),
            }],
        })
        .expect("commit msg vide");

        let j = m.journal(&FiltreJournal::default()).expect("journal");
        assert_eq!(j.len(), 1);
        assert_eq!(j[0].message, "");

        // Message long de 64 Kio
        let msg_long = "A".repeat(64 * 1024);
        m.valider_commit(NouveauCommit {
            auteur: "bob".to_owned(),
            message: msg_long.clone(),
            horodatage: Horodatage(2000),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"fiche2".to_vec()),
            }],
        })
        .expect("commit msg long");

        let j2 = m
            .journal(&FiltreJournal {
                limite: Some(1),
                ..FiltreJournal::default()
            })
            .expect("journal");
        assert_eq!(j2.len(), 1);
        assert_eq!(j2[0].message, msg_long);
        assert_eq!(j2[0].message.len(), 65536);
    }

    #[test]
    fn test_deux_commits_meme_seconde_ordre_par_numero() {
        let m = Magasin::en_memoire().expect("magasin");
        let id = IdEquipement::nouveau("r1").expect("id");

        // Deux commits horodatés exactement au même instant (même seconde et milliseconde)
        let ts = Horodatage(1_700_000_000_000);
        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "commit 1 même heure".to_owned(),
            horodatage: ts,
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"f1".to_vec()),
            }],
        })
        .expect("commit 1");

        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "commit 2 même heure".to_owned(),
            horodatage: ts,
            changements: vec![ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: Some(b"f2".to_vec()),
            }],
        })
        .expect("commit 2");

        let j = m.journal(&FiltreJournal::default()).expect("journal");
        assert_eq!(j.len(), 2);
        // Le plus récent d'abord (commit 2 puis commit 1)
        assert_eq!(j[0].numero, NumeroCommit(2));
        assert_eq!(j[1].numero, NumeroCommit(1));
        assert_eq!(j[0].horodatage, ts);
        assert_eq!(j[1].horodatage, ts);
    }

    #[test]
    fn test_filtre_journal_depuis_et_limite_zero_et_detail_commit() {
        let m = Magasin::en_memoire().expect("magasin");
        let id_r1 = IdEquipement::nouveau("r1").expect("id");
        let id_inconnu = IdEquipement::nouveau("inconnu").expect("id");

        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "msg 1".to_owned(),
            horodatage: Horodatage(10),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        m.valider_commit(NouveauCommit {
            auteur: "bob".to_owned(),
            message: "msg 2".to_owned(),
            horodatage: Horodatage(20),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: Some(b"f2".to_vec()),
            }],
        })
        .expect("c2");

        // Limite 0 rend vide
        let j_vide = m
            .journal(&FiltreJournal {
                limite: Some(0),
                ..FiltreJournal::default()
            })
            .expect("j");
        assert!(j_vide.is_empty());

        // Équipement inconnu rend vide
        let j_inc = m
            .journal(&FiltreJournal {
                equipement: Some(id_inconnu),
                ..FiltreJournal::default()
            })
            .expect("j");
        assert!(j_inc.is_empty());

        // Filtre depuis borne commit 2
        let j_depuis2 = m
            .journal(&FiltreJournal {
                depuis: Some(NumeroCommit(2)),
                ..FiltreJournal::default()
            })
            .expect("j");
        assert_eq!(j_depuis2.len(), 1);
        assert_eq!(j_depuis2[0].numero, NumeroCommit(2));

        // Filtre depuis au-delà du dernier commit rend vide
        let j_depuis_loin = m
            .journal(&FiltreJournal {
                depuis: Some(NumeroCommit(999)),
                ..FiltreJournal::default()
            })
            .expect("j");
        assert!(j_depuis_loin.is_empty());

        // detail_commit aux bornes (0, inconnu, connu)
        let ctx = test_ctx();
        assert_eq!(m.detail_commit(NumeroCommit(0), &ctx).expect("dc 0"), None);
        assert_eq!(
            m.detail_commit(NumeroCommit(42), &ctx).expect("dc inconnu"),
            None
        );
        let d1 = m
            .detail_commit(NumeroCommit(1), &ctx)
            .expect("dc 1")
            .expect("some");
        assert_eq!(d1.resume.numero, NumeroCommit(1));
        assert_eq!(d1.resume.auteur, "alice");
        assert_eq!(d1.resume.message, "msg 1");
        assert_eq!(d1.resume.equipements, vec![id_r1]);

        // lire_version avec numero 0
        assert!(matches!(
            m.lire_version(&IdEquipement::nouveau("r1").unwrap(), NumeroCommit(0), &ctx),
            Err(ErreurStockage::CommitInconnu { numero }) if numero == NumeroCommit(0)
        ));
    }
}
