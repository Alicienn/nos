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
use nos_data::chemin::CheminDonnees;
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};

use crate::erreurs::ErreurStockage;
use crate::format::{
    ChangementEnregistre, FournisseurSchemas, decoder_changements_equipement, decoder_config,
    decoder_entree_avec_annexes, decoder_resume,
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

        let table_journal = self
            .transaction_lecture()
            .open_table(TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("accès table journal : {e}"),
            })?;

        let mut resultat = Vec::new();

        if let Some(ref eq) = filtre.equipement {
            let table_versions = self
                .transaction_lecture()
                .open_table(TABLE_VERSIONS)
                .map_err(|e| ErreurStockage::Moteur {
                    message: format!("accès table versions : {e}"),
                })?;

            let range = table_versions
                .range((eq.as_str(), min_commit)..=(eq.as_str(), dernier))
                .map_err(|e| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: eq.to_string(),
                    raison: e.to_string(),
                })?;

            for item in range.rev() {
                if filtre.limite.is_some_and(|lim| resultat.len() >= lim) {
                    break;
                }
                let (cle_guard, _) = item.map_err(|e| ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: eq.to_string(),
                    raison: e.to_string(),
                })?;
                let (_, num) = cle_guard.value();
                let val_guard = table_journal
                    .get(num)
                    .map_err(|e| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: num.to_string(),
                        raison: e.to_string(),
                    })?;
                let val = val_guard.ok_or_else(|| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: num.to_string(),
                    raison: format!("entrée de journal manquante pour le commit {num}"),
                })?;
                let resume = decoder_resume(val.value())?;
                if resume.numero.0 != num {
                    return Err(ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: num.to_string(),
                        raison: format!(
                            "numéro de commit incohérent : attendu {num}, trouvé {}",
                            resume.numero.0
                        ),
                    });
                }
                resultat.push(resume);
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
                let (cle_guard, val) = item.map_err(|e| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: "ligne".to_owned(),
                    raison: e.to_string(),
                })?;
                let num = cle_guard.value();
                let resume = decoder_resume(val.value())?;
                if resume.numero.0 != num {
                    return Err(ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: num.to_string(),
                        raison: format!(
                            "numéro de commit incohérent : attendu {num}, trouvé {}",
                            resume.numero.0
                        ),
                    });
                }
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

        let table_journal = self
            .transaction_lecture()
            .open_table(TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("accès table journal : {e}"),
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

        let (entree, _annexes) = decoder_entree_avec_annexes(val.value(), schemas)?;
        if entree.index != numero.0 {
            return Err(ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: numero.0.to_string(),
                raison: format!(
                    "index d'entrée {} incohérent avec la clé {}",
                    entree.index, numero.0
                ),
            });
        }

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
        let table_versions = self
            .transaction_lecture()
            .open_table(TABLE_VERSIONS)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("accès table versions : {e}"),
            })?;

        let range = table_versions
            .range((equipement.as_str(), 0)..=(equipement.as_str(), numero.0))
            .map_err(|e| ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;

        let mut deltas_a_rejouer = Vec::new();
        let mut snapshot = None;

        for item in range.rev() {
            let (cle_guard, val_guard) = item.map_err(|e| ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: equipement.to_string(),
                raison: e.to_string(),
            })?;
            let (_, num) = cle_guard.value();
            let octets = val_guard.value();

            if octets.is_empty() {
                return Err(ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: format!("({}, {})", equipement, num),
                    raison: "enregistrement de version vide".to_owned(),
                });
            }

            let balise = octets[0];
            match balise {
                0 => {
                    deltas_a_rejouer.push(num);
                }
                1 => {
                    snapshot = Some((num, octets.to_vec()));
                    break;
                }
                2 => {
                    if deltas_a_rejouer.is_empty() {
                        return Ok(None);
                    } else {
                        return Err(ErreurStockage::Corrompu {
                            table: "versions".to_owned(),
                            cle: format!("({}, {})", equipement, num),
                            raison: format!(
                                "retrait rencontré avant instantané pour l'équipement {equipement}"
                            ),
                        });
                    }
                }
                3 => {
                    // Fiche seule (pas de modification de config)
                    continue;
                }
                inconnue => {
                    return Err(ErreurStockage::Corrompu {
                        table: "versions".to_owned(),
                        cle: format!("({}, {})", equipement, num),
                        raison: format!("balise inconnue {} dans la table versions", inconnue),
                    });
                }
            }
        }

        let (snap_num, snap_octets) = match snapshot {
            Some(s) => s,
            None => {
                if deltas_a_rejouer.is_empty() {
                    return Ok(None);
                } else {
                    return Err(ErreurStockage::Corrompu {
                        table: "versions".to_owned(),
                        cle: equipement.to_string(),
                        raison: format!(
                            "aucun instantané trouvé pour l'équipement {equipement} à ou avant {numero}"
                        ),
                    });
                }
            }
        };

        if snap_octets.len() < 2 {
            return Err(ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: format!("({}, {})", equipement, snap_num),
                raison: format!("octets d'instantané trop courts pour {equipement} à {snap_num}"),
            });
        }

        let cfg_stockee = decoder_config(equipement, &snap_octets[1..], schema)?;
        if cfg_stockee.version.0 != snap_num {
            return Err(ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: format!("({}, {})", equipement, snap_num),
                raison: format!(
                    "version de config ({}) incohérente avec le commit ({})",
                    cfg_stockee.version.0, snap_num
                ),
            });
        }
        let mut arbre = cfg_stockee.arbre;

        // 3. Rejouer les deltas en sens avant (du plus ancien au plus récent)
        if !deltas_a_rejouer.is_empty() {
            let table_journal = self
                .transaction_lecture()
                .open_table(TABLE_JOURNAL)
                .map_err(|e| ErreurStockage::Moteur {
                    message: format!("accès table journal : {e}"),
                })?;

            deltas_a_rejouer.reverse();

            let provider = SchemaUnique(schema);

            for v_num in deltas_a_rejouer {
                let j_val = table_journal
                    .get(v_num)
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

                let resume = decoder_resume(j_val.value())?;
                if resume.numero.0 != v_num {
                    return Err(ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: v_num.to_string(),
                        raison: format!(
                            "index d'entrée {} incohérent avec la clé {}",
                            resume.numero.0, v_num
                        ),
                    });
                }

                let changements_opt =
                    match decoder_changements_equipement(j_val.value(), equipement, &provider) {
                        Ok(chgs) => chgs,
                        Err(ErreurStockage::SchemaAbsent { empreinte }) => {
                            return Err(ErreurStockage::SchemaIncompatible {
                                equipement: equipement.clone(),
                                enregistree: empreinte,
                                demandee: schema.empreinte(),
                            });
                        }
                        Err(e) => return Err(e),
                    };

                if let Some(changements) = changements_opt {
                    for chg in changements {
                        match chg {
                            ChangementEnregistre::Fiche {
                                equipement: eq_ch,
                                fiche: None,
                            } if &eq_ch == equipement => {
                                arbre = ArbreDonnees::nouveau(Arc::clone(schema));
                            }
                            ChangementEnregistre::Config {
                                difference,
                                equipement: eq_ch,
                                base,
                                ..
                            } if &eq_ch == equipement => {
                                if base.is_none() {
                                    arbre = ArbreDonnees::nouveau(Arc::clone(schema));
                                }
                                nos_data::diff::appliquer(&mut arbre, &difference)?;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        Ok(Some(arbre))
    }
}

// ---------------------------------------------------------------------------------------------
// J2 (contrat WP202, corps de WP212) : historique dans le temps. Rien ci-dessous ne modifie le
// code de J1 ci-dessus.
// ---------------------------------------------------------------------------------------------

/// Filtre de [`Magasin::versions_entre`] et de [`Magasin::historique_chemin`]. Tous les champs à
/// `None` : tout le journal, jusqu'à la fin.
///
/// Les bornes de temps portent sur l'horodatage **de chaque commit** (et non sur les numéros) :
/// `depuis` et `jusqu_a` sont **inclus**. `avant` est le curseur de page : il ne garde que les commits
/// de numéro **strictement inférieur** ; pour lire la page suivante, on le règle sur le numéro du
/// dernier commit de la page précédente. La réunion des pages est la liste complète, sans doublon.
///
/// ```
/// use nos_store::historique::FiltreTemps;
/// let f = FiltreTemps::default();
/// assert!(f.depuis.is_none() && f.jusqu_a.is_none() && f.auteur.is_none() && f.limite.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiltreTemps {
    /// Ne garde que les commits d'horodatage supérieur ou égal.
    pub depuis: Option<Horodatage>,
    /// Ne garde que les commits d'horodatage inférieur ou égal. `depuis` strictement après
    /// `jusqu_a` : [`ErreurStockage::InstantInvalide`].
    pub jusqu_a: Option<Horodatage>,
    /// Ne garde que les commits qui touchent cet équipement (config ou fiche). Inconnu : liste vide.
    /// Ignoré par `historique_chemin`, qui a son propre paramètre `equipement`.
    pub equipement: Option<IdEquipement>,
    /// Ne garde que les commits de cet auteur (égalité exacte, casse comprise). Inconnu ou vide :
    /// liste vide, sans erreur.
    pub auteur: Option<String>,
    /// Curseur de page : ne garde que les numéros strictement inférieurs. `NumeroCommit(0)` : liste
    /// vide ; une valeur plus grande que le dernier commit : pas de borne.
    pub avant: Option<NumeroCommit>,
    /// Nombre maximal d'éléments rendus (les plus récents d'abord), appliqué après tous les autres
    /// filtres. `Some(0)` : liste vide sans erreur. `None` : pas de limite (l'appelant pagine pour
    /// borner la mémoire).
    pub limite: Option<usize>,
}

/// Nature du changement d'un chemin dans un commit.
///
/// ```
/// use nos_store::historique::NatureChangement;
/// assert_ne!(NatureChangement::Creation, NatureChangement::Suppression);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatureChangement {
    /// La branche n'existait pas avant le commit et existe après.
    Creation,
    /// La branche existait avant et après, avec un contenu différent (une valeur, un descendant, ou
    /// l'ordre d'une liste `ordered-by user` sous la branche).
    Modification,
    /// La branche existait avant le commit et n'existe plus après.
    Suppression,
}

/// Un commit qui a changé un chemin, avec la nature du changement.
///
/// ```no_run
/// # use nos_store::historique::ChangementChemin;
/// # fn exemple(c: &ChangementChemin) {
/// println!("{} par {} : {:?}", c.commit.numero, c.commit.auteur, c.nature);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangementChemin {
    /// Le commit (numéro, auteur, heure, message, équipements touchés).
    pub commit: ResumeCommit,
    /// Ce qui est arrivé à la branche.
    pub nature: NatureChangement,
}

impl Magasin {
    /// Numéro du **plus grand** commit dont l'horodatage est inférieur ou égal à `instant`, ou
    /// `None` si aucun (instant avant le premier commit, ou journal vide). Règle valable même si les
    /// horodatages ne sont pas croissants (J1 ne l'interdit pas) : on prend le plus grand numéro qui
    /// convient, pas le premier trouvé. L'instant est fourni par l'appelant (le magasin ne lit pas
    /// l'horloge).
    ///
    /// Lecture seule. Coût : proportionnel au nombre de commits relus à rebours depuis le dernier
    /// (`decoder_resume`), mémoire constante.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`], [`ErreurStockage::Moteur`]. Aucune erreur d'instant : tout
    /// `u64` est valide.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{Horodatage, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// // « quelle config le 3 mars à 14 h ? » : d'abord le numéro de commit.
    /// let n = magasin.version_a(Horodatage(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a(&self, instant: Horodatage) -> Result<Option<NumeroCommit>, ErreurStockage> {
        self.lecture()?.version_a(instant)
    }

    /// Commits du journal, **du plus récent au plus ancien** (par numéro), selon le filtre
    /// ([`FiltreTemps`]). Équivalent de `commit list` de NSO avec dates et auteurs.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`ErreurStockage::InstantInvalide`] si `depuis` est strictement après `jusqu_a` ;
    /// 2. liste vide (sans erreur) si `limite` vaut `Some(0)`, si `avant` vaut 0, si l'équipement ou
    ///    l'auteur est inconnu ;
    /// 3. [`ErreurStockage::Corrompu`], [`ErreurStockage::Moteur`].
    ///
    /// Lecture seule ; les commits sans changement (marqueurs de M4) sont rendus comme les autres.
    ///
    /// ```no_run
    /// # use nos_store::historique::FiltreTemps;
    /// # use nos_store::moteur::{Horodatage, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let filtre = FiltreTemps {
    ///     depuis: Some(Horodatage(1_709_251_200_000)),
    ///     auteur: Some("alice".to_owned()),
    ///     limite: Some(20),
    ///     ..FiltreTemps::default()
    /// };
    /// let page = magasin.versions_entre(&filtre)?;
    /// # let _ = page;
    /// # Ok(()) }
    /// ```
    pub fn versions_entre(
        &self,
        filtre: &FiltreTemps,
    ) -> Result<Vec<ResumeCommit>, ErreurStockage> {
        self.lecture()?.versions_entre(filtre)
    }

    /// Dernier commit qui touche `equipement` (config ou fiche) avec un horodatage inférieur ou égal
    /// à `instant`, ou `None` (équipement inconnu, ou pas encore touché à cet instant). C'est le plus
    /// grand numéro parmi ceux que `versions_entre` rendrait pour cet équipement.
    ///
    /// # Erreurs
    ///
    /// [`ErreurStockage::Corrompu`], [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let n = magasin.version_a_pour(&IdEquipement::nouveau("pe1")?, Horodatage(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a_pour(
        &self,
        equipement: &IdEquipement,
        instant: Horodatage,
    ) -> Result<Option<NumeroCommit>, ErreurStockage> {
        self.lecture()?.version_a_pour(equipement, instant)
    }

    /// Config de `equipement` à l'instant donné : `lire_version(equipement, version_a(instant), schema)`.
    /// `None` si aucun commit n'a eu lieu à cet instant, si l'équipement n'avait pas encore de
    /// config, ou si elle venait d'être retirée.
    ///
    /// # Erreurs
    ///
    /// Celles de [`Magasin::lire_version`] sauf `CommitInconnu` (jamais rendue : un instant avant le
    /// premier commit donne `Ok(None)`).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let config = magasin.lire_version_a(&IdEquipement::nouveau("pe1")?, Horodatage(1_709_474_400_000), &schema)?;
    /// # let _: Option<nos_data::arbre::ArbreDonnees> = config;
    /// # Ok(()) }
    /// ```
    pub fn lire_version_a(
        &self,
        equipement: &IdEquipement,
        instant: Horodatage,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
        self.lecture()?.lire_version_a(equipement, instant, schema)
    }

    /// Qui a changé ce chemin, et quand : les commits où la **branche** `chemin` de la config de
    /// `equipement` a changé, du plus récent au plus ancien. Un commit est rendu si et seulement si
    /// l'empreinte de la branche diffère entre la version précédente de l'équipement et la sienne
    /// (modification d'un descendant comprise ; une feuille sœur hors du chemin ne compte pas). Sa
    /// [`NatureChangement`] dit si la branche est créée, modifiée ou supprimée. Les filtres de
    /// [`FiltreTemps`] s'appliquent, sauf `equipement` (le paramètre prime) ; `limite` porte sur les
    /// éléments rendus.
    ///
    /// `chemin` doit être **normalisé** (chaque pas porte son module, comme ceux de
    /// `CheminDonnees::resoudre` ou de `Difference::chemins_touches`) ; le chemin vide désigne toute
    /// la config. `schemas` sert à relire les différences du journal.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`ErreurStockage::InstantInvalide`] (`depuis` après `jusqu_a`) ;
    /// 2. [`ErreurStockage::CheminInvalide`] si un pas n'a pas de module ;
    /// 3. liste vide (sans erreur) si l'équipement est inconnu, ou si `limite` vaut `Some(0)` ;
    /// 4. [`ErreurStockage::SchemaAbsent`], [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`],
    ///    [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use nos_data::chemin::CheminDonnees;
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::historique::FiltreTemps;
    /// # use nos_store::moteur::{IdEquipement, Magasin};
    /// # fn exemple(magasin: &Magasin, schemas: &dyn FournisseurSchemas) -> Result<(), Box<dyn std::error::Error>> {
    /// let chemin = CheminDonnees::analyser("/ex-st:conf/interface[name='eth0']/mtu")?;
    /// let qui_quand = magasin.historique_chemin(&IdEquipement::nouveau("pe1")?, &chemin, &FiltreTemps::default(), schemas)?;
    /// # let _ = qui_quand;
    /// # Ok(()) }
    /// ```
    pub fn historique_chemin(
        &self,
        equipement: &IdEquipement,
        chemin: &CheminDonnees,
        filtre: &FiltreTemps,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<Vec<ChangementChemin>, ErreurStockage> {
        self.lecture()?
            .historique_chemin(equipement, chemin, filtre, schemas)
    }

    /// Empreinte du schéma avec lequel la config de `equipement` a été écrite **à la version**
    /// `numero` (celle du dernier changement de config à ou avant ce numéro), ou `None` si
    /// l'équipement n'avait pas de config à ce moment. Ne demande aucun schéma ; sert à savoir
    /// « a-t-il une config à cette version » et quel schéma choisir (utilisé par `preparer_retour`).
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`ErreurStockage::CommitInconnu`] si `numero` n'existe pas (même pour un équipement
    ///    inconnu) ;
    /// 2. [`ErreurStockage::Corrompu`], [`ErreurStockage::Moteur`].
    ///
    /// ```no_run
    /// # use nos_store::moteur::{IdEquipement, Magasin, NumeroCommit};
    /// # fn exemple(magasin: &Magasin) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let e = magasin.empreinte_schema_version(&IdEquipement::nouveau("pe1")?, NumeroCommit(3))?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn empreinte_schema_version(
        &self,
        equipement: &IdEquipement,
        numero: NumeroCommit,
    ) -> Result<Option<EmpreinteSchema>, ErreurStockage> {
        empreinte_schema_version(&self.lecture()?, equipement, numero)
    }
}

impl Instantane<'_> {
    /// Comme [`Magasin::version_a`], sur l'état figé (les commits écrits après la prise de
    /// l'instantané sont invisibles).
    ///
    /// ```no_run
    /// # use nos_store::moteur::{Horodatage, Instantane};
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let n = vue.version_a(Horodatage(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a(&self, instant: Horodatage) -> Result<Option<NumeroCommit>, ErreurStockage> {
        let Some(dernier) = self.dernier_commit()? else {
            return Ok(None);
        };
        let table = self
            .transaction_lecture()
            .open_table(TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("accès table journal pour version temporelle : {e}"),
            })?;
        for numero in (1..=dernier.0).rev() {
            let entree = table.get(numero).map_err(|e| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: numero.to_string(),
                raison: e.to_string(),
            })?;
            let entree = entree.ok_or_else(|| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: numero.to_string(),
                raison: "entrée absente".to_owned(),
            })?;
            let resume = decoder_resume(entree.value())?;
            if resume.numero.0 != numero {
                return Err(ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: numero.to_string(),
                    raison: format!("numéro incohérent : {}", resume.numero.0),
                });
            }
            if resume.horodatage <= instant {
                return Ok(Some(NumeroCommit(numero)));
            }
        }
        Ok(None)
    }

    /// Comme [`Magasin::versions_entre`], sur l'état figé (mêmes erreurs, même ordre de contrôle).
    ///
    /// ```no_run
    /// # use nos_store::historique::FiltreTemps;
    /// # use nos_store::moteur::Instantane;
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let tous = vue.versions_entre(&FiltreTemps::default())?;
    /// # let _ = tous;
    /// # Ok(()) }
    /// ```
    pub fn versions_entre(
        &self,
        filtre: &FiltreTemps,
    ) -> Result<Vec<ResumeCommit>, ErreurStockage> {
        if let (Some(depuis), Some(jusqu_a)) = (filtre.depuis, filtre.jusqu_a)
            && depuis > jusqu_a
        {
            return Err(ErreurStockage::InstantInvalide { depuis, jusqu_a });
        }
        if filtre.limite == Some(0) || filtre.avant == Some(NumeroCommit(0)) {
            return Ok(Vec::new());
        }
        let Some(dernier) = self.dernier_commit()? else {
            return Ok(Vec::new());
        };
        let table = self
            .transaction_lecture()
            .open_table(TABLE_JOURNAL)
            .map_err(|e| ErreurStockage::Moteur {
                message: format!("accès table journal pour recherche temporelle : {e}"),
            })?;
        let borne = filtre
            .avant
            .map(|n| n.0.min(dernier.0.saturating_add(1)))
            .unwrap_or(dernier.0.saturating_add(1));
        let mut resultat = Vec::new();
        for numero in (1..borne).rev() {
            let entree = table.get(numero).map_err(|e| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: numero.to_string(),
                raison: e.to_string(),
            })?;
            let entree = entree.ok_or_else(|| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: numero.to_string(),
                raison: "entrée absente".to_owned(),
            })?;
            let resume = decoder_resume(entree.value())?;
            if resume.numero.0 != numero {
                return Err(ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: numero.to_string(),
                    raison: format!("numéro incohérent : {}", resume.numero.0),
                });
            }
            if filtre.depuis.is_some_and(|v| resume.horodatage < v)
                || filtre.jusqu_a.is_some_and(|v| resume.horodatage > v)
                || filtre
                    .equipement
                    .as_ref()
                    .is_some_and(|e| !resume.equipements.contains(e))
                || filtre.auteur.as_ref().is_some_and(|a| &resume.auteur != a)
            {
                continue;
            }
            resultat.push(resume);
            if filtre.limite.is_some_and(|lim| resultat.len() >= lim) {
                break;
            }
        }
        Ok(resultat)
    }

    /// Comme [`Magasin::version_a_pour`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{Horodatage, IdEquipement, Instantane};
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let n = vue.version_a_pour(&IdEquipement::nouveau("pe1")?, Horodatage(1))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a_pour(
        &self,
        equipement: &IdEquipement,
        instant: Horodatage,
    ) -> Result<Option<NumeroCommit>, ErreurStockage> {
        let filtre = FiltreTemps {
            equipement: Some(equipement.clone()),
            jusqu_a: Some(instant),
            limite: Some(1),
            ..FiltreTemps::default()
        };
        Ok(self.versions_entre(&filtre)?.first().map(|r| r.numero))
    }

    /// Comme [`Magasin::lire_version_a`], sur l'état figé.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::moteur::{Horodatage, IdEquipement, Instantane};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(vue: &Instantane<'_>, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let c = vue.lire_version_a(&IdEquipement::nouveau("pe1")?, Horodatage(1), &schema)?;
    /// # let _ = c;
    /// # Ok(()) }
    /// ```
    pub fn lire_version_a(
        &self,
        equipement: &IdEquipement,
        instant: Horodatage,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
        let Some(numero) = self.version_a(instant)? else {
            return Ok(None);
        };
        self.lire_version(equipement, numero, schema)
    }

    /// Comme [`Magasin::historique_chemin`], sur l'état figé (mêmes erreurs, même ordre de contrôle).
    ///
    /// ```no_run
    /// # use nos_data::chemin::CheminDonnees;
    /// # use nos_store::format::FournisseurSchemas;
    /// # use nos_store::historique::FiltreTemps;
    /// # use nos_store::moteur::{IdEquipement, Instantane};
    /// # fn exemple(vue: &Instantane<'_>, schemas: &dyn FournisseurSchemas) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let l = vue.historique_chemin(&IdEquipement::nouveau("pe1")?, &CheminDonnees::racine(), &FiltreTemps::default(), schemas)?;
    /// # let _ = l;
    /// # Ok(()) }
    /// ```
    pub fn historique_chemin(
        &self,
        equipement: &IdEquipement,
        chemin: &CheminDonnees,
        filtre: &FiltreTemps,
        schemas: &dyn FournisseurSchemas,
    ) -> Result<Vec<ChangementChemin>, ErreurStockage> {
        if let (Some(depuis), Some(jusqu_a)) = (filtre.depuis, filtre.jusqu_a)
            && depuis > jusqu_a
        {
            return Err(ErreurStockage::InstantInvalide { depuis, jusqu_a });
        }
        if chemin.etapes().iter().any(|e| e.module.is_none()) {
            return Err(ErreurStockage::CheminInvalide {
                chemin: chemin.clone(),
                raison: "chaque étape doit porter son module".to_owned(),
            });
        }
        if filtre.limite == Some(0) {
            return Ok(Vec::new());
        }
        // Les détails sont relus un par un : la page borne la mémoire, même si l'historique est
        // long ou si peu de commits touchent le chemin demandé.
        const TAILLE_PAGE: usize = 64;
        let mut resultat = Vec::new();
        let mut avant = filtre.avant;
        loop {
            let filtre_page = FiltreTemps {
                equipement: Some(equipement.clone()),
                avant,
                limite: Some(TAILLE_PAGE),
                ..filtre.clone()
            };
            let candidats = self.versions_entre(&filtre_page)?;
            let Some(dernier_numero_page) = candidats.last().map(|r| r.numero) else {
                break;
            };
            for resume in candidats {
                let Some(detail) = self.detail_commit(resume.numero, schemas)? else {
                    continue;
                };
                let mut schema_config = None;
                let mut retire = false;
                let mut chemin_touche = false;
                for changement in &detail.changements {
                    match changement {
                        ChangementEnregistre::Config {
                            difference,
                            equipement: equipement_changement,
                            ..
                        } if equipement_changement == equipement => {
                            let chemins = difference.chemins_touches();
                            chemin_touche |= chemin.est_racine()
                                || chemins.iter().any(|touche| {
                                    touche.etapes().starts_with(chemin.etapes())
                                        || chemin.etapes().starts_with(touche.etapes())
                                });
                            schema_config = Some(Arc::clone(difference.schema()));
                        }
                        ChangementEnregistre::Fiche {
                            equipement: equipement_changement,
                            fiche: None,
                        } if equipement_changement == equipement => retire = true,
                        _ => {}
                    }
                }
                // Une modification d'un chemin frère n'a pas besoin de relire les deux versions.
                if schema_config.is_some() && !chemin_touche {
                    continue;
                }

                let schema = if let Some(schema) = schema_config {
                    schema
                } else if retire && resume.numero.0 > 1 {
                    let Some(empreinte) = self
                        .empreinte_schema_version(equipement, NumeroCommit(resume.numero.0 - 1))?
                    else {
                        continue;
                    };
                    schemas
                        .schema(empreinte)
                        .ok_or(ErreurStockage::SchemaAbsent { empreinte })?
                } else {
                    continue;
                };
                if !chemin.est_racine() && chemin.resoudre(&schema).is_err() {
                    return Err(ErreurStockage::CheminInvalide {
                        chemin: chemin.clone(),
                        raison: format!(
                            "le chemin ne se résout pas dans le schéma {}",
                            schema.empreinte()
                        ),
                    });
                }
                let avant_arbre = if resume.numero.0 <= 1 {
                    Some(ArbreDonnees::nouveau(Arc::clone(&schema)))
                } else if let Some(empreinte) =
                    self.empreinte_schema_version(equipement, NumeroCommit(resume.numero.0 - 1))?
                {
                    let schema_avant = schemas
                        .schema(empreinte)
                        .ok_or(ErreurStockage::SchemaAbsent { empreinte })?;
                    self.lire_version(equipement, NumeroCommit(resume.numero.0 - 1), &schema_avant)?
                } else {
                    None
                };
                let apres_arbre = if retire {
                    None
                } else {
                    self.lire_version(equipement, resume.numero, &schema)?
                };
                let avant_arbre =
                    avant_arbre.unwrap_or_else(|| ArbreDonnees::nouveau(Arc::clone(&schema)));
                let apres_arbre =
                    apres_arbre.unwrap_or_else(|| ArbreDonnees::nouveau(Arc::clone(&schema)));
                let e_avant = crate::empreintes::empreinte_arbre(&avant_arbre, chemin);
                let e_apres = crate::empreintes::empreinte_arbre(&apres_arbre, chemin);
                if e_avant != e_apres {
                    let nature = match (e_avant, e_apres) {
                        (None, Some(_)) => NatureChangement::Creation,
                        (Some(_), None) => NatureChangement::Suppression,
                        _ => NatureChangement::Modification,
                    };
                    resultat.push(ChangementChemin {
                        commit: detail.resume,
                        nature,
                    });
                    if filtre.limite.is_some_and(|lim| resultat.len() >= lim) {
                        return Ok(resultat);
                    }
                }
            }
            // `avant` est une borne exclusive : utiliser le numéro terminal garantit qu'il ne
            // sera pas relu, et garde le numéro immédiatement précédent dans la page suivante.
            avant = Some(dernier_numero_page);
            if dernier_numero_page.0 <= 1 {
                break;
            }
        }
        Ok(resultat)
    }

    /// Comme [`Magasin::empreinte_schema_version`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::moteur::{IdEquipement, Instantane, NumeroCommit};
    /// # fn exemple(vue: &Instantane<'_>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let e = vue.empreinte_schema_version(&IdEquipement::nouveau("pe1")?, NumeroCommit(1))?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn empreinte_schema_version(
        &self,
        equipement: &IdEquipement,
        numero: NumeroCommit,
    ) -> Result<Option<EmpreinteSchema>, ErreurStockage> {
        empreinte_schema_version(self, equipement, numero)
    }
}

fn empreinte_schema_version(
    vue: &Instantane<'_>,
    equipement: &IdEquipement,
    numero: NumeroCommit,
) -> Result<Option<EmpreinteSchema>, ErreurStockage> {
    let dernier = vue
        .dernier_commit()?
        .ok_or(ErreurStockage::CommitInconnu { numero })?;
    if numero.0 == 0 || numero.0 > dernier.0 {
        return Err(ErreurStockage::CommitInconnu { numero });
    }
    let table = vue
        .transaction_lecture()
        .open_table(TABLE_VERSIONS)
        .map_err(|e| ErreurStockage::Moteur {
            message: format!("accès table versions pour empreinte de schéma : {e}"),
        })?;
    let plage = table
        .range((equipement.as_str(), 0)..=(equipement.as_str(), numero.0))
        .map_err(|e| ErreurStockage::Corrompu {
            table: "versions".to_owned(),
            cle: equipement.to_string(),
            raison: e.to_string(),
        })?;
    for ligne in plage.rev() {
        let (cle, valeur) = ligne.map_err(|e| ErreurStockage::Corrompu {
            table: "versions".to_owned(),
            cle: equipement.to_string(),
            raison: e.to_string(),
        })?;
        let (_, commit) = cle.value();
        let octets = valeur.value();
        let Some(&marque) = octets.first() else {
            return Err(ErreurStockage::Corrompu {
                table: "versions".to_owned(),
                cle: format!("({equipement}, {commit})"),
                raison: "enregistrement vide".to_owned(),
            });
        };
        match marque {
            0 => {
                let journal = vue
                    .transaction_lecture()
                    .open_table(TABLE_JOURNAL)
                    .map_err(|e| ErreurStockage::Moteur {
                        message: format!("accès table journal : {e}"),
                    })?;
                let entree = journal
                    .get(commit)
                    .map_err(|e| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: commit.to_string(),
                        raison: e.to_string(),
                    })?
                    .ok_or_else(|| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: commit.to_string(),
                        raison: "entrée de journal manquante".to_owned(),
                    })?;
                if let Some(hash) = empreinte_changement_journal(entree.value(), equipement)? {
                    return Ok(Some(hash));
                }
            }
            1 => {
                if octets.len() < 2 {
                    return Err(ErreurStockage::Corrompu {
                        table: "versions".to_owned(),
                        cle: format!("({equipement}, {commit})"),
                        raison: "instantané tronqué".to_owned(),
                    });
                }
                return Ok(Some(empreinte_config(&octets[1..], equipement)?));
            }
            2 => return Ok(None),
            3 => continue,
            _ => {
                return Err(ErreurStockage::Corrompu {
                    table: "versions".to_owned(),
                    cle: format!("({equipement}, {commit})"),
                    raison: format!("marque inconnue {marque}"),
                });
            }
        }
    }
    Ok(None)
}

fn empreinte_config(
    octets: &[u8],
    equipement: &IdEquipement,
) -> Result<EmpreinteSchema, ErreurStockage> {
    let raison = |raison: &str| ErreurStockage::Corrompu {
        table: "versions".to_owned(),
        cle: equipement.to_string(),
        raison: raison.to_owned(),
    };
    valider_enregistrement(octets).map_err(raison)?;
    let corps = octets
        .get(6..octets.len().saturating_sub(4))
        .ok_or_else(|| raison("encadrement de config invalide"))?;
    let mut pos = 8usize;
    let longueur = lire_u32_corps(corps, &mut pos)
        .ok_or_else(|| raison("étiquette d'empreinte tronquée"))? as usize;
    let fin = pos
        .checked_add(longueur)
        .ok_or_else(|| raison("longueur d'étiquette invalide"))?;
    let etiquette = corps
        .get(pos..fin)
        .ok_or_else(|| raison("étiquette d'empreinte tronquée"))?;
    if etiquette != crate::format::ETIQUETTE_EMPREINTE.as_bytes() {
        return Err(raison("étiquette d'empreinte inconnue"));
    }
    let emp = corps
        .get(fin..fin + 32)
        .ok_or_else(|| raison("empreinte de schéma tronquée"))?;
    let mut b = [0u8; 32];
    b.copy_from_slice(emp);
    Ok(EmpreinteSchema::depuis_octets(b))
}

fn empreinte_changement_journal(
    octets: &[u8],
    equipement: &IdEquipement,
) -> Result<Option<EmpreinteSchema>, ErreurStockage> {
    let resume = decoder_resume(octets)?;
    let corps = octets
        .get(6..octets.len().saturating_sub(4))
        .ok_or_else(|| ErreurStockage::Corrompu {
            table: "journal".to_owned(),
            cle: resume.numero.to_string(),
            raison: "encadrement invalide".to_owned(),
        })?;
    let mut pos = 16usize;
    for _ in 0..2 {
        let longueur = lire_u32_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
            table: "journal".to_owned(),
            cle: resume.numero.to_string(),
            raison: "texte d'en-tête tronqué".to_owned(),
        })? as usize;
        pos = pos
            .checked_add(longueur)
            .filter(|p| *p <= corps.len())
            .ok_or_else(|| ErreurStockage::Corrompu {
                table: "journal".to_owned(),
                cle: resume.numero.to_string(),
                raison: "texte d'en-tête tronqué".to_owned(),
            })?;
    }
    pos = pos.checked_add(8).ok_or_else(|| ErreurStockage::Corrompu {
        table: "journal".to_owned(),
        cle: resume.numero.to_string(),
        raison: "en-tête tronqué".to_owned(),
    })?;
    let nb_eq = lire_u32_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
        table: "journal".to_owned(),
        cle: resume.numero.to_string(),
        raison: "liste des équipements tronquée".to_owned(),
    })?;
    for _ in 0..nb_eq {
        sauter_texte(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
            table: "journal".to_owned(),
            cle: resume.numero.to_string(),
            raison: "liste des équipements tronquée".to_owned(),
        })?;
    }
    let nb = lire_u32_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
        table: "journal".to_owned(),
        cle: resume.numero.to_string(),
        raison: "liste des changements tronquée".to_owned(),
    })?;
    for _ in 0..nb {
        let tag = *corps.get(pos).ok_or_else(|| ErreurStockage::Corrompu {
            table: "journal".to_owned(),
            cle: resume.numero.to_string(),
            raison: "changement tronqué".to_owned(),
        })?;
        pos += 1;
        match tag {
            1 => {
                let cible =
                    lire_texte_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: resume.numero.to_string(),
                        raison: "identifiant de config tronqué".to_owned(),
                    })?;
                let longueur =
                    lire_u32_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: resume.numero.to_string(),
                        raison: "bloc de config tronqué".to_owned(),
                    })? as usize;
                let fin = pos
                    .checked_add(longueur)
                    .filter(|p| *p <= corps.len())
                    .ok_or_else(|| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: resume.numero.to_string(),
                        raison: "bloc de config tronqué".to_owned(),
                    })?;
                if cible == equipement.as_str() {
                    let bloc = corps
                        .get(pos..fin)
                        .ok_or_else(|| ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "bloc de config invalide".to_owned(),
                        })?;
                    let mut p = usize::from(bloc.first() == Some(&1));
                    if bloc.first() == Some(&1) {
                        p += 8;
                    }
                    let len =
                        lire_u32_corps(bloc, &mut p).ok_or_else(|| ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "étiquette de config tronquée".to_owned(),
                        })? as usize;
                    let fin_etiquette = p
                        .checked_add(len)
                        .filter(|x| *x <= bloc.len())
                        .ok_or_else(|| ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "étiquette de config tronquée".to_owned(),
                        })?;
                    if bloc.get(p..fin_etiquette)
                        != Some(crate::format::ETIQUETTE_EMPREINTE.as_bytes())
                    {
                        return Err(ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "étiquette d'empreinte inconnue".to_owned(),
                        });
                    }
                    let emp = bloc.get(fin_etiquette..fin_etiquette + 32).ok_or_else(|| {
                        ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "empreinte tronquée".to_owned(),
                        }
                    })?;
                    let mut b = [0u8; 32];
                    b.copy_from_slice(emp);
                    return Ok(Some(EmpreinteSchema::depuis_octets(b)));
                }
                pos = fin;
            }
            2 => {
                let _ =
                    lire_texte_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
                        table: "journal".to_owned(),
                        cle: resume.numero.to_string(),
                        raison: "identifiant de fiche tronqué".to_owned(),
                    })?;
                let present = *corps.get(pos).ok_or_else(|| ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: resume.numero.to_string(),
                    raison: "fiche tronquée".to_owned(),
                })?;
                pos += 1;
                if present == 1 {
                    let len =
                        lire_u32_corps(corps, &mut pos).ok_or_else(|| ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "fiche tronquée".to_owned(),
                        })? as usize;
                    pos = pos
                        .checked_add(len)
                        .filter(|p| *p <= corps.len())
                        .ok_or_else(|| ErreurStockage::Corrompu {
                            table: "journal".to_owned(),
                            cle: resume.numero.to_string(),
                            raison: "fiche tronquée".to_owned(),
                        })?;
                }
            }
            _ => {
                return Err(ErreurStockage::Corrompu {
                    table: "journal".to_owned(),
                    cle: resume.numero.to_string(),
                    raison: format!("type de changement inconnu {tag}"),
                });
            }
        }
    }
    Ok(None)
}

fn valider_enregistrement(octets: &[u8]) -> Result<(), &'static str> {
    if octets.len() < 10 {
        return Err("enregistrement trop court");
    }
    let version = u16::from_le_bytes([octets[0], octets[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err("version de format inconnue");
    }
    let longueur = u32::from_le_bytes([octets[2], octets[3], octets[4], octets[5]]) as usize;
    if longueur.checked_add(10) != Some(octets.len()) {
        return Err("longueur d'enregistrement incohérente");
    }
    let n = octets.len();
    let crc = u32::from_le_bytes([octets[n - 4], octets[n - 3], octets[n - 2], octets[n - 1]]);
    if crate::format::somme_controle(&octets[..n - 4]) != crc {
        return Err("somme de contrôle incorrecte");
    }
    Ok(())
}

fn lire_u32_corps(octets: &[u8], pos: &mut usize) -> Option<u32> {
    let b = octets.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn lire_texte_corps<'a>(octets: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = lire_u32_corps(octets, pos)? as usize;
    let fin = pos.checked_add(len)?;
    let texte = std::str::from_utf8(octets.get(*pos..fin)?).ok()?;
    *pos = fin;
    Some(texte)
}
fn sauter_texte(octets: &[u8], pos: &mut usize) -> Option<()> {
    lire_texte_corps(octets, pos).map(|_| ())
}

// Les types publics de J2 sont `Send + Sync` (contrôle à la compilation).
const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<FiltreTemps>();
    envoyable::<NatureChangement>();
    envoyable::<ChangementChemin>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::moteur::{ChangementEquipement, NouveauCommit, OptionsMagasin};
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::diff::diff;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use redb::ReadableTable;

    const MODULE_YANG: &str = r#"
module t-unit-histo {
  yang-version 1.1; namespace "urn:nos:test:unithisto"; prefix tuh;
  container systeme {
    leaf nom-hote { type string; }
    leaf description { type string; }
  }
}
"#;

    const MODULE_YANG_2: &str = r#"
module t-unit-histo-2 {
  yang-version 1.1; namespace "urn:nos:test:unithisto2"; prefix tuh2;
  container peripherique {
    leaf adresse-ip { type string; }
  }
}
"#;

    const MODULE_YANG_PERF: &str = r#"
module t-unit-perf {
  yang-version 1.1; namespace "urn:nos:test:perf"; prefix tup;
  container reseau {
    list interface {
      key nom;
      ordered-by user;
      leaf nom { type string; }
      leaf description { type string; }
      leaf adresse-ip { type string; }
      leaf mtu { type string; }
      leaf statut { type string; }
    }
  }
}
"#;

    fn test_ctx() -> Arc<ContexteYang> {
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODULE_YANG, FormatSource::Yang)
            .expect("ajout module");
        Arc::new(b.compiler().expect("compilation"))
    }

    fn test_ctx_2() -> Arc<ContexteYang> {
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODULE_YANG_2, FormatSource::Yang)
            .expect("ajout module 2");
        Arc::new(b.compiler().expect("compilation 2"))
    }

    fn test_ctx_perf() -> Arc<ContexteYang> {
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODULE_YANG_PERF, FormatSource::Yang)
            .expect("ajout module perf");
        Arc::new(b.compiler().expect("compilation perf"))
    }

    // exigence: BRIEF-SIG-3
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

        // Commit 3 : commit où seul r2 change (fiche de r2)
        m.valider_commit(NouveauCommit {
            auteur: "charlie".to_owned(),
            message: "c3 r2 seul".to_owned(),
            horodatage: Horodatage(300),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r2.clone(),
                fiche: Some(b"f2".to_vec()),
            }],
        })
        .expect("commit 3");

        // Lecture de r1 à la version 3 où seul r2 a changé : rend toujours la version de r1 à c2
        let l3 = m
            .lire_version(&id_r1, NumeroCommit(3), &ctx)
            .expect("lire v3")
            .expect("arbre");
        assert_eq!(l3, a2);

        // Commit 4 : commit de fiche seule sur r1 (balise 3 dans versions)
        m.valider_commit(NouveauCommit {
            auteur: "david".to_owned(),
            message: "c4 r1 fiche seule".to_owned(),
            horodatage: Horodatage(400),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: Some(b"f1-maj".to_vec()),
            }],
        })
        .expect("commit 4");

        // Lecture de r1 à la version 4 après une fiche seule (balise 3) : config inchangée
        let l4 = m
            .lire_version(&id_r1, NumeroCommit(4), &ctx)
            .expect("lire v4")
            .expect("arbre");
        assert_eq!(l4, a2);

        // Commit 5 : nouvelle modification de config de r1
        let mut a3 = a2.clone();
        a3.definir_texte(
            &CheminDonnees::analyser("/t-unit-histo:systeme/description").expect("ch"),
            "routeur principal",
        )
        .expect("set");
        let d3 = diff(&a2, &a3).expect("diff");

        m.valider_commit(NouveauCommit {
            auteur: "eve".to_owned(),
            message: "c5 r1 config v3".to_owned(),
            horodatage: Horodatage(500),
            changements: vec![ChangementEquipement::Config {
                equipement: id_r1.clone(),
                base: Some(NumeroCommit(2)),
                difference: d3,
            }],
        })
        .expect("commit 5");

        // Vérification de toutes les versions précédentes et courante
        assert_eq!(
            m.lire_version(&id_r1, NumeroCommit(5), &ctx)
                .expect("v5")
                .expect("arbre"),
            a3
        );
        assert_eq!(
            m.lire_version(&id_r1, NumeroCommit(4), &ctx)
                .expect("v4")
                .expect("arbre"),
            a2
        );
        assert_eq!(
            m.lire_version(&id_r1, NumeroCommit(3), &ctx)
                .expect("v3")
                .expect("arbre"),
            a2
        );
        assert_eq!(
            m.lire_version(&id_r1, NumeroCommit(2), &ctx)
                .expect("v2")
                .expect("arbre"),
            a2
        );
        assert_eq!(
            m.lire_version(&id_r1, NumeroCommit(1), &ctx)
                .expect("v1")
                .expect("arbre"),
            a1
        );

        // Commit 6 : retrait de r1
        m.valider_commit(NouveauCommit {
            auteur: "frank".to_owned(),
            message: "c6 retrait r1".to_owned(),
            horodatage: Horodatage(600),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: None,
            }],
        })
        .expect("commit 6");

        assert_eq!(
            m.lire_version(&id_r1, NumeroCommit(6), &ctx).expect("v6"),
            None
        );
    }

    // exigence: BRIEF-SIG-3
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

        let ctx = test_ctx();
        let dc_vide = m
            .detail_commit(NumeroCommit(1), &ctx)
            .expect("dc")
            .expect("some");
        assert_eq!(dc_vide.resume.message, "");

        // Message long de 64 Kio avec caractères accentués UTF-8
        let motif = "Événement Réseau #12345 € — Mise à jour de sécurité et routage.\n";
        let repet = (65536 / motif.len()) + 1;
        let mut msg_long = motif.repeat(repet);
        msg_long.truncate(65536);
        assert_eq!(msg_long.len(), 65536);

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

        let dc_long = m
            .detail_commit(NumeroCommit(2), &ctx)
            .expect("dc long")
            .expect("some");
        assert_eq!(dc_long.resume.message, msg_long);
        assert_eq!(dc_long.resume.message.len(), 65536);
    }

    // exigence: BRIEF-SIG-3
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

    // exigence: BRIEF-SIG-3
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

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_rejeu_schemas_differents_multi_equipements() {
        let ctx1 = test_ctx();
        let ctx2 = test_ctx_2();
        let m = Magasin::en_memoire().expect("magasin");
        let id_r1 = IdEquipement::nouveau("r1").expect("id");
        let id_r2 = IdEquipement::nouveau("r2").expect("id");

        // Commit 1 : r1 initialisé avec le schéma 1
        let mut a1_r1 = ArbreDonnees::nouveau(Arc::clone(&ctx1));
        a1_r1
            .definir_texte(
                &CheminDonnees::analyser("/t-unit-histo:systeme/nom-hote").expect("ch"),
                "r1-c1",
            )
            .expect("set");
        let d1 = diff(&ArbreDonnees::nouveau(Arc::clone(&ctx1)), &a1_r1).expect("diff");

        m.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "c1 r1".to_owned(),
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

        // Commit 2 : modification de r1 (schéma 1) ET modification de r2 (schéma 2)
        let mut a2_r1 = a1_r1.clone();
        a2_r1
            .definir_texte(
                &CheminDonnees::analyser("/t-unit-histo:systeme/nom-hote").expect("ch"),
                "r1-c2",
            )
            .expect("set");
        let d2_r1 = diff(&a1_r1, &a2_r1).expect("diff");

        let mut a1_r2 = ArbreDonnees::nouveau(Arc::clone(&ctx2));
        a1_r2
            .definir_texte(
                &CheminDonnees::analyser("/t-unit-histo-2:peripherique/adresse-ip").expect("ch"),
                "192.168.1.1",
            )
            .expect("set");
        let d2_r2 = diff(&ArbreDonnees::nouveau(Arc::clone(&ctx2)), &a1_r2).expect("diff");

        m.valider_commit(NouveauCommit {
            auteur: "bob".to_owned(),
            message: "c2 r1 et r2 avec schémas différents".to_owned(),
            horodatage: Horodatage(200),
            changements: vec![
                ChangementEquipement::Config {
                    equipement: id_r1.clone(),
                    base: Some(NumeroCommit(1)),
                    difference: d2_r1,
                },
                ChangementEquipement::Fiche {
                    equipement: id_r2.clone(),
                    fiche: Some(b"f2".to_vec()),
                },
                ChangementEquipement::Config {
                    equipement: id_r2.clone(),
                    base: None,
                    difference: d2_r2,
                },
            ],
        })
        .expect("commit 2");

        // Commit 3 : modification suivante de r1 (schéma 1)
        let mut a3_r1 = a2_r1.clone();
        a3_r1
            .definir_texte(
                &CheminDonnees::analyser("/t-unit-histo:systeme/description").expect("ch"),
                "desc-r1-c3",
            )
            .expect("set");
        let d3_r1 = diff(&a2_r1, &a3_r1).expect("diff");

        m.valider_commit(NouveauCommit {
            auteur: "charlie".to_owned(),
            message: "c3 r1".to_owned(),
            horodatage: Horodatage(300),
            changements: vec![ChangementEquipement::Config {
                equipement: id_r1.clone(),
                base: Some(NumeroCommit(2)),
                difference: d3_r1,
            }],
        })
        .expect("commit 3");

        // Relecture de r1 à la version 3 avec UNIQUEMENT le schéma 1 (ctx1).
        // L'ancien code échouait ici avec ErreurStockage::SchemaIncompatible car le commit 2
        // contenait r2 qui nécessitait ctx2. Le nouveau code décode uniquement les changements de r1.
        let relu = m
            .lire_version(&id_r1, NumeroCommit(3), &ctx1)
            .expect("relecture sans SchemaIncompatible")
            .expect("arbre présent");
        assert_eq!(relu, a3_r1);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_journal_filtre_equipement_avec_limite() {
        let m = Magasin::en_memoire().expect("magasin");
        let id_r1 = IdEquipement::nouveau("r1").expect("id");
        let id_r2 = IdEquipement::nouveau("r2").expect("id");

        // Commit 1 : r1
        m.valider_commit(NouveauCommit {
            auteur: "a".to_owned(),
            message: "c1".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        // Commit 2 : r2
        m.valider_commit(NouveauCommit {
            auteur: "b".to_owned(),
            message: "c2".to_owned(),
            horodatage: Horodatage(2),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r2.clone(),
                fiche: Some(b"f2".to_vec()),
            }],
        })
        .expect("c2");

        // Commit 3 : r1
        m.valider_commit(NouveauCommit {
            auteur: "c".to_owned(),
            message: "c3".to_owned(),
            horodatage: Horodatage(3),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: Some(b"f1-2".to_vec()),
            }],
        })
        .expect("c3");

        // Commit 4 : r1
        m.valider_commit(NouveauCommit {
            auteur: "d".to_owned(),
            message: "c4".to_owned(),
            horodatage: Horodatage(4),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r1.clone(),
                fiche: Some(b"f1-3".to_vec()),
            }],
        })
        .expect("c4");

        // Commit 5 : r2
        m.valider_commit(NouveauCommit {
            auteur: "e".to_owned(),
            message: "c5".to_owned(),
            horodatage: Horodatage(5),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id_r2.clone(),
                fiche: Some(b"f2-2".to_vec()),
            }],
        })
        .expect("c5");

        // Journal de r1 avec limite 2 : doit rendre les commits 4 puis 3
        let j_r1 = m
            .journal(&FiltreJournal {
                equipement: Some(id_r1.clone()),
                limite: Some(2),
                ..Default::default()
            })
            .expect("journal r1");
        assert_eq!(j_r1.len(), 2);
        assert_eq!(j_r1[0].numero, NumeroCommit(4));
        assert_eq!(j_r1[1].numero, NumeroCommit(3));

        // Journal de r1 depuis 3 avec limite 1 : doit rendre le commit 4
        let j_r1_depuis = m
            .journal(&FiltreJournal {
                equipement: Some(id_r1),
                depuis: Some(NumeroCommit(3)),
                limite: Some(1),
            })
            .expect("journal r1 depuis");
        assert_eq!(j_r1_depuis.len(), 1);
        assert_eq!(j_r1_depuis[0].numero, NumeroCommit(4));
    }

    // exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
    #[test]
    fn test_corruptions_versions_et_journal() {
        let temp_dir = std::env::temp_dir();
        let unique_name = format!("nos_store_corrupt_{}", std::process::id());
        let chemin = temp_dir.join(unique_name);
        let _ = std::fs::remove_file(&chemin);

        let ctx = test_ctx();
        let id_r1 = IdEquipement::nouveau("r1").expect("id");

        {
            let m = Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("creer");
            let mut a1 = ArbreDonnees::nouveau(Arc::clone(&ctx));
            a1.definir_texte(
                &CheminDonnees::analyser("/t-unit-histo:systeme/nom-hote").expect("ch"),
                "r1-init",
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
            .expect("c1");
        }

        // Test A : Valeur vide dans versions -> Corrompu
        {
            let raw_db = redb::Database::open(&chemin).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                tv.insert(("r1", 2), &[][..]).expect("insert empty");
                let mut tm = write_tx
                    .open_table(crate::moteur::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &2u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("ouvrir");
            let err = m
                .lire_version(&id_r1, NumeroCommit(2), &ctx)
                .expect_err("erreur attendue sur version vide");
            assert!(
                matches!(err, ErreurStockage::Corrompu { ref table, ref raison, .. }
                if table == "versions" && raison.contains("vide"))
            );
        }

        // Test B : Balise inconnue 4 dans versions -> Corrompu
        {
            let raw_db = redb::Database::open(&chemin).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                tv.insert(("r1", 2), &[4u8, 0, 0][..])
                    .expect("insert balise 4");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("ouvrir");
            let err = m
                .lire_version(&id_r1, NumeroCommit(2), &ctx)
                .expect_err("erreur attendue sur balise inconnue");
            assert!(
                matches!(err, ErreurStockage::Corrompu { ref table, ref raison, .. }
                if table == "versions" && raison.contains("balise inconnue 4"))
            );
        }

        // Test C : Ligne versions sans entrée de journal -> Corrompu
        {
            let raw_db = redb::Database::open(&chemin).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                // On insère une ligne pointant vers commit 99 (absent du journal)
                tv.insert(("r1", 99), &[0u8][..])
                    .expect("insert version vers 99");
                let mut tm = write_tx
                    .open_table(crate::moteur::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &99u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("ouvrir");
            let err = m
                .journal(&FiltreJournal {
                    equipement: Some(id_r1.clone()),
                    ..Default::default()
                })
                .expect_err("erreur attendue sur entrée journal manquante");
            assert!(
                matches!(err, ErreurStockage::Corrompu { ref table, ref cle, .. }
                if table == "journal" && cle == "99")
            );
        }

        // Test D : Index décodé incohérent dans detail_commit
        {
            let raw_db = redb::Database::open(&chemin).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tj = write_tx.open_table(TABLE_JOURNAL).expect("open journal");
                // On récupère le commit 1 qui a l'index 1
                let octets_c1 = tj.get(1).expect("get").expect("exists").value().to_vec();
                // On l'insère sous la clé 2
                tj.insert(2, octets_c1.as_slice())
                    .expect("insert c1 at key 2");
                let mut tm = write_tx
                    .open_table(crate::moteur::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &2u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("ouvrir");
            let err = m
                .detail_commit(NumeroCommit(2), &ctx)
                .expect_err("erreur attendue sur index incohérent");
            assert!(
                matches!(err, ErreurStockage::Corrompu { ref table, ref cle, ref raison }
                if table == "journal" && cle == "2" && raison.contains("incohérent"))
            );
        }

        // Test E : Index décodé incohérent dans le rejeu de lire_version
        {
            let raw_db = redb::Database::open(&chemin).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                // On met une balise delta (0) pour commit 2 sur r1
                tv.insert(("r1", 2), &[0u8][..])
                    .expect("insert version delta 2");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Magasin::ouvrir(&chemin, OptionsMagasin::default()).expect("ouvrir");
            let err = m
                .lire_version(&id_r1, NumeroCommit(2), &ctx)
                .expect_err("erreur attendue sur rejeu avec index incohérent");
            assert!(
                matches!(err, ErreurStockage::Corrompu { ref table, ref cle, ref raison }
                if table == "journal" && cle == "2" && raison.contains("incohérent"))
            );
        }

        let _ = std::fs::remove_file(&chemin);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_mesure_lire_version_50000_lignes() {
        let ctx = test_ctx_perf();
        let m = Magasin::en_memoire().expect("magasin");
        let id_r2500 = IdEquipement::nouveau("r-2500").expect("id");
        let id_r12500 = IdEquipement::nouveau("r-12500").expect("id");

        // 1. Configuration de référence de 2 500 interfaces (15 001 nœuds au total)
        // Permet de vérifier rigoureusement l'assertion « < 100 ms » de la spécification
        let mut a_2500 = ArbreDonnees::nouveau(Arc::clone(&ctx));
        for i in 0..2_500 {
            let nom = format!("eth{i}");
            let base = format!("/t-unit-perf:reseau/interface[nom='{nom}']");
            a_2500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/description")).expect("ch"),
                    &format!("Lien gigabit numéro {i}"),
                )
                .expect("set desc");
            a_2500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/adresse-ip")).expect("ch"),
                    "10.0.0.1",
                )
                .expect("set ip");
            a_2500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/mtu")).expect("ch"),
                    "1500",
                )
                .expect("set mtu");
            a_2500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/statut")).expect("ch"),
                    "actif",
                )
                .expect("set statut");
        }
        println!("TAILLE_ARBRE_R2500 = {}", a_2500.taille());

        let d_2500 = diff(&ArbreDonnees::nouveau(Arc::clone(&ctx)), &a_2500).expect("diff");
        m.valider_commit(NouveauCommit {
            auteur: "admin".to_owned(),
            message: "commit 2500 interfaces".to_owned(),
            horodatage: Horodatage(100),
            changements: vec![
                ChangementEquipement::Fiche {
                    equipement: id_r2500.clone(),
                    fiche: Some(b"fiche r2500".to_vec()),
                },
                ChangementEquipement::Config {
                    equipement: id_r2500.clone(),
                    base: None,
                    difference: d_2500,
                },
            ],
        })
        .expect("commit 1 r2500");

        // Mesure sur r-2500 (15 001 nœuds) : assertion active hors debug < 100 ms
        let deb_2500 = std::time::Instant::now();
        let relu_2500 = m
            .lire_version(&id_r2500, NumeroCommit(1), &ctx)
            .expect("lire 1")
            .expect("some arbre");
        let duree_2500 = deb_2500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PUR_2500_INTERFACES_15K_NOEUDS = {:?}",
            duree_2500
        );
        assert_eq!(relu_2500, a_2500);

        if !cfg!(debug_assertions) {
            assert!(
                duree_2500 < std::time::Duration::from_millis(100),
                "relecture 2 500 interfaces (15 001 nœuds) > 100 ms: {duree_2500:?}"
            );
        }

        // 2. Configuration à grande échelle de 12 500 interfaces
        // (12 500 × 4 feuilles définies = 50 000 feuilles de configuration réseau, 75 001 nœuds au total)
        let mut a_12500 = ArbreDonnees::nouveau(Arc::clone(&ctx));
        for i in 0..12_500 {
            let nom = format!("eth{i}");
            let base = format!("/t-unit-perf:reseau/interface[nom='{nom}']");
            a_12500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/description")).expect("ch"),
                    &format!("Lien gigabit numéro {i}"),
                )
                .expect("set desc");
            a_12500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/adresse-ip")).expect("ch"),
                    "10.0.0.1",
                )
                .expect("set ip");
            a_12500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/mtu")).expect("ch"),
                    "1500",
                )
                .expect("set mtu");
            a_12500
                .definir_texte(
                    &CheminDonnees::analyser(&format!("{base}/statut")).expect("ch"),
                    "actif",
                )
                .expect("set statut");
        }
        println!("TAILLE_ARBRE_R12500_A1 = {}", a_12500.taille());

        let d1_12500 = diff(&ArbreDonnees::nouveau(Arc::clone(&ctx)), &a_12500).expect("diff");
        m.valider_commit(NouveauCommit {
            auteur: "admin".to_owned(),
            message: "commit 12500 interfaces / 50000 feuilles".to_owned(),
            horodatage: Horodatage(200),
            changements: vec![
                ChangementEquipement::Fiche {
                    equipement: id_r12500.clone(),
                    fiche: Some(b"fiche grand routeur r12500".to_vec()),
                },
                ChangementEquipement::Config {
                    equipement: id_r12500.clone(),
                    base: None,
                    difference: d1_12500,
                },
            ],
        })
        .expect("commit 2 r12500");

        // Modification incrémentale de 10 interfaces sur r-12500
        let mut a_12500_v2 = a_12500.clone();
        for i in 0..10 {
            let nom = format!("eth{i}");
            a_12500_v2
                .definir_texte(
                    &CheminDonnees::analyser(&format!(
                        "/t-unit-perf:reseau/interface[nom='{nom}']/statut"
                    ))
                    .expect("ch"),
                    "maintenance",
                )
                .expect("set statut mod");
        }
        let d2_12500 = diff(&a_12500, &a_12500_v2).expect("diff");
        m.valider_commit(NouveauCommit {
            auteur: "admin".to_owned(),
            message: "commit modif delta r12500".to_owned(),
            horodatage: Horodatage(300),
            changements: vec![ChangementEquipement::Config {
                equipement: id_r12500.clone(),
                base: Some(NumeroCommit(2)),
                difference: d2_12500,
            }],
        })
        .expect("commit 3 r12500");

        // Mesure instantané pur sur r-12500 (commit 2, 75 001 nœuds)
        let debut1_12500 = std::time::Instant::now();
        let relu1_12500 = m
            .lire_version(&id_r12500, NumeroCommit(2), &ctx)
            .expect("lire_version 2")
            .expect("some arbre");
        let duree1_12500 = debut1_12500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PUR_12500_INTERFACES_75K_NOEUDS = {:?}",
            duree1_12500
        );
        assert_eq!(relu1_12500, a_12500);

        // Mesure instantané + delta sur r-12500 (commit 3)
        let debut2_12500 = std::time::Instant::now();
        let relu2_12500 = m
            .lire_version(&id_r12500, NumeroCommit(3), &ctx)
            .expect("lire_version 3")
            .expect("some arbre");
        let duree2_12500 = debut2_12500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PLUS_DELTA_12500_INTERFACES_75K_NOEUDS = {:?}",
            duree2_12500
        );
        assert_eq!(relu2_12500, a_12500_v2);

        // Exigence de la spec WP117 (partie LIBRE) : 50 000 lignes relues en moins de 100 ms.
        // Mesuré à environ 390 ms (reconstruction de l arbre dans nos-data) : ce contrôle reste
        // rouge en profil release tant que WP034 (performance du décodage) n est pas fait.
        if !cfg!(debug_assertions) {
            assert!(
                duree1_12500 < std::time::Duration::from_millis(100),
                "relecture instantané pur 12 500 interfaces > 100 ms: {duree1_12500:?}"
            );
            assert!(
                duree2_12500 < std::time::Duration::from_millis(100),
                "relecture avec delta 12 500 interfaces > 100 ms: {duree2_12500:?}"
            );
        }
    }

    #[test]
    fn lecture_entiers_de_la_suite_historique_est_bornee() {
        let mut position = 0;
        assert_eq!(lire_u32_corps(&[7, 0, 0, 0], &mut position), Some(7));
        assert_eq!(position, 4);
        assert_eq!(lire_u32_corps(&[1], &mut position), None);
    }

    #[test]
    fn detail_et_journal_lisent_un_commit_avec_annexe() {
        let magasin = Magasin::en_memoire().expect("magasin");
        let numero = magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: "annexe".to_owned(),
                horodatage: Horodatage(1),
                changements: vec![ChangementEquipement::Annexe {
                    cle: "service/a".to_owned(),
                    octets: Some(vec![4]),
                }],
            })
            .expect("commit annexe");
        let schemas = test_ctx();
        let detail = magasin
            .detail_commit(numero, &schemas)
            .expect("détail")
            .expect("commit présent");
        assert!(detail.changements.is_empty());
        assert_eq!(
            magasin
                .journal(&FiltreJournal::default())
                .expect("journal")
                .len(),
            1
        );
    }
}
