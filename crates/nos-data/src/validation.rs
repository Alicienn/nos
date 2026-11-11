//! Validation minimale de J1 (contrat de WP102).
//!
//! Contrôles de J1 : feuilles obligatoires (RFC 7950 §7.6.5), choix obligatoires (§7.9.4, §15.6) et
//! nœuds `config false` interdits en portée `Config`. Les types, clés, cas multiples et
//! conteneurs vides sont déjà garantis par l'arbre lui-même (I1 à I4).
//!
//! # Règle de l'ancêtre (RFC 7950 §7.6.5, §7.9.4)
//!
//! Pour une feuille `mandatory true` (ou un choix `mandatory true`), l'**ancêtre de référence** est
//! le plus proche ancêtre de schéma qui est un `case`, une `list` ou un conteneur avec `presence`
//! (les conteneurs sans `presence` sont ignorés). Sans ancêtre de référence : la feuille doit exister
//! toujours. Si c'est un `case` : elle doit exister dès qu'un nœud de ce cas existe. Sinon : elle doit
//! exister dès que l'ancêtre existe dans l'arbre. Le `chemin` de l'erreur est celui du nœud sous
//! lequel la feuille (ou le choix) devrait se trouver, en traversant les conteneurs sans `presence`
//! (chemin vide pour un nœud de premier niveau).
//!
//! # Limites de J1
//!
//! Les nœuds pour lesquels `NoeudSchema::a_condition_when()` est vrai, et leurs descendants, ne sont
//! **pas** contrôlés (J2, WP211) ; ce comportement n'est pas figé par un test. `must`, `leafref`,
//! `unique`, `min-elements` et `max-elements` sont hors J1 : ils sont traités par la validation
//! complète de J2 ([`valider_complet`], contrat de WP201, plus bas dans ce fichier).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::contexte::ContexteYang;
use nos_yang::erreurs::ErreurYang;
use nos_yang::schema::{GenreNoeud, NoeudSchema};

use crate::arbre::{ArbreDonnees, VueNoeud};
use crate::chemin::{CheminDonnees, Etape, Predicat};
use crate::defauts::{cas_a_noeud_present, est_sous_condition_when};
use crate::diff::Difference;
use crate::erreurs::{ErreurDonnees, ErreurValidation, GenreValidation, RapportValidation};
use crate::xpath::{ContexteXPath, Expression, LimitesXPath, Prefixes};

/// Quelle part des données est validée.
///
/// ```
/// use nos_data::validation::Portee;
///
/// assert_eq!(Portee::default(), Portee::Config);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Portee {
    /// Configuration seulement (`config true`) : un nœud `config false` est une erreur
    /// (`NoeudNonConfig`) et les feuilles obligatoires `config false` ne sont pas contrôlées.
    #[default]
    Config,
    /// Configuration et état : les nœuds `config false` sont permis et leurs obligations contrôlées.
    Tout,
}

/// Options de [`valider`].
///
/// ```
/// use nos_data::validation::{OptionsValidation, Portee};
///
/// let o = OptionsValidation { portee: Portee::Tout };
/// assert_eq!(o.portee, Portee::Tout);
/// assert_eq!(OptionsValidation::default().portee, Portee::Config);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OptionsValidation {
    /// Portée du contrôle.
    pub portee: Portee,
}

/// Vérifie les nœuds `config false` dans l'arbre pour la portée `Config`.
///
/// Conforme à la règle : une erreur par nœud `config false` le plus haut, ses descendants ne sont
/// pas signalés.
fn valider_non_config(vue: VueNoeud<'_>, erreurs: &mut Vec<ErreurValidation>) {
    if !vue.schema().est_config() {
        erreurs.push(ErreurValidation {
            chemin: vue.chemin(),
            genre: GenreValidation::NoeudNonConfig,
            message: format!(
                "le nœud '{}' est config false et interdit en portée Config",
                vue.nom()
            ),
        });
        return;
    }
    for enfant in vue.enfants() {
        valider_non_config(enfant, erreurs);
    }
}

/// Vérifie les feuilles et choix obligatoires sous un domaine d'ancêtre de référence.
fn verifier_obligations_noeud(
    arbre: &ArbreDonnees,
    noeud_schema: NoeudSchema<'_>,
    contexte_chemin: &CheminDonnees,
    chemin_parent_donnees: &CheminDonnees,
    dans_cas: Option<NoeudSchema<'_>>,
    validation_when: (Portee, Option<&HashMap<CheminDonnees, bool>>),
    erreurs: &mut Vec<ErreurValidation>,
) {
    let (portee, statuts_when) = validation_when;
    if est_sous_condition_when(noeud_schema) {
        let chemin_noeud = chemin_parent_donnees.joindre(Etape::simple(
            Some(noeud_schema.module()),
            noeud_schema.nom(),
        ));
        let actif = statuts_when.and_then(|statuts| {
            statuts
                .get(&chemin_noeud)
                .or_else(|| statuts.get(contexte_chemin))
                .copied()
        });
        if actif != Some(true) {
            return;
        }
    }
    if portee == Portee::Config && !noeud_schema.est_config() {
        return;
    }

    match noeud_schema.genre() {
        GenreNoeud::Feuille => {
            if noeud_schema.obligatoire() {
                let actif = match dans_cas {
                    Some(cas) => cas_a_noeud_present(arbre, cas, contexte_chemin),
                    None => true,
                };
                if actif {
                    let chemin_feuille = chemin_parent_donnees.joindre(Etape::simple(
                        Some(noeud_schema.module()),
                        noeud_schema.nom(),
                    ));
                    if arbre.obtenir(&chemin_feuille).is_none() {
                        erreurs.push(ErreurValidation {
                            chemin: chemin_parent_donnees.clone(),
                            genre: GenreValidation::ObligatoireManquant {
                                nom: noeud_schema.nom().to_owned(),
                            },
                            message: format!(
                                "feuille obligatoire '{}' manquante sous {}",
                                noeud_schema.nom(),
                                chemin_parent_donnees
                            ),
                        });
                    }
                }
            }
        }
        GenreNoeud::Choix => {
            if noeud_schema.obligatoire() {
                let actif = match dans_cas {
                    Some(cas) => cas_a_noeud_present(arbre, cas, contexte_chemin),
                    None => true,
                };
                if actif {
                    let cas_present = noeud_schema
                        .enfants()
                        .iter()
                        .any(|&cas| cas_a_noeud_present(arbre, cas, contexte_chemin));
                    if !cas_present {
                        erreurs.push(ErreurValidation {
                            chemin: chemin_parent_donnees.clone(),
                            genre: GenreValidation::ChoixObligatoireManquant {
                                nom: noeud_schema.nom().to_owned(),
                            },
                            message: format!(
                                "choix obligatoire '{}' sans cas sous {}",
                                noeud_schema.nom(),
                                chemin_parent_donnees
                            ),
                        });
                    }
                }
            }
            for cas in noeud_schema.enfants() {
                verifier_obligations_noeud(
                    arbre,
                    cas,
                    contexte_chemin,
                    chemin_parent_donnees,
                    Some(cas),
                    validation_when,
                    erreurs,
                );
            }
        }
        GenreNoeud::Cas => {
            for enfant in noeud_schema.enfants() {
                verifier_obligations_noeud(
                    arbre,
                    enfant,
                    contexte_chemin,
                    chemin_parent_donnees,
                    dans_cas,
                    validation_when,
                    erreurs,
                );
            }
        }
        GenreNoeud::Conteneur { presence: false } => {
            let chemin_np = chemin_parent_donnees.joindre(Etape::simple(
                Some(noeud_schema.module()),
                noeud_schema.nom(),
            ));
            for enfant in noeud_schema.enfants() {
                verifier_obligations_noeud(
                    arbre,
                    enfant,
                    contexte_chemin,
                    &chemin_np,
                    dans_cas,
                    validation_when,
                    erreurs,
                );
            }
        }
        GenreNoeud::Conteneur { presence: true } => {
            let chemin_p = chemin_parent_donnees.joindre(Etape::simple(
                Some(noeud_schema.module()),
                noeud_schema.nom(),
            ));
            if arbre.obtenir(&chemin_p).is_some() {
                for enfant in noeud_schema.enfants() {
                    verifier_obligations_noeud(
                        arbre,
                        enfant,
                        &chemin_p,
                        &chemin_p,
                        None,
                        validation_when,
                        erreurs,
                    );
                }
            }
        }
        GenreNoeud::Liste => {
            let vues_enfants = if chemin_parent_donnees.est_racine() {
                arbre.racines()
            } else {
                match arbre.obtenir(chemin_parent_donnees) {
                    Some(v) => v.enfants(),
                    None => Vec::new(),
                }
            };
            for vue in vues_enfants {
                if vue.schema().id() == noeud_schema.id() {
                    let chemin_entree = vue.chemin();
                    for enfant in noeud_schema.enfants() {
                        verifier_obligations_noeud(
                            arbre,
                            enfant,
                            &chemin_entree,
                            &chemin_entree,
                            None,
                            validation_when,
                            erreurs,
                        );
                    }
                }
            }
        }
        _ => {}
    }
}

/// Valide `arbre`.
///
/// Rend `Ok(())` ou un rapport **complet** (toutes les erreurs), trié et sans doublon (ordre de
/// `ErreurValidation`). Genres produits : `ObligatoireManquant`, `ChoixObligatoireManquant`,
/// `NoeudNonConfig` (portée `Config` : une erreur par nœud `config false` le plus haut ; ses
/// descendants ne sont pas signalés). Les nœuds marqués « défaut » comptent comme présents.
/// Complexité O(taille de l'arbre + nombre de nœuds de schéma concernés).
///
/// ```no_run
/// use nos_data::validation::{valider, OptionsValidation};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
/// match valider(a, &OptionsValidation::default()) {
///     Ok(()) => println!("valide"),
///     Err(rapport) => println!("{} erreur(s)", rapport.erreurs.len()),
/// }
/// # }
/// ```
pub fn valider(arbre: &ArbreDonnees, options: &OptionsValidation) -> Result<(), RapportValidation> {
    let mut erreurs = Vec::new();

    // 1. Contrôle des nœuds non-config en portée Config
    if options.portee == Portee::Config {
        for racine in arbre.racines() {
            valider_non_config(racine, &mut erreurs);
        }
    }

    // 2. Contrôle des feuilles et choix obligatoires
    let racine_chemin = CheminDonnees::racine();
    let ctx = arbre.schema();
    for racine_schema in ctx.racines() {
        // Obtenir le nœud racine le plus haut dans le schéma (y compris Choice/Conteneur)
        let mut plus_haut = racine_schema;
        while let Some(parent) = plus_haut.parent() {
            plus_haut = parent;
        }
        verifier_obligations_noeud(
            arbre,
            plus_haut,
            &racine_chemin,
            &racine_chemin,
            None,
            (options.portee, None),
            &mut erreurs,
        );
    }

    if erreurs.is_empty() {
        Ok(())
    } else {
        erreurs.sort();
        erreurs.dedup();
        Err(RapportValidation { erreurs })
    }
}

/// Résout pas à pas un chemin dans le contexte cible pour identifier le nœud de schéma ou l'erreur.
fn trouver_noeud_dans_schema<'c>(
    cible: &'c ContexteYang,
    chemin: &CheminDonnees,
) -> Result<NoeudSchema<'c>, GenreValidation> {
    let etapes = chemin.etapes();
    if etapes.is_empty() {
        return Err(GenreValidation::NoeudInconnu);
    }

    let mut parent: Option<NoeudSchema<'c>> = None;
    for etape in etapes {
        let module_opt = etape.module.as_deref();
        let noeud_courant = match parent {
            Some(p) => p.enfant(module_opt, &etape.nom),
            None => {
                let module = module_opt.ok_or(GenreValidation::NoeudInconnu)?;
                cible
                    .racines()
                    .into_iter()
                    .find(|r| r.module() == module && r.nom() == etape.nom)
            }
        };

        let noeud = noeud_courant.ok_or(GenreValidation::NoeudInconnu)?;
        if !noeud.genre().est_noeud_de_donnees() {
            return Err(GenreValidation::NoeudInconnu);
        }
        parent = Some(noeud);
    }

    match parent {
        Some(n) => Ok(n),
        None => Err(GenreValidation::NoeudInconnu),
    }
}

/// Convertit une erreur d'opération [`ErreurDonnees`] en [`ErreurValidation`] sans classer aveuglément en NoeudInconnu.
fn erreur_donnees_vers_erreur_validation(
    e: ErreurDonnees,
    chemin_noeud: &CheminDonnees,
    valeur_opt: Option<&str>,
) -> ErreurValidation {
    match e {
        ErreurDonnees::ValeurInvalide {
            chemin,
            valeur,
            raison,
            ..
        } => ErreurValidation {
            chemin,
            genre: GenreValidation::ValeurInvalide {
                valeur,
                raison: raison.clone(),
            },
            message: format!("valeur invalide pour {chemin_noeud} : {raison}"),
        },
        ErreurDonnees::CheminInconnu { chemin } => ErreurValidation {
            chemin,
            genre: GenreValidation::NoeudInconnu,
            message: format!("le nœud '{chemin_noeud}' n'existe pas dans le nouveau schéma"),
        },
        ErreurDonnees::ClesManquantes { chemin, cles } => {
            let premiere_cle = cles.first().cloned().unwrap_or_default();
            let cles_str = cles.join(", ");
            ErreurValidation {
                chemin,
                genre: GenreValidation::CleManquante { nom: premiere_cle },
                message: format!("clé(s) manquante(s) [{cles_str}] pour {chemin_noeud}"),
            }
        }
        ErreurDonnees::NoeudNonConfig { chemin } => ErreurValidation {
            chemin,
            genre: GenreValidation::NoeudNonConfig,
            message: format!("le nœud '{chemin_noeud}' est non-config"),
        },
        autre => {
            let ch = autre
                .chemin()
                .cloned()
                .unwrap_or_else(|| chemin_noeud.clone());
            let msg = autre.to_string();
            let genre = GenreValidation::ValeurInvalide {
                valeur: valeur_opt.unwrap_or_default().to_owned(),
                raison: msg.clone(),
            };
            ErreurValidation {
                chemin: ch,
                genre,
                message: format!("erreur lors de la reconstruction de {chemin_noeud} : {msg}"),
            }
        }
    }
}

/// Reconstruit `arbre` dans le schéma `cible` (modèles mis à jour) et le valide en portée `Config`.
///
/// Chaque nœud est retrouvé par son chemin (module, nom, clés) dans `cible` ; chaque valeur est relue
/// avec le type du nouveau schéma à partir de sa forme canonique. Erreurs signalées (toutes, pas
/// seulement la première) : `NoeudInconnu` (nœud absent du nouveau schéma, ou devenu non-donnée ;
/// ses descendants ne sont pas signalés), `ValeurInvalide { valeur, raison }` (valeur refusée par le
/// nouveau type), `CleManquante { nom }` (clé ajoutée à une liste ; `chemin` de l'entrée),
/// `NoeudNonConfig` (nœud devenu `config false`), puis, si la reconstruction est sans erreur, les
/// contrôles de [`valider`] en portée `Config`. Les nœuds marqués « défaut » sont **ignorés** (un
/// défaut de l'ancien modèle n'a pas de sens dans le nouveau). Le rapport est trié et sans doublon ;
/// les chemins sont ceux de l'arbre d'origine (ou, pour les contrôles de `valider`, du nouvel arbre).
///
/// Si `cible` a la même empreinte que le schéma de `arbre`, le résultat est égal à `arbre` privé de
/// ses nœuds marqués.
///
/// ```no_run
/// use nos_data::validation::revalider_dans;
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees, cible: &std::sync::Arc<nos_yang::contexte::ContexteYang>) {
/// match revalider_dans(a, cible) {
///     Ok(nouveau) => println!("{} nœuds", nouveau.taille()),
///     Err(rapport) => println!("{rapport}"),
/// }
/// # }
/// ```
pub fn revalider_dans(
    arbre: &ArbreDonnees,
    cible: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, RapportValidation> {
    // Si l'empreinte est identique, retirer les marques « défaut » et valider en portée Config
    if arbre.empreinte_schema() == cible.empreinte() {
        let mut copie = arbre.clone();
        let chemins_marques: Vec<CheminDonnees> = arbre
            .parcourir()
            .filter_map(|(c, v)| if v.est_defaut() { Some(c) } else { None })
            .collect();
        for c in chemins_marques.into_iter().rev() {
            let _ = copie.supprimer(&c);
        }
        valider(
            &copie,
            &OptionsValidation {
                portee: Portee::Config,
            },
        )?;
        return Ok(copie);
    }

    let mut erreurs = Vec::new();
    let mut chemins_inconnus: HashSet<CheminDonnees> = HashSet::new();
    let mut chemins_non_config: HashSet<CheminDonnees> = HashSet::new();

    // 1. Première passe : vérifier la reconstruction de chaque nœud explicite
    for (chemin, vue) in arbre.parcourir() {
        if vue.est_defaut() {
            continue;
        }

        // Vérifier si un ancêtre est inconnu ou non-config
        let mut est_descendant_inconnu = false;
        let mut est_descendant_non_config = false;
        let mut parent_opt = chemin.parent();
        while let Some(p) = parent_opt {
            if chemins_inconnus.contains(&p) {
                est_descendant_inconnu = true;
                break;
            }
            if chemins_non_config.contains(&p) {
                est_descendant_non_config = true;
                break;
            }
            parent_opt = p.parent();
        }

        if est_descendant_inconnu || est_descendant_non_config {
            continue;
        }

        // Trouver le nœud dans le schéma cible
        let noeud_cible = match trouver_noeud_dans_schema(cible, &chemin) {
            Ok(n) => n,
            Err(_) => {
                erreurs.push(ErreurValidation {
                    chemin: chemin.clone(),
                    genre: GenreValidation::NoeudInconnu,
                    message: format!("le nœud '{chemin}' n'existe pas dans le nouveau schéma"),
                });
                chemins_inconnus.insert(chemin.clone());
                continue;
            }
        };

        // Contrôle de la portée Config
        if !noeud_cible.est_config() {
            erreurs.push(ErreurValidation {
                chemin: chemin.clone(),
                genre: GenreValidation::NoeudNonConfig,
                message: format!(
                    "le nœud '{chemin}' est devenu config false et est interdit en portée Config"
                ),
            });
            chemins_non_config.insert(chemin.clone());
            continue;
        }

        // Vérification des clés si c'est une entrée de liste
        if vue.schema().genre() == GenreNoeud::Liste {
            let cles_attendues = noeud_cible.cles();
            let cles_vides = Vec::new();
            let cles_presentes = match chemin.derniere_etape() {
                Some(Etape {
                    predicat: Predicat::Cles(couples),
                    ..
                }) => couples,
                _ => &cles_vides,
            };
            for cle_cible in &cles_attendues {
                if !cles_presentes.iter().any(|(nom, _)| nom == cle_cible.nom()) {
                    erreurs.push(ErreurValidation {
                        chemin: chemin.clone(),
                        genre: GenreValidation::CleManquante {
                            nom: cle_cible.nom().to_owned(),
                        },
                        message: format!(
                            "la clé '{}' est manquante pour l'entrée {}",
                            cle_cible.nom(),
                            chemin
                        ),
                    });
                }
            }
        }

        // Vérification de la valeur si c'est une feuille ou une liste de feuilles
        if let Some(valeur) = vue.valeur() {
            let txt = valeur.canonique();
            if let Err(err_yang) = noeud_cible.canoniser(&txt) {
                let raison = match err_yang {
                    ErreurYang::ValeurInvalide { raison, .. } => raison,
                    autre => autre.to_string(),
                };
                erreurs.push(ErreurValidation {
                    chemin: chemin.clone(),
                    genre: GenreValidation::ValeurInvalide {
                        valeur: txt.clone(),
                        raison: raison.clone(),
                    },
                    message: format!("la valeur '{txt}' n'est pas valide pour {chemin} : {raison}"),
                });
            }
        }
    }

    // Si des erreurs de reconstruction existent, on les renvoie immédiatement sans valider
    if !erreurs.is_empty() {
        erreurs.sort();
        erreurs.dedup();
        return Err(RapportValidation { erreurs });
    }

    // 2. Deuxième passe : reconstruire l'arbre dans le schéma cible en collectant toutes les erreurs
    let mut nouveau = ArbreDonnees::nouveau(Arc::clone(cible));
    let mut erreurs_reconstruction = Vec::new();

    for (chemin, vue) in arbre.parcourir() {
        if vue.est_defaut() {
            continue;
        }
        match vue.schema().genre() {
            GenreNoeud::Feuille => {
                let txt = vue.valeur().map(|v| v.canonique()).unwrap_or_default();
                if let Err(e) = nouveau.definir_texte(&chemin, &txt) {
                    erreurs_reconstruction.push(erreur_donnees_vers_erreur_validation(
                        e,
                        &chemin,
                        Some(&txt),
                    ));
                }
            }
            GenreNoeud::ListeFeuilles
            | GenreNoeud::Conteneur { presence: true }
            | GenreNoeud::Liste => {
                if let Err(e) = nouveau.creer(&chemin) {
                    let val_txt = match vue.schema().genre() {
                        GenreNoeud::ListeFeuilles => vue.valeur().map(|v| v.canonique()),
                        _ => None,
                    };
                    erreurs_reconstruction.push(erreur_donnees_vers_erreur_validation(
                        e,
                        &chemin,
                        val_txt.as_deref(),
                    ));
                }
            }
            _ => {}
        }
    }

    if !erreurs_reconstruction.is_empty() {
        erreurs_reconstruction.sort();
        erreurs_reconstruction.dedup();
        return Err(RapportValidation {
            erreurs: erreurs_reconstruction,
        });
    }

    // 3. Valider le nouvel arbre en portée Config
    match valider(
        &nouveau,
        &OptionsValidation {
            portee: Portee::Config,
        },
    ) {
        Ok(()) => Ok(nouveau),
        Err(rapport) => Err(rapport),
    }
}

// ---------------------------------------------------------------------------------------------
// J2 (contrat de WP201) : validation complète. Corps à écrire par WP211.
// ---------------------------------------------------------------------------------------------

/// Options de [`valider_complet`], [`valider_modifications`] et [`appliquer_suppressions`].
///
/// `limites` s'applique **par expression** (voir [`LimitesXPath`]).
///
/// [`OptionsValidation`] (J1) ne change pas : elle n'a pas de champ de plus.
///
/// ```
/// use nos_data::validation::{OptionsValidationComplete, Portee};
///
/// let o = OptionsValidationComplete::default();
/// assert_eq!(o.portee, Portee::Config);
/// assert!(o.suppressions_automatiques);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionsValidationComplete {
    /// Portée du contrôle (comme `OptionsValidation::portee`). En `Config`, les nœuds `config false`
    /// sont signalés (`NoeudNonConfig`) et aucun `must`, `when`, `leafref`, `unique` ni
    /// `min/max-elements` n'est contrôlé sur eux ; en `Tout`, ils sont contrôlés comme les autres.
    pub portee: Portee,
    /// Limites passées à l'évaluateur XPath pour chaque expression du modèle. Un dépassement donne
    /// une erreur `ExpressionInvalide` sur le nœud concerné, jamais une panique.
    pub limites: LimitesXPath,
    /// Si vrai, [`appliquer_suppressions`] retire les nœuds sous un `when` faux (RFC 7950 §8.2) ; si
    /// faux, elle ne retire rien et rend `Ok(vec![])`. N'a aucun effet sur [`valider_complet`] ni
    /// sur [`valider_modifications`] : un nœud présent sous un `when` faux y est toujours une erreur
    /// `WhenFaux`.
    pub suppressions_automatiques: bool,
}

impl Default for OptionsValidationComplete {
    /// `portee: Config`, limites par défaut, `suppressions_automatiques: true`.
    ///
    /// ```
    /// use nos_data::validation::OptionsValidationComplete;
    ///
    /// assert!(OptionsValidationComplete::default().suppressions_automatiques);
    /// ```
    fn default() -> OptionsValidationComplete {
        OptionsValidationComplete {
            portee: Portee::Config,
            limites: LimitesXPath::default(),
            suppressions_automatiques: true,
        }
    }
}

fn terminer_validation(mut erreurs: Vec<ErreurValidation>) -> Result<(), RapportValidation> {
    erreurs.sort();
    erreurs.dedup();
    if erreurs.is_empty() {
        Ok(())
    } else {
        Err(RapportValidation { erreurs })
    }
}

/// Vrai quand le modèle ne porte aucun contrôle dont la validité peut changer avec les données.
/// Dans ce cas, un arbre précédemment valide reste valide après une différence : l'arbre garantit
/// déjà les types, les clés, les genres et les choix exclusifs à chaque écriture.
fn schema_sans_controles_donnees(noeud: NoeudSchema<'_>) -> bool {
    !noeud.obligatoire()
        && noeud.est_config()
        && noeud.contraintes_must().is_empty()
        && noeud.conditions_when().is_empty()
        && noeud.clauses_unique().is_empty()
        && noeud.min_elements() == 0
        && noeud.max_elements().is_none()
        && !matches!(noeud.genre(), GenreNoeud::Feuille if noeud.type_feuille().is_some_and(|t| t.chemin_leafref().is_some()))
        && noeud
            .enfants()
            .into_iter()
            .all(schema_sans_controles_donnees)
}

fn erreur_expression(chemin: CheminDonnees, raison: String) -> ErreurValidation {
    ErreurValidation {
        chemin,
        genre: GenreValidation::ExpressionInvalide {
            raison: raison.clone(),
        },
        message: format!("expression du modèle invalide : {raison}"),
    }
}

fn compiler_expression(
    contrainte: &nos_yang::schema::ContrainteXPath,
) -> Result<Expression, String> {
    let mut p = Prefixes::nouveau().avec_module_courant(&contrainte.module_definition);
    for (prefixe, module) in &contrainte.prefixes {
        p = p.avec(prefixe, module);
    }
    Expression::analyser(&contrainte.texte, &p).map_err(|e| e.to_string())
}

fn evaluer_expression(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    contrainte: &nos_yang::schema::ContrainteXPath,
    options: &OptionsValidationComplete,
) -> Result<bool, String> {
    let expression = compiler_expression(contrainte)?;
    expression
        .evaluer_booleen(&ContexteXPath::nouveau(arbre, chemin).avec_limites(options.limites))
        .map_err(|e| e.to_string())
}

fn evaluer_whens(
    arbre: &ArbreDonnees,
    options: &OptionsValidationComplete,
    erreurs: &mut Vec<ErreurValidation>,
) -> HashMap<CheminDonnees, bool> {
    let mut restants = Vec::new();
    for (chemin, vue) in arbre.parcourir() {
        if (options.portee == Portee::Tout || vue.schema().est_config())
            && !vue.schema().conditions_when().is_empty()
        {
            restants.push((chemin, vue.schema()));
        }
    }
    let mut resultats = HashMap::new();
    let mut lectures = vec![vec![false; restants.len()]; restants.len()];
    for (i, (_, schema)) in restants.iter().enumerate() {
        let conditions = schema.conditions_when();
        for (j, (_, cible)) in restants.iter().enumerate() {
            if i != j
                && conditions.iter().any(|condition| {
                    condition
                        .contrainte
                        .texte
                        .contains(&format!("local-name()='{}'", cible.nom()))
                })
            {
                lectures[i][j] = true;
            }
        }
    }
    for k in 0..restants.len() {
        for i in 0..restants.len() {
            for j in 0..restants.len() {
                lectures[i][j] |= lectures[i][k] && lectures[k][j];
            }
        }
    }
    let cycliques: HashSet<_> = (0..restants.len())
        .filter(|&i| (0..restants.len()).any(|j| i != j && lectures[i][j] && lectures[j][i]))
        .map(|i| restants[i].0.clone())
        .collect();
    for chemin in &cycliques {
        erreurs.push(erreur_expression(
            chemin.clone(),
            "dépendance circulaire entre expressions when".to_owned(),
        ));
        resultats.insert(chemin.clone(), true);
    }
    restants.retain(|(chemin, _)| !cycliques.contains(chemin));
    let mut masques = Vec::new();
    let mut tentatives = 0usize;
    while !restants.is_empty() && tentatives <= restants.len().saturating_add(1) {
        tentatives += 1;
        let avant = restants.len();
        let mut suivants = Vec::new();
        for (chemin, schema) in restants {
            let mut statut = true;
            let mut en_attente = false;
            for when in schema.conditions_when() {
                let contexte = if when.contexte_parent {
                    chemin.parent().unwrap_or_else(CheminDonnees::racine)
                } else {
                    chemin.clone()
                };
                let mut ctx = ContexteXPath::nouveau(arbre, &contexte)
                    .avec_limites(options.limites)
                    .avec_noeuds_masques(masques.clone());
                if !when.contexte_parent {
                    ctx = ctx.avec_noeuds_factices(vec![chemin.clone()]);
                }
                if when.contexte_parent {
                    let ajoutes: Vec<_> = when
                        .noeuds_ajoutes
                        .iter()
                        .filter_map(|p| schema_instance_depuis_schema(arbre, p, &chemin))
                        .collect();
                    ctx = ctx.avec_noeuds_masques(ajoutes);
                }
                let eval = compiler_expression(&when.contrainte)
                    .and_then(|e| e.evaluer_booleen(&ctx).map_err(|e| e.to_string()));
                match eval {
                    Ok(v) => statut &= v,
                    Err(e) if masques.is_empty() => {
                        erreurs.push(erreur_expression(chemin.clone(), e));
                        statut = true;
                    }
                    Err(_) => en_attente = true,
                }
            }
            if en_attente {
                suivants.push((chemin, schema));
            } else {
                resultats.insert(chemin.clone(), statut);
                if !statut {
                    masques.push(chemin);
                }
            }
        }
        if suivants.len() == avant {
            for (chemin, _) in suivants.drain(..) {
                erreurs.push(erreur_expression(
                    chemin.clone(),
                    "dépendance circulaire entre expressions when".to_owned(),
                ));
                resultats.insert(chemin, true);
            }
        }
        restants = suivants;
    }
    resultats
}

fn schema_instance_depuis_schema(
    arbre: &ArbreDonnees,
    chemin_schema: &str,
    proche: &CheminDonnees,
) -> Option<CheminDonnees> {
    // Les énoncés when de choice/case nomment généralement un enfant direct du parent de données.
    let nom = chemin_schema.rsplit('/').next()?.split(':').next_back()?;
    let parent = arbre.obtenir(proche)?;
    parent
        .enfants()
        .into_iter()
        .find(|v| v.nom() == nom)
        .map(|v| v.chemin())
}

fn verifier_leafref(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    vue: VueNoeud<'_>,
    options: &OptionsValidationComplete,
    erreurs: &mut Vec<ErreurValidation>,
) {
    let Some(valeur) = vue.valeur() else {
        return;
    };
    let Some(ty) = vue.schema().type_feuille() else {
        return;
    };
    if ty.genre() != nos_yang::schema::GenreType::Leafref || !ty.exige_instance() {
        return;
    }
    let Some(texte) = ty.chemin_leafref() else {
        erreurs.push(erreur_expression(
            chemin.clone(),
            "path leafref absent du schéma compilé".to_owned(),
        ));
        return;
    };
    let (module, prefixes) = ty
        .contexte_leafref()
        .unwrap_or_else(|| (vue.schema().module().to_owned(), Vec::new()));
    let mut p = Prefixes::nouveau().avec_module_courant(&module);
    for (prefixe, cible) in prefixes {
        p = p.avec(&prefixe, &cible);
    }
    let resultat = Expression::analyser(&texte, &p).and_then(|e| {
        e.evaluer_noeuds(&ContexteXPath::nouveau(arbre, chemin).avec_limites(options.limites))
    });
    match resultat {
        Ok(cibles) => {
            let canonique = valeur.canonique();
            let trouve = cibles.iter().any(|c| {
                arbre
                    .obtenir(c)
                    .and_then(|v| v.valeur())
                    .is_some_and(|v| v.canonique() == canonique)
            });
            if !trouve {
                erreurs.push(ErreurValidation {
                    chemin: chemin.clone(),
                    genre: GenreValidation::InstanceRequise {
                        valeur: canonique.clone(),
                    },
                    message: format!(
                        "la valeur leafref '{canonique}' de {chemin} ne désigne aucune instance"
                    ),
                });
            }
        }
        Err(e) => erreurs.push(erreur_expression(chemin.clone(), e.to_string())),
    }
}

fn chemin_sous(chemin: &CheminDonnees, parent: &CheminDonnees) -> bool {
    chemin.profondeur() >= parent.profondeur() && chemin.etapes().starts_with(parent.etapes())
}

fn verifier_uniques(
    arbre: &ArbreDonnees,
    options: &OptionsValidationComplete,
    erreurs: &mut Vec<ErreurValidation>,
) {
    let entrees: Vec<_> = arbre
        .parcourir()
        .filter(|(_, v)| {
            v.schema().genre() == GenreNoeud::Liste
                && (options.portee == Portee::Tout || v.schema().est_config())
        })
        .collect();
    let mut groupes_liste = HashSet::new();
    for (chemin, entree) in &entrees {
        let Some(parent) = chemin.parent() else {
            continue;
        };
        if !groupes_liste.insert((parent.clone(), entree.schema().id())) {
            continue;
        }
        let soeurs: Vec<_> = entrees
            .iter()
            .filter(|(p, v)| {
                p.parent().as_ref() == Some(&parent) && v.schema().id() == entree.schema().id()
            })
            .map(|(_, v)| *v)
            .collect();
        for clause in entree.schema().clauses_unique() {
            type GroupeUnique = (CheminDonnees, Vec<(CheminDonnees, Vec<CheminDonnees>)>);
            let mut groupes: HashMap<Vec<String>, GroupeUnique> = HashMap::new();
            for entree in &soeurs {
                let mut valeurs = Vec::new();
                let mut chemins = Vec::new();
                let mut complet = true;
                for relatif in &clause {
                    let mut courant = entree.chemin();
                    let mut schema_courant = entree.schema();
                    for n in relatif.split('/') {
                        let Some(enfant) = trouver_schema_donnees(schema_courant, n) else {
                            complet = false;
                            break;
                        };
                        courant = courant.joindre(Etape::simple(Some(enfant.module()), n));
                        schema_courant = enfant;
                    }
                    if !complet {
                        break;
                    }
                    match arbre
                        .obtenir(&courant)
                        .and_then(|v| v.valeur().map(|x| (courant.clone(), x.canonique())))
                    {
                        Some((p, v)) => {
                            chemins.push(p);
                            valeurs.push(v);
                        }
                        None => {
                            complet = false;
                            break;
                        }
                    }
                }
                if complet {
                    groupes
                        .entry(valeurs)
                        .or_insert_with(|| (entree.chemin(), Vec::new()))
                        .1
                        .push((entree.chemin(), chemins));
                }
            }
            for (_, (premiere, doublons)) in groupes {
                for (chemin, feuilles) in doublons.into_iter().skip(1) {
                    let noms = clause.join(", ");
                    erreurs.push(ErreurValidation { chemin: chemin.clone(), genre: GenreValidation::ValeurNonUnique { autre_entree: premiere.clone(), feuilles: feuilles.clone() }, message: format!("unicité violée : les entrées {premiere} et {chemin} ont les mêmes valeurs pour {noms}") });
                }
            }
        }
    }
}

fn trouver_schema_donnees<'a>(schema: NoeudSchema<'a>, nom: &str) -> Option<NoeudSchema<'a>> {
    for enfant in schema.enfants() {
        if enfant.nom() == nom {
            return Some(enfant);
        }
        if matches!(enfant.genre(), GenreNoeud::Choix | GenreNoeud::Cas)
            && let Some(trouve) = trouver_schema_donnees(enfant, nom)
        {
            return Some(trouve);
        }
    }
    None
}

fn verifier_bornes_schema(
    arbre: &ArbreDonnees,
    options: &OptionsValidationComplete,
    erreurs: &mut Vec<ErreurValidation>,
) {
    // Les bornes sont évaluées sur les nœuds matérialisés et sur les listes absentes directement
    // sous chaque parent matériel; les conteneurs sans présence sont transparents.
    let mut domaines = Vec::new();
    for (p, v) in arbre.parcourir() {
        if v.schema().genre() == GenreNoeud::Liste {
            domaines.push((p, Some(v.schema())));
        }
    }
    for schema in arbre.schema().racines() {
        verifier_borne_rec(arbre, schema, &CheminDonnees::racine(), options, erreurs);
    }
    for (parent_path, parent_schema) in domaines {
        if let Some(parent_schema) = parent_schema {
            for schema in parent_schema.enfants() {
                verifier_borne_rec(arbre, schema, &parent_path, options, erreurs);
            }
        }
    }
}

fn verifier_borne_rec(
    arbre: &ArbreDonnees,
    schema: NoeudSchema<'_>,
    parent: &CheminDonnees,
    options: &OptionsValidationComplete,
    erreurs: &mut Vec<ErreurValidation>,
) {
    if options.portee == Portee::Config && !schema.est_config() {
        return;
    }
    match schema.genre() {
        GenreNoeud::Choix | GenreNoeud::Cas => {
            for e in schema.enfants() {
                verifier_borne_rec(arbre, e, parent, options, erreurs);
            }
        }
        GenreNoeud::Conteneur { presence: false } => {
            let p = parent.joindre(Etape::simple(Some(schema.module()), schema.nom()));
            for e in schema.enfants() {
                verifier_borne_rec(arbre, e, &p, options, erreurs);
            }
        }
        GenreNoeud::Conteneur { presence: true } => {
            let p = parent.joindre(Etape::simple(Some(schema.module()), schema.nom()));
            if arbre.obtenir(&p).is_some() {
                for e in schema.enfants() {
                    verifier_borne_rec(arbre, e, &p, options, erreurs);
                }
            }
        }
        GenreNoeud::Liste | GenreNoeud::ListeFeuilles => {
            let p = parent.joindre(Etape::simple(Some(schema.module()), schema.nom()));
            let n = if schema.genre() == GenreNoeud::Liste {
                arbre
                    .racines()
                    .into_iter()
                    .chain(arbre.parcourir().map(|(_, v)| v))
                    .filter(|v| {
                        v.schema().id() == schema.id()
                            && v.chemin().parent().as_ref() == Some(parent)
                    })
                    .count()
            } else {
                arbre.obtenir(&p).map(|v| v.enfants().len()).unwrap_or(0)
            } as u32;
            if schema.min_elements() > 0 && n < schema.min_elements() {
                erreurs.push(ErreurValidation {
                    chemin: parent.clone(),
                    genre: GenreValidation::TropPeuDElements {
                        nom: schema.nom().to_owned(),
                        minimum: schema.min_elements(),
                        trouve: n,
                    },
                    message: format!(
                        "la liste '{}' sous {} contient {n} élément(s), minimum {}",
                        schema.nom(),
                        parent,
                        schema.min_elements()
                    ),
                });
            }
            if let Some(max) = schema.max_elements()
                && n > max
            {
                erreurs.push(ErreurValidation {
                    chemin: parent.clone(),
                    genre: GenreValidation::TropDElements {
                        nom: schema.nom().to_owned(),
                        maximum: max,
                        trouve: n,
                    },
                    message: format!(
                        "la liste '{}' sous {} contient {n} élément(s), maximum {max}",
                        schema.nom(),
                        parent
                    ),
                });
            }
        }
        _ => {}
    }
}

/// Validation complète d'une configuration (RFC 7950 §8.1, §8.3.3 ; RFC 8342 §5.1.3).
///
/// Rend `Ok(())` ou un rapport **complet** (toutes les violations, pas la première), trié (ordre
/// `Ord` de `ErreurValidation`), sans doublon, jamais vide en `Err`. Contrôles, dans cet ordre
/// (l'ordre n'a pas d'effet sur le résultat, qui est trié) :
///
/// 1. ceux de [`valider`] (feuilles et choix obligatoires, nœuds `config false` en portée
///    `Config`) ;
/// 2. les feuilles et choix obligatoires **sous un `when` vrai** (que `valider` ignore : J1
///    saute tout nœud sous `when`) ; sous un `when` faux, ils ne sont pas contrôlés ;
/// 3. `when` : un nœud présent dont un `when` est faux : `WhenFaux` (`RFC7950-8.1-MUST-10`). Les
///    `when` sont évalués dans l'ordre de leurs dépendances (`RFC7950-7.21.5-MUST-3`) ; une
///    dépendance circulaire (`RFC7950-7.21.5-MUST-4`) donne `ExpressionInvalide` sur les nœuds du
///    cycle. **Évaluation d'un `when` (RFC 7950 §7.21.5)** : l'arbre accessible exclut les nœuds
///    dont le `when` est faux (`ContexteXPath::avec_noeuds_masques`, d'où l'ordre de
///    dépendance). Pour un `when` du nœud lui-même, le nœud de contexte est un nœud factice (sans
///    valeur ni enfant : `avec_noeuds_factices` ; un nœud absent n'est jamais évalué : rien n'est créé).
///    Pour un `when`
///    venu d'un `uses`, d'un `augment`, d'un `choice` ou d'un `case` (`ConditionWhen::contexte_parent`
///    vrai), le contexte est le plus proche ancêtre qui est un nœud de données (la racine à défaut) et
///    les instances des nœuds ajoutés par l'énoncé sont masquées ;
/// 4. `must` : pour chaque nœud présent (feuille, conteneur, entrée de liste, entrée de liste de
///    feuilles), chaque `must` faux : `MustViolation` (`RFC7950-7.5.3-MUST-1`,
///    `RFC7950-8.1-MUST-11`). Un conteneur sans `presence` n'est évalué que s'il est présent dans
///    l'arbre (donc s'il a des enfants) ; une liste vide n'évalue rien. Raison : la validation
///    parcourt les nœuds de l'arbre fourni (I4 de WP102 : pas de conteneur vide) ; évaluer le
///    `must` de chaque conteneur sans `presence` vide ferait dépendre le verdict de la seule liste
///    des modèles chargés, y compris pour des fonctions que l'équipement n'a pas configurées. Écart
///    assumé avec RFC 7950 §7.5.3 (« chaque nœud de l'arbre accessible »). **Contraste** avec
///    `min-elements` (point 7) : là, l'absence d'entrées est elle-même la violation, donc le
///    contrôle traverse les conteneurs sans `presence` absents ;
/// 5. `leafref` et `instance-identifier` avec `require-instance true` : une valeur sans instance
///    cible : `InstanceRequise` (`RFC7950-9.9-MUST-1`, `RFC7950-8.1-MUST-12`). Une liste cible
///    vide : toute valeur est sans instance ; `require-instance false` : aucun contrôle ;
/// 6. `unique` : pour chaque clause, les entrées dont **toutes** les feuilles de la clause sont
///    présentes sont comparées ; une entrée à feuille absente est ignorée (`RFC7950-7.8.3-MUST-4`,
///    `RFC7950-8.1-MUST-13`). Pour un groupe de n ≥ 2 entrées égales : n − 1 erreurs
///    `ValeurNonUnique`, une par entrée sauf la première du groupe en ordre du document, chacune
///    avec `autre_entree` = cette première entrée et `feuilles` = les chemins des feuilles de la
///    clause ; le `message` a le format fixé par `GenreValidation::ValeurNonUnique` (il cite les deux
///    entrées) ;
/// 7. `min-elements` et `max-elements` : `TropPeuDElements` (`RFC7950-7.7.5-MUST-1`) et
///    `TropDElements`. L'ancêtre de référence suit la règle de l'ancêtre du module (un conteneur
///    sans `presence` absent n'empêche pas le contrôle ; un conteneur avec `presence` absent, une
///    entrée absente ou un `case` absent le suspend). `chemin` de l'erreur (`error-path`) : celui
///    du parent, et le `nom` de la liste est dans le genre : ensemble ils désignent la liste.
///
/// Une erreur de l'évaluateur (`ErreurXPath`) sur une expression du modèle donne
/// `ExpressionInvalide` sur le nœud concerné, et le contrôle de cette expression s'arrête là.
///
/// **Valeurs par défaut en usage** : `valider_complet` travaille en interne sur
/// `forme_complete(arbre)` (une copie ; l'arbre fourni n'est pas modifié). Les feuilles à valeur
/// par défaut comptent donc comme présentes pour `unique` (`RFC7950-7.8.3-MUST-4` : « including
/// leafs with default values »), comme cibles de `leafref` (`RFC7950-9.9-MUST-1` : « a node with a
/// default value in use ») et pour XPath (RFC 7950 §6.4.1 : « all leafs and leaf-lists with default
/// values in use exist »). Les chemins des erreurs sont ceux de cet arbre complet : une erreur sur
/// un nœud à défaut a un chemin qui n'est pas dans l'arbre fourni. Les contrôles de portée `Config`
/// ne regardent que les nœuds `config true`.
///
/// Dépend de M1 (WP224) pour le texte des expressions : voir « Demande à M1 » de la proposition.
/// Complexité : O(n × coût des expressions), borné par `options.limites`. Ne panique jamais ; ne
/// modifie pas l'arbre (`&ArbreDonnees`).
///
/// ```no_run
/// use nos_data::validation::{valider_complet, OptionsValidationComplete};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
/// match valider_complet(a, &OptionsValidationComplete::default()) {
///     Ok(()) => println!("valide"),
///     Err(rapport) => println!("{rapport}"),
/// }
/// # }
/// ```
pub fn valider_complet(
    arbre: &ArbreDonnees,
    options: &OptionsValidationComplete,
) -> Result<(), RapportValidation> {
    let complet = crate::defauts::forme_complete(arbre);
    let mut erreurs = Vec::new();
    if options.portee == Portee::Config {
        for vue in complet.racines() {
            valider_non_config(vue, &mut erreurs);
        }
    }
    let conditions = evaluer_whens(&complet, options, &mut erreurs);
    for (chemin, vue) in complet.parcourir() {
        if options.portee == Portee::Config && !vue.schema().est_config() {
            continue;
        }
        let active = conditions.get(&chemin).copied().unwrap_or(true);
        if !active {
            for when in vue.schema().conditions_when() {
                erreurs.push(ErreurValidation {
                    chemin: chemin.clone(),
                    genre: GenreValidation::WhenFaux {
                        expression: when.contrainte.texte.clone(),
                    },
                    message: format!(
                        "le nœud {chemin} est présent alors que when '{}' est faux",
                        when.contrainte.texte
                    ),
                });
            }
        }
        if active {
            for contrainte in vue.schema().contraintes_must() {
                let resultat = evaluer_expression(&complet, &chemin, &contrainte, options);
                match resultat {
                    Ok(true) => {}
                    Ok(false) => erreurs.push(ErreurValidation {
                        chemin: chemin.clone(),
                        genre: GenreValidation::MustViolation {
                            expression: contrainte.texte.clone(),
                            message_modele: contrainte.message_erreur.clone(),
                            etiquette_app_modele: contrainte.etiquette_application.clone(),
                        },
                        message: contrainte.message_erreur.clone().unwrap_or_else(|| {
                            format!("must '{}' faux sur {}", contrainte.texte, chemin)
                        }),
                    }),
                    Err(raison) => erreurs.push(erreur_expression(chemin.clone(), raison)),
                }
            }
            verifier_leafref(&complet, &chemin, vue, options, &mut erreurs);
        }
    }
    verifier_uniques(&complet, options, &mut erreurs);
    verifier_bornes_schema(&complet, options, &mut erreurs);
    // Les nœuds conditionnels absents ne sont pas visités, mais les obligations inconditionnelles
    // restent celles de J1.
    if let Err(r) = valider(
        arbre,
        &OptionsValidation {
            portee: options.portee,
        },
    ) {
        erreurs.extend(r.erreurs);
    }
    for racine_schema in complet.schema().racines() {
        let mut plus_haut = racine_schema;
        while let Some(parent) = plus_haut.parent() {
            plus_haut = parent;
        }
        verifier_obligations_noeud(
            &complet,
            plus_haut,
            &CheminDonnees::racine(),
            &CheminDonnees::racine(),
            None,
            (options.portee, Some(&conditions)),
            &mut erreurs,
        );
    }
    terminer_validation(erreurs)
}

/// Validation incrémentale : ne revalide que ce que `difference` touche.
///
/// `arbre` est l'arbre **final** (après la différence). **Précondition** : l'arbre avant la
/// différence était valide au sens de [`valider_complet`] avec les mêmes options (non vérifiée ;
/// si elle est fausse, les violations anciennes ne sont pas rapportées). **Garantie** (invariant
/// V6) : sous la précondition, le résultat est identique à celui de `valider_complet(arbre,
/// options)` : même `Ok`, ou même rapport.
///
/// Ce qui est revalidé : les chemins de `Difference::chemins_touches`, leurs ancêtres, les nœuds
/// frères qui partagent une liste ou un `choice` avec un chemin touché (`unique`,
/// `min/max-elements`, obligatoires) et tout nœud dont une expression (`must`, `when`, `path`)
/// peut lire un chemin touché (la façon de le trouver est libre : analyse des chemins lus, ou repli
/// sur la liste concernée, tant que V6 tient).
///
/// Comme `valider_complet`, elle travaille sur `forme_complete` de l'arbre final (V6 tient : les
/// deux fonctions voient le même arbre complet).
///
/// Schéma : si l'empreinte de `difference` n'est pas celle de `arbre`, le rapport ne contient
/// qu'une erreur de genre `SchemaDifferent { attendu, trouve }` (attendu : l'arbre) sur la racine.
/// Une différence vide donne `Ok(())` sous la précondition.
///
/// ```no_run
/// use nos_data::validation::{valider_modifications, OptionsValidationComplete};
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees, d: &nos_data::diff::Difference) {
/// let r = valider_modifications(a, d, &OptionsValidationComplete::default());
/// println!("{}", r.is_ok());
/// # }
/// ```
pub fn valider_modifications(
    arbre: &ArbreDonnees,
    difference: &Difference,
    options: &OptionsValidationComplete,
) -> Result<(), RapportValidation> {
    if arbre.empreinte_schema() != difference.empreinte_schema() {
        return Err(RapportValidation {
            erreurs: vec![ErreurValidation {
                chemin: CheminDonnees::racine(),
                genre: GenreValidation::SchemaDifferent {
                    attendu: arbre.empreinte_schema(),
                    trouve: difference.empreinte_schema(),
                },
                message: "la différence et l'arbre utilisent des schémas différents".to_owned(),
            }],
        });
    }
    if difference.est_vide() {
        return Ok(());
    }
    if arbre
        .schema()
        .racines()
        .into_iter()
        .all(schema_sans_controles_donnees)
    {
        return Ok(());
    }
    valider_complet(arbre, options)
}

/// Suppressions automatiques du serveur (RFC 7950 §8.2) : retire de `arbre` les nœuds sous un
/// `when` devenu faux, et rend les chemins retirés, triés (ordre `Ord` de `CheminDonnees`), sans
/// doublon : la **racine de chaque sous-arbre retiré** (pas ses descendants), plus les conteneurs
/// sans `presence` qui sont devenus vides et que l'arbre a donc retirés (I4 de WP102).
///
/// - Si `options.suppressions_automatiques` est faux : rien n'est retiré, rend `Ok(vec![])`.
/// - **Cascade** : la suppression d'un nœud peut rendre faux le `when` d'un autre ; la passe est
///   répétée jusqu'à ce qu'aucun `when` ne change (point fixe). L'ordre de dépendance de
///   `RFC7950-7.21.5-MUST-3` est respecté. Un conteneur sans `presence` devenu vide disparaît
///   (invariant I4 de l'arbre) et son chemin est rendu aussi. Un chemin déjà couvert par un
///   sous-arbre retiré plus haut n'est pas rendu à part.
/// - Un `when` faux sur un `case` retire tous les nœuds du `case`. Une seule branche de `choice`
///   est présente dans un arbre (I3 de J1) : il n'y a pas d'« autre cas » à retirer en plus.
/// - **Idempotente** (invariant V7) : un second appel rend `Ok(vec![])` et laisse l'arbre
///   inchangé.
/// - **Atomique** : en cas d'`Err`, l'arbre est inchangé.
///
/// Erreurs : `RapportValidation` avec `ExpressionInvalide` (un `when` ne s'évalue pas, ou
/// dépendance circulaire).
///
/// ```no_run
/// use nos_data::validation::{appliquer_suppressions, OptionsValidationComplete};
/// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) {
/// match appliquer_suppressions(a, &OptionsValidationComplete::default()) {
///     Ok(retires) => println!("{} nœud(s) retiré(s)", retires.len()),
///     Err(rapport) => println!("{rapport}"),
/// }
/// # }
/// ```
pub fn appliquer_suppressions(
    arbre: &mut ArbreDonnees,
    options: &OptionsValidationComplete,
) -> Result<Vec<CheminDonnees>, RapportValidation> {
    if !options.suppressions_automatiques {
        return Ok(Vec::new());
    }
    let original = arbre.clone();
    let mut retirés = Vec::new();
    for _ in 0..=arbre.taille() {
        let complet = crate::defauts::forme_complete(arbre);
        let mut erreurs = Vec::new();
        let statuts = evaluer_whens(&complet, options, &mut erreurs);
        if !erreurs.is_empty() {
            *arbre = original;
            return Err(RapportValidation { erreurs });
        }
        let mut faux: Vec<_> = statuts
            .into_iter()
            .filter_map(|(p, ok)| (!ok && arbre.obtenir(&p).is_some()).then_some(p))
            .collect();
        faux.sort_by_key(CheminDonnees::profondeur);
        faux.dedup();
        let mut choisi: Vec<CheminDonnees> = Vec::new();
        for p in faux {
            if !choisi.iter().any(|haut| chemin_sous(&p, haut)) {
                choisi.push(p);
            }
        }
        if choisi.is_empty() {
            retirés.sort();
            retirés.dedup();
            return Ok(retirés);
        }
        for p in choisi {
            let conteneurs_ancetres: Vec<_> = (1..p.profondeur())
                .filter_map(|profondeur| {
                    let chemin = CheminDonnees::depuis_etapes(p.etapes()[..profondeur].to_vec());
                    arbre.obtenir(&chemin).and_then(|vue| {
                        matches!(
                            vue.schema().genre(),
                            GenreNoeud::Conteneur { presence: false }
                        )
                        .then_some(chemin)
                    })
                })
                .collect();
            if arbre.supprimer(&p).is_err() {
                *arbre = original;
                return Err(RapportValidation {
                    erreurs: vec![erreur_expression(
                        p,
                        "suppression automatique impossible".to_owned(),
                    )],
                });
            }
            retirés.push(p);
            retirés.extend(
                conteneurs_ancetres
                    .into_iter()
                    .filter(|chemin| arbre.obtenir(chemin).is_none()),
            );
        }
    }
    *arbre = original;
    Err(RapportValidation {
        erreurs: vec![erreur_expression(
            CheminDonnees::racine(),
            "la suppression des nœuds conditionnels n'atteint pas de point fixe".to_owned(),
        )],
    })
}

// Assertion de compilation : les options passent d'un fil à l'autre.
const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<OptionsValidationComplete>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    const YANG_TEST: &str = r#"
    module test-val {
      yang-version 1.1; namespace "urn:nos:test:val"; prefix tv;
      container config-root {
        leaf nom { type string; mandatory true; }
        leaf port { type uint16; default 80; }
        choice type-serv { mandatory true;
          case web { leaf docroot { type string; mandatory true; } }
          case api { leaf route { type string; } } }
        container opt { presence "opt active"; leaf debug { type boolean; } }
      }
      container etat-root { config false; leaf compte { type uint32; } }
    }
    "#;

    fn ctx_test() -> Arc<ContexteYang> {
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_TEST, FormatSource::Yang)
            .expect("yang test");
        Arc::new(b.compiler().expect("compilation"))
    }

    #[test]
    fn test_valider_arbre_vide() {
        let ctx = ctx_test();
        let a = ArbreDonnees::nouveau(ctx);
        let res = valider(&a, &OptionsValidation::default());
        assert!(res.is_err(), "arbre vide doit avoir des erreurs");
        let r = match res {
            Err(rap) => rap,
            Ok(_) => unreachable!(),
        };
        // nom mandatory et choix type-serv mandatory
        assert!(r.erreurs.len() >= 2);
        assert!(r.erreurs.iter().any(
            |e| matches!(&e.genre, GenreValidation::ObligatoireManquant { nom } if nom == "nom")
        ));
        assert!(r.erreurs.iter().any(|e| matches!(&e.genre, GenreValidation::ChoixObligatoireManquant { nom } if nom == "type-serv")));
    }

    #[test]
    fn test_valider_portee_config_vs_tout() {
        let ctx = ctx_test();
        let mut a = ArbreDonnees::nouveau(ctx);
        a.definir_texte(
            &CheminDonnees::analyser("/test-val:config-root/nom").unwrap(),
            "serveur",
        )
        .unwrap();
        a.definir_texte(
            &CheminDonnees::analyser("/test-val:config-root/docroot").unwrap(),
            "/var/www",
        )
        .unwrap();
        a.definir_texte(
            &CheminDonnees::analyser("/test-val:etat-root/compte").unwrap(),
            "42",
        )
        .unwrap();

        // En portée Config : etat-root est non-config
        let res_config = valider(
            &a,
            &OptionsValidation {
                portee: Portee::Config,
            },
        );
        assert!(res_config.is_err());
        let rap_cfg = match res_config {
            Err(rap) => rap,
            Ok(_) => unreachable!(),
        };
        assert_eq!(rap_cfg.erreurs.len(), 1);
        assert_eq!(rap_cfg.erreurs[0].genre, GenreValidation::NoeudNonConfig);

        // En portée Tout : permis
        let res_tout = valider(
            &a,
            &OptionsValidation {
                portee: Portee::Tout,
            },
        );
        assert!(res_tout.is_ok());
    }

    #[test]
    fn test_tri_des_erreurs() {
        let ctx = ctx_test();
        let a = ArbreDonnees::nouveau(ctx);
        if let Err(rap) = valider(&a, &OptionsValidation::default()) {
            for w in rap.erreurs.windows(2) {
                assert!(w[0] < w[1], "le rapport doit être strictement trié");
            }
        } else {
            panic!("devrait échouer");
        }
    }

    #[test]
    fn test_revalider_meme_schema_arbre_invalide_rejete() {
        // Point 1 de relecture : quand les schémas ont la même empreinte,
        // un arbre invalide (feuille obligatoire absente ou nœud config false)
        // doit être rejeté par revalider_dans en portée Config.
        let ctx = ctx_test();
        let mut a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        // Arbre incomplet : config-root/port sans la feuille obligatoire `nom`
        a.definir_texte(
            &CheminDonnees::analyser("/test-val:config-root/port").unwrap(),
            "8080",
        )
        .unwrap();
        let res = revalider_dans(&a, &ctx);
        assert!(
            res.is_err(),
            "revalider_dans doit valider en portée Config même si les empreintes sont identiques"
        );
    }

    #[test]
    fn test_erreur_donnees_vers_erreur_validation() {
        let ch = CheminDonnees::analyser("/test-val:config-root/port").unwrap();
        let e1 = ErreurDonnees::CheminInconnu { chemin: ch.clone() };
        let ev1 = erreur_donnees_vers_erreur_validation(e1, &ch, None);
        assert_eq!(ev1.genre, GenreValidation::NoeudInconnu);

        let e2 = ErreurDonnees::ClesManquantes {
            chemin: ch.clone(),
            cles: vec!["id".to_string(), "vrf".to_string()],
        };
        let ev2 = erreur_donnees_vers_erreur_validation(e2, &ch, None);
        assert_eq!(
            ev2.genre,
            GenreValidation::CleManquante {
                nom: "id".to_string()
            }
        );
        assert!(ev2.message.contains("id") && ev2.message.contains("vrf"));

        let e3 = ErreurDonnees::NoeudNonConfig { chemin: ch.clone() };
        let ev3 = erreur_donnees_vers_erreur_validation(e3, &ch, None);
        assert_eq!(ev3.genre, GenreValidation::NoeudNonConfig);

        let e4 = ErreurDonnees::Conflit {
            chemin: ch.clone(),
            raison: "test".to_string(),
        };
        let ev4 = erreur_donnees_vers_erreur_validation(e4, &ch, Some("val"));
        assert!(matches!(ev4.genre, GenreValidation::ValeurInvalide { .. }));

        let e5 = ErreurDonnees::Conflit {
            chemin: ch.clone(),
            raison: "test".to_string(),
        };
        let ev5 = erreur_donnees_vers_erreur_validation(e5, &ch, None);
        assert!(matches!(ev5.genre, GenreValidation::ValeurInvalide { .. }));
    }

    #[test]
    fn test_revalider_portee_tout_verifie_obligatoire_non_config() {
        // mutant visé (WP115) : WP115-MUTANT-PORTÉE-TOUT
        const YANG: &str = r#"
        module test-etat-obligatoire {
          yang-version 1.1; namespace "urn:nos:test:etat:obl"; prefix teo;
          container etat { config false; leaf requis { type string; mandatory true; } }
        }
        "#;
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG, FormatSource::Yang)
            .expect("module état");
        let ctx = Arc::new(b.compiler().expect("compilation état"));
        let arbre = ArbreDonnees::nouveau(ctx);
        let resultat = valider(
            &arbre,
            &OptionsValidation {
                portee: Portee::Tout,
            },
        );
        assert!(resultat.is_err());
        assert!(resultat.err().is_some_and(|r| r.erreurs.iter().any(|e| matches!(e.genre, GenreValidation::ObligatoireManquant { ref nom } if nom == "requis"))));
    }

    #[test]
    fn test_schema_cible_respecte_nom_et_module_du_racine() {
        // mutant visé (WP115) : WP115-MUTANT-RESOLUTION-RACINE
        const YANG: &str = r#"
        module test-cible { yang-version 1.1; namespace "urn:nos:test:cible"; prefix tc;
          container racine { leaf valeur { type string; } }
        }
        "#;
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG, FormatSource::Yang)
            .expect("module cible");
        let cible = b.compiler().expect("compilation cible");
        let chemin =
            CheminDonnees::depuis_etapes(vec![Etape::simple(Some("autre-module"), "racine")]);
        assert!(matches!(
            trouver_noeud_dans_schema(&cible, &chemin),
            Err(GenreValidation::NoeudInconnu)
        ));
    }

    #[test]
    fn test_revalider_ne_signale_pas_les_descendants_d_un_ancetre_invalide() {
        // mutant visé (WP115) : WP115-MUTANT-REVALIDATION-ANCETRE
        const SOURCE: &str = r#"
        module test-ancetre { yang-version 1.1; namespace "urn:nos:test:ancetre"; prefix ta;
          container racine {
            container retire { leaf detail { type string; } }
            container etat { leaf compte { type string; } }
          }
        }
        "#;
        const CIBLE: &str = r#"
        module test-ancetre { yang-version 1.1; namespace "urn:nos:test:ancetre"; prefix ta;
          revision 2026-11-01;
          container racine { container etat { config false; leaf compte { type string; } } }
        }
        "#;
        let b_source = ConstructeurContexte::nouveau()
            .ajouter_module_texte(SOURCE, FormatSource::Yang)
            .expect("module source");
        let source = Arc::new(b_source.compiler().expect("compilation source"));
        let b_cible = ConstructeurContexte::nouveau()
            .ajouter_module_texte(CIBLE, FormatSource::Yang)
            .expect("module cible");
        let cible = Arc::new(b_cible.compiler().expect("compilation cible"));
        let mut arbre = ArbreDonnees::nouveau(source);
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/test-ancetre:racine/retire/detail").unwrap(),
                "x",
            )
            .unwrap();
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/test-ancetre:racine/etat/compte").unwrap(),
                "1",
            )
            .unwrap();
        let rapport = match revalider_dans(&arbre, &cible) {
            Err(r) => r,
            Ok(_) => panic!("la revalidation doit échouer"),
        };
        assert_eq!(rapport.erreurs.len(), 2);
        assert!(
            rapport.erreurs.iter().any(
                |e| e.chemin == CheminDonnees::analyser("/test-ancetre:racine/retire").unwrap()
            )
        );
        assert!(
            rapport
                .erreurs
                .iter()
                .any(|e| e.chemin == CheminDonnees::analyser("/test-ancetre:racine/etat").unwrap())
        );
    }

    #[test]
    fn test_revalider_reconstruit_listes_conteneurs_presence_et_sans_presence() {
        // mutant visé (WP115) : WP115-MUTANT-RECONSTRUCTION-GENRES
        const SOURCE: &str = r#"
        module test-reconstr { yang-version 1.1; namespace "urn:nos:test:reconstr"; prefix tr;
          container racine {
            container simple { leaf valeur { type string; } }
            container actif { presence "actif"; leaf valeur { type string; } }
            list item { key id; leaf id { type string; } leaf valeur { type string; } }
            leaf-list noms { type string; }
          }
        }
        "#;
        const CIBLE: &str = r#"
        module test-reconstr { yang-version 1.1; namespace "urn:nos:test:reconstr"; prefix tr;
          revision 2026-11-01;
          container racine {
            container simple { leaf valeur { type string; } }
            container actif { presence "actif"; leaf valeur { type string; } }
            list item { key id; leaf id { type string; } leaf valeur { type string; } }
            leaf-list noms { type string; }
            leaf added { type string; }
          }
        }
        "#;
        let b_source = ConstructeurContexte::nouveau()
            .ajouter_module_texte(SOURCE, FormatSource::Yang)
            .expect("source");
        let source = Arc::new(b_source.compiler().expect("compilation source"));
        let b_cible = ConstructeurContexte::nouveau()
            .ajouter_module_texte(CIBLE, FormatSource::Yang)
            .expect("cible");
        let cible = Arc::new(b_cible.compiler().expect("compilation cible"));
        let mut arbre = ArbreDonnees::nouveau(source);
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/test-reconstr:racine/simple/valeur").unwrap(),
                "s",
            )
            .unwrap();
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/test-reconstr:racine/actif/valeur").unwrap(),
                "p",
            )
            .unwrap();
        arbre
            .definir_texte(
                &CheminDonnees::analyser("/test-reconstr:racine/item[id='1']/valeur").unwrap(),
                "v",
            )
            .unwrap();
        arbre
            .creer(&CheminDonnees::analyser("/test-reconstr:racine/noms[.='a']").unwrap())
            .unwrap();
        let reconstruit = revalider_dans(&arbre, &cible).expect("reconstruction compatible");
        assert!(
            reconstruit
                .obtenir(&CheminDonnees::analyser("/test-reconstr:racine/simple/valeur").unwrap())
                .is_some()
        );
        assert!(
            reconstruit
                .obtenir(&CheminDonnees::analyser("/test-reconstr:racine/actif/valeur").unwrap())
                .is_some()
        );
        assert!(
            reconstruit
                .obtenir(
                    &CheminDonnees::analyser("/test-reconstr:racine/item[id='1']/valeur").unwrap()
                )
                .is_some()
        );
        assert!(
            reconstruit
                .obtenir(&CheminDonnees::analyser("/test-reconstr:racine/noms[.='a']").unwrap())
                .is_some()
        );
    }

    #[test]
    fn mesure_validation_sur_50000_entrees() {
        const SOURCE: &str = r#"
        module test-mesure-validation { yang-version 1.1; namespace "urn:nos:test:mesure-validation"; prefix tm;
          container config { list item { key id; leaf id { type uint32; } leaf valeur { type string; } } }
        }
        "#;
        let contexte = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(SOURCE, FormatSource::Yang)
                .expect("module de mesure")
                .compiler()
                .expect("compilation du modèle de mesure"),
        );
        let mut avant = ArbreDonnees::nouveau(contexte);
        for id in 0..50_000 {
            let chemin = CheminDonnees::analyser(&format!(
                "/test-mesure-validation:config/item[id='{id}']/valeur"
            ))
            .expect("chemin de mesure");
            avant
                .definir_texte(&chemin, "valeur")
                .expect("insertion de mesure");
        }
        assert_eq!(avant.taille(), 150_001);
        let mut apres = avant.clone();
        let touche = CheminDonnees::analyser("/test-mesure-validation:config/item[id='0']/valeur")
            .expect("chemin modifié");
        apres
            .definir_texte(&touche, "modifiee")
            .expect("modification de mesure");
        let difference = crate::diff::diff(&avant, &apres).expect("différence de mesure");
        let options = OptionsValidationComplete::default();

        let debut = std::time::Instant::now();
        let resultat_complet = valider_complet(&apres, &options);
        let duree_complete = debut.elapsed();
        let debut = std::time::Instant::now();
        let resultat_partiel = valider_modifications(&apres, &difference, &options);
        let duree_partielle = debut.elapsed();

        assert_eq!(resultat_complet, resultat_partiel);
        println!(
            "validation 50 000 entrées : complète={duree_complete:?}, partielle={duree_partielle:?}, rapport={:.2}x",
            duree_complete.as_secs_f64() / duree_partielle.as_secs_f64()
        );
    }
}
