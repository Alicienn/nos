//! Différence entre deux arbres (contrat de WP102).
//!
//! [`diff`] calcule ce qui change entre une configuration A et une configuration B ; [`appliquer`]
//! applique cette différence à A ; [`Difference::en_edition`] produit l'édition `<edit-config>` qui
//! sera envoyée à l'équipement. Propriétés (I7 à I11, pour des arbres **sans nœud marqué** « défaut »
//! ; normaliser d'abord avec `forme_reduite`) :
//!
//! - **I7** `appliquer(&mut a, &diff(&a, &b)?)` donne un arbre égal à `b`, sauf pour la relecture
//!   chaîne vers branche non-chaîne d'une feuille `union` décrite en I9 ;
//! - **I8** pour `s` valant `Suppression::Delete` ou `Suppression::Remove`,
//!   `appliquer_edition(&mut a, &diff(&a, &b)?.en_edition(s), OperationParDefaut::Fusion)` donne un
//!   arbre égal à `b`, avec la même exception de représentation `union` qu'en I9 ;
//! - **I9** `diff(a, b)` est vide si et seulement si `a == b`, sauf pour les feuilles d'union :
//!   quand A porte une branche non-chaîne et B la branche `string` de même forme canonique, le diff
//!   contient `ValeurModifiee` afin de propager la représentation demandée par une écriture JSON ;
//!   dans le sens chaîne vers non-chaîne, le diff reste vide, car il s'agit d'une relecture XML de
//!   la même valeur. Pour ces transitions, `diff(a, b).inverse()` n'est donc pas toujours
//!   `diff(b, a)` (l'égalité de [`Difference`] ne tient pas compte de l'ordre des changements) ;
//! - **I10** pour une liste `ordered-by user`, le nombre de changements `Deplace` est égal au nombre
//!   d'entrées communes à A et B moins la longueur de la plus longue sous-suite commune de leurs
//!   ordres ;
//! - **I11** `appliquer` est atomique.
//!
//! # Granularité
//!
//! Un sous-arbre créé ou supprimé donne **un seul** changement, au nœud le plus haut ; aucun
//! changement ne porte sur un descendant d'un nœud créé ou supprimé ; jamais deux changements sur le
//! même chemin. Une feuille dont la valeur change donne `ValeurModifiee` (une clé ne change jamais :
//! changer une clé, c'est supprimer l'entrée et en créer une autre). Une entrée de liste de feuilles
//! est créée ou supprimée, jamais modifiée. Un conteneur sans `presence` n'est jamais seul dans une
//! différence si ses enfants sont les seuls à changer ; un conteneur avec `presence` créé vide donne
//! `Cree`.
//!
//! Un changement de cas d'un `choice` donne la suppression des nœuds de l'ancien cas et la création de
//! ceux du nouveau cas (deux changements frères).
//!
//! # Position (listes `ordered-by user` seulement)
//!
//! `position` / `ancienne_position` / `avant` / `apres` valent `Position::Avant(prédicat de l'entrée qui
//! suit)` ou `Position::Dernier` (l'entrée est la dernière) ; jamais `Premier` ni `Apres`. Dans
//! `Cree.position` et `Deplace.apres` la règle s'applique à **B** ; dans `Supprime.ancienne_position`
//! et `Deplace.avant` à **A**. Hors liste `ordered-by user`, ces champs valent `None`.
//!
//! # Ordre des changements (déterministe)
//!
//! Parcours préfixe de l'union des deux arbres. À chaque niveau, les enfants sont pris dans cet ordre :
//!
//! 1. nœuds de schéma différents : ordre du schéma (I5) ;
//! 2. entrées d'une liste ou liste de feuilles `ordered-by system` : fusion triée des clés (ordre de
//!    `Valeur`, clé par clé) de A et de B ; une clé de type union est normalisée selon son type avant
//!    la jointure ;
//! 3. entrées d'une liste ou liste de feuilles `ordered-by user` : dans l'**ordre de B** ; chaque entrée
//!    supprimée (présente dans A seulement) est placée juste après l'entrée de A qui la précède le
//!    plus près et qui existe aussi dans B (et après les autres entrées supprimées déjà rattachées à
//!    celle-ci, dans l'ordre de A) ; si aucune entrée de A qui la précède n'existe dans B, elle est
//!    placée tout au début, avant la première entrée de B, dans l'ordre de A.
//!
//! Pour une entrée présente dans A et dans B, ses changements internes suivent le changement
//! `Deplace` éventuel de l'entrée elle-même. Les changements d'un nœud (le nœud, puis ses
//! descendants) précèdent ceux de son frère suivant.
//!
//! # Choix des entrées qui ne bougent pas (départage, obligatoire)
//!
//! Dans une liste (ou liste de feuilles) `ordered-by user`, les entrées présentes dans A et dans B
//! forment deux suites ; une plus longue sous-suite commune (PLSC) donne les entrées qui **ne**
//! sont **pas** déplacées, toutes les autres entrées communes sont `Deplace` (I10). Quand plusieurs
//! PLSC ont la même longueur, on garde celle dont l'**ensemble d'entrées**, trié dans l'ordre de
//! `Valeur` (clé par clé pour une liste à plusieurs clés), est le plus petit lexicographiquement
//! (on compare les deux suites triées terme à terme). Cette règle ne dépend pas du sens (A vers B ou
//! B vers A), donc pour les déplacements de listes `diff(a, b).inverse() == diff(b, a)` tient. Les
//! changements de représentation des feuilles `union` suivent l'exception asymétrique décrite en
//! I9.
//!
//! Exemple : A = [1, 2, 3, 4], B = [4, 3, 2, 1]. La PLSC est de longueur 1 ; les ensembles possibles
//! sont {1}, {2}, {3}, {4} ; le plus petit est {1}. L'entrée 1 reste en place ; **trois** `Deplace` :
//!
//! | Chemin | `avant` (dans A) | `apres` (dans B) |
//! |---|---|---|
//! | `…/regle[id='4']` | `Dernier` | `Avant([id='3'])` |
//! | `…/regle[id='3']` | `Avant([id='4'])` | `Avant([id='2'])` |
//! | `…/regle[id='2']` | `Avant([id='3'])` | `Avant([id='1'])` |
//!
//! (dans l'ordre de B : 4, 3, 2). L'édition correspondante émet 2, 3, 4 (ordre inverse de B) :
//! 2 avant 1 donne [2, 1, 3, 4], 3 avant 2 donne [3, 2, 1, 4], 4 avant 3 donne [4, 3, 2, 1].
//!
//! # Normalisation préalable (M4, M5)
//!
//! `diff` traite un nœud marqué « défaut » comme un nœud ordinaire. Avant de comparer deux
//! configurations dont l'une peut contenir des défauts (configuration lue sur un équipement),
//! normaliser les deux avec `defauts::forme_reduite`, sans quoi des différences artificielles
//! apparaissent.
//!
//! # Exemple chiffré
//!
//! Voir la proposition de contrat `WP102-contrat-nos-data.md`, §« diff : ordre et édition produite ».

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use nos_yang::schema::{GenreNoeud, NoeudSchema};

use crate::arbre::{ArbreDonnees, Position, SousArbre, VueNoeud};
use crate::chemin::{CheminDonnees, Etape, Predicat, texte_predicat};
use crate::erreurs::ErreurDonnees;
use crate::fusion::{
    ArbreJournalise, Edition, GenreOperation, Insertion, NoeudEdition, Suppression, chaine_des_cas,
    enfants_de,
};
use crate::valeur::{Valeur, egales_pour_noeud};

/// Ce qui change à un chemin.
///
/// ```no_run
/// # fn exemple(c: &nos_data::diff::Changement) {
/// use nos_data::diff::GenreChangement;
/// match &c.genre {
///     GenreChangement::Cree { contenu, .. } => println!("créé : {}", contenu.taille()),
///     GenreChangement::Supprime { .. } => println!("supprimé"),
///     GenreChangement::ValeurModifiee { avant, apres } => println!("{avant:?} -> {apres:?}"),
///     GenreChangement::Deplace { .. } => println!("déplacé"),
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenreChangement {
    /// Le nœud (et ses descendants) existe dans B seulement.
    Cree {
        /// Le nœud et ses descendants, tels que dans B.
        contenu: SousArbre,
        /// Position dans B (liste `ordered-by user` seulement, voir la documentation du module).
        position: Option<Position>,
    },
    /// Le nœud (et ses descendants) existe dans A seulement.
    Supprime {
        /// Le nœud et ses descendants, tels que dans A.
        ancien: SousArbre,
        /// Position dans A (liste `ordered-by user` seulement).
        ancienne_position: Option<Position>,
    },
    /// La feuille existe des deux côtés avec des valeurs différentes.
    ValeurModifiee {
        /// Valeur dans A.
        avant: Valeur,
        /// Valeur dans B.
        apres: Valeur,
    },
    /// L'entrée d'une liste `ordered-by user` existe des deux côtés mais doit changer de place.
    Deplace {
        /// Position dans A.
        avant: Position,
        /// Position dans B.
        apres: Position,
    },
}

/// Un changement : où et quoi.
///
/// ```no_run
/// # fn exemple(c: &nos_data::diff::Changement) { println!("{}", c.chemin); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changement {
    /// Chemin normalisé du nœud (celui du nœud le plus haut pour `Cree` et `Supprime`).
    pub chemin: CheminDonnees,
    /// Nature du changement.
    pub genre: GenreChangement,
}

/// Décompte des changements d'une différence.
///
/// ```
/// use nos_data::diff::ResumeDifference;
///
/// assert_eq!(ResumeDifference::default().crees, 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResumeDifference {
    /// Nombre de changements `Cree`.
    pub crees: usize,
    /// Nombre de changements `Supprime`.
    pub supprimes: usize,
    /// Nombre de changements `ValeurModifiee`.
    pub modifies: usize,
    /// Nombre de changements `Deplace`.
    pub deplaces: usize,
}

/// Différence entre deux arbres : une liste de [`Changement`]s sans doublon de chemin.
///
/// `==` compare les **ensembles** de changements (l'ordre ne compte pas), ce qui rend la propriété
/// d'inversion vérifiable hors de l'exception asymétrique des feuilles `union` décrite en I9
/// (`inverse()` ne reconstitue pas l'ordre exact de `diff(b, a)`). Les tests qui vérifient l'ordre
/// lisent `changements()` sur le résultat de `diff`.
///
/// ```no_run
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees, b: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let d = nos_data::diff::diff(a, b)?;
/// println!("{} changement(s)", d.changements().len());
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct Difference {
    schema: Arc<ContexteYang>,
    changements: Vec<Changement>,
}

impl Difference {
    /// Différence vide pour ce schéma.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
    /// assert!(nos_data::diff::Difference::vide(ctx).est_vide());
    /// # }
    /// ```
    pub fn vide(schema: Arc<ContexteYang>) -> Difference {
        Difference {
            schema,
            changements: Vec::new(),
        }
    }

    /// Reconstruit une différence (par exemple relue du disque par M3) à partir de changements.
    /// L'ordre donné est conservé.
    ///
    /// Vérifie chaque changement : chemin résolu contre le schéma (erreurs de `CheminDonnees::resoudre`),
    /// genre cohérent avec le nœud (`ValeurModifiee` sur une `Feuille` seulement, `Deplace` et
    /// positions sur une entrée de liste `ordered-by user` seulement, `contenu` / `ancien` dont le
    /// chemin est celui du changement : sinon `GenreIncompatible`), valeurs conformes (`ValeurInvalide`),
    /// et unicité : `ElementDuplique` si deux changements ont le même chemin, `Conflit` si un
    /// changement porte sur un descendant d'un nœud créé ou supprimé. `SchemaDifferent` si un
    /// `SousArbre` n'a pas la même empreinte.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>, v: Vec<nos_data::diff::Changement>) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let d = nos_data::diff::Difference::depuis_changements(ctx, v)?;
    /// # let _ = d; Ok(()) }
    /// ```
    pub fn depuis_changements(
        schema: Arc<ContexteYang>,
        changements: Vec<Changement>,
    ) -> Result<Difference, ErreurDonnees> {
        let mut vus = HashSet::new();
        let mut crees_ou_supprimes: Vec<CheminDonnees> = Vec::new();

        // Première passe : vérification de l'unicité et des conflits d'ancêtres
        for c in &changements {
            if !vus.insert(&c.chemin) {
                return Err(ErreurDonnees::ElementDuplique {
                    chemin: c.chemin.clone(),
                });
            }
            for cs in &crees_ou_supprimes {
                if est_descendant_strict(&c.chemin, cs) {
                    return Err(ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "changement sur un descendant d'un nœud créé ou supprimé"
                            .to_owned(),
                    });
                }
                if est_descendant_strict(cs, &c.chemin) {
                    return Err(ErreurDonnees::Conflit {
                        chemin: cs.clone(),
                        raison: "changement sur un descendant d'un nœud créé ou supprimé"
                            .to_owned(),
                    });
                }
            }
            if matches!(
                c.genre,
                GenreChangement::Cree { .. } | GenreChangement::Supprime { .. }
            ) {
                crees_ou_supprimes.push(c.chemin.clone());
            }
        }

        // Deuxième passe : vérification contre le schéma
        for c in &changements {
            let (norm, noeud_schema) = c.chemin.resoudre(&schema)?;
            if norm != c.chemin {
                return Err(ErreurDonnees::CheminInconnu {
                    chemin: c.chemin.clone(),
                });
            }

            match &c.genre {
                GenreChangement::Cree { contenu, position } => {
                    if contenu.empreinte_schema() != schema.empreinte() {
                        return Err(ErreurDonnees::SchemaDifferent {
                            attendu: schema.empreinte(),
                            trouve: contenu.empreinte_schema(),
                        });
                    }
                    if contenu.chemin() != c.chemin {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "le chemin du sous-arbre diffère du changement".to_owned(),
                        });
                    }
                    if position.is_some() && !noeud_schema.ordonne_par_utilisateur() {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "position sur un nœud non ordonné par l'utilisateur".to_owned(),
                        });
                    }
                }
                GenreChangement::Supprime {
                    ancien,
                    ancienne_position,
                } => {
                    if ancien.empreinte_schema() != schema.empreinte() {
                        return Err(ErreurDonnees::SchemaDifferent {
                            attendu: schema.empreinte(),
                            trouve: ancien.empreinte_schema(),
                        });
                    }
                    if ancien.chemin() != c.chemin {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "le chemin du sous-arbre diffère du changement".to_owned(),
                        });
                    }
                    if ancienne_position.is_some() && !noeud_schema.ordonne_par_utilisateur() {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "position sur un nœud non ordonné par l'utilisateur".to_owned(),
                        });
                    }
                }
                GenreChangement::ValeurModifiee { avant, apres } => {
                    if noeud_schema.genre() != GenreNoeud::Feuille {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "ValeurModifiee sur un nœud qui n'est pas une feuille"
                                .to_owned(),
                        });
                    }
                    if noeud_schema.est_cle() {
                        return Err(ErreurDonnees::CleImmuable {
                            chemin: c.chemin.clone(),
                        });
                    }
                    avant
                        .conforme_a(noeud_schema)
                        .map_err(|e| avec_chemin(e, c.chemin.clone()))?;
                    apres
                        .conforme_a(noeud_schema)
                        .map_err(|e| avec_chemin(e, c.chemin.clone()))?;
                }
                GenreChangement::Deplace { avant, apres } => {
                    if !matches!(
                        noeud_schema.genre(),
                        GenreNoeud::Liste | GenreNoeud::ListeFeuilles
                    ) || !noeud_schema.ordonne_par_utilisateur()
                    {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "Deplace sur un nœud non ordonné par l'utilisateur".to_owned(),
                        });
                    }
                    if matches!(avant, Position::Premier | Position::Apres(_))
                        || matches!(apres, Position::Premier | Position::Apres(_))
                    {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: c.chemin.clone(),
                            raison: "position Premier ou Apres interdite".to_owned(),
                        });
                    }
                }
            }
        }

        Ok(Difference {
            schema,
            changements,
        })
    }

    /// Le schéma de la différence.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _ = d.schema(); }
    /// ```
    pub fn schema(&self) -> &Arc<ContexteYang> {
        &self.schema
    }

    /// Empreinte du schéma de la différence.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _ = d.empreinte_schema(); }
    /// ```
    pub fn empreinte_schema(&self) -> EmpreinteSchema {
        self.schema.empreinte()
    }

    /// Les changements, dans l'ordre de la documentation du module (pour une différence rendue par
    /// `diff`).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { for c in d.changements() { println!("{}", c.chemin); } }
    /// ```
    pub fn changements(&self) -> &[Changement] {
        &self.changements
    }

    /// `true` s'il n'y a aucun changement.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { assert_eq!(d.est_vide(), d.changements().is_empty()); }
    /// ```
    pub fn est_vide(&self) -> bool {
        self.changements.is_empty()
    }

    /// La différence inverse : applique-la à B pour retrouver A.
    ///
    /// `Cree` devient `Supprime` (`position` devient `ancienne_position`) et réciproquement ;
    /// `ValeurModifiee` échange `avant` et `apres` ; `Deplace` échange `avant` et `apres`. Les
    /// changements sont rendus dans l'ordre **inverse** de la séquence d'origine (l'ordre exact de
    /// `diff(b, a)` n'est pas reconstitué, voir `==`). Vérifie `d.inverse().inverse() == d` ; pour
    /// les feuilles `union`, I9 documente pourquoi cette inversion n'est pas toujours `diff(b, a)`.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _i = d.inverse(); }
    /// ```
    pub fn inverse(&self) -> Difference {
        let mut inv = Vec::with_capacity(self.changements.len());
        for c in self.changements.iter().rev() {
            let genre = match &c.genre {
                GenreChangement::Cree { contenu, position } => GenreChangement::Supprime {
                    ancien: contenu.clone(),
                    ancienne_position: position.clone(),
                },
                GenreChangement::Supprime {
                    ancien,
                    ancienne_position,
                } => GenreChangement::Cree {
                    contenu: ancien.clone(),
                    position: ancienne_position.clone(),
                },
                GenreChangement::ValeurModifiee { avant, apres } => {
                    GenreChangement::ValeurModifiee {
                        avant: apres.clone(),
                        apres: avant.clone(),
                    }
                }
                GenreChangement::Deplace { avant, apres } => GenreChangement::Deplace {
                    avant: apres.clone(),
                    apres: avant.clone(),
                },
            };
            inv.push(Changement {
                chemin: c.chemin.clone(),
                genre,
            });
        }
        Difference {
            schema: self.schema.clone(),
            changements: inv,
        }
    }

    /// Décompte par genre de changement.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let r = d.resume(); println!("{}", r.crees + r.supprimes); }
    /// ```
    pub fn resume(&self) -> ResumeDifference {
        let mut r = ResumeDifference::default();
        for c in &self.changements {
            match &c.genre {
                GenreChangement::Cree { .. } => r.crees += 1,
                GenreChangement::Supprime { .. } => r.supprimes += 1,
                GenreChangement::ValeurModifiee { .. } => r.modifies += 1,
                GenreChangement::Deplace { .. } => r.deplaces += 1,
            }
        }
        r
    }

    /// Chemins des changements, triés, sans doublon. Le tri est l'ordre `Ord` de `CheminDonnees`, donc
    /// **textuel** sur les valeurs de clés (`[id='10']` avant `[id='9']`).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _c = d.chemins_touches(); }
    /// ```
    pub fn chemins_touches(&self) -> Vec<CheminDonnees> {
        let mut v: Vec<CheminDonnees> = self.changements.iter().map(|c| c.chemin.clone()).collect();
        v.sort();
        v.dedup();
        v
    }

    /// Édition `<edit-config>` qui applique cette différence : ce qui sera envoyé à l'équipement.
    ///
    /// L'édition est canonique (voir `fusion.rs`) et ne contient que : les nœuds qui changent, leurs
    /// ancêtres (sans opération) et les clés des entrées de liste du chemin — rien d'autre.
    ///
    /// - `Supprime` : le nœud (une entrée de liste n'a que ses clés comme enfants) avec
    ///   `operation = Some(Effacement)` ou `Some(Retrait)` selon `suppression` ; une feuille a
    ///   `valeur: None` ; une entrée de liste de feuilles a sa `valeur`.
    /// - `Cree` : le contenu complet (ordre I5), sans opération (fusion).
    /// - `ValeurModifiee` : la feuille avec la nouvelle valeur, sans opération.
    /// - `Deplace` : l'entrée avec ses clés seules (ou sa valeur), sans opération, avec `insertion`.
    /// - Dans une liste `ordered-by user`, chaque entrée créée ou déplacée porte `insertion`
    ///   `Avant(clé ou valeur de l'entrée qui la suit dans B)` ou `Dernier`.
    ///
    /// **Ordre des enfants** d'un même nœud de l'édition : l'ordre du schéma, clés en premier (I5),
    /// comme dans un arbre ; les entrées d'une liste `ordered-by system` par clés croissantes. Deux
    /// règles particulières :
    ///
    /// - parmi les frères qui appartiennent au **même `choice`** (même `NoeudSchema::choix_parent`),
    ///   les nœuds supprimés viennent d'abord (la suppression de l'ancien cas précède la création du
    ///   nouveau, sinon le `delete` échouerait en `data-missing`), chaque groupe gardant l'ordre du
    ///   schéma ; hors de ce cas, aucune suppression n'est avancée ;
    /// - pour les entrées d'une même liste `ordered-by user` : d'abord les entrées qui ne sont ni
    ///   créées ni déplacées (supprimées ou n'ayant que des changements internes), dans l'ordre de
    ///   `changements()` ; puis les entrées créées ou déplacées dans l'ordre **inverse** de B,
    ///   c'est-à-dire en respectant la contrainte « une entrée est émise après l'entrée créée ou
    ///   déplacée qui la suit dans B » ; à contraintes égales, l'entrée la plus tardive dans
    ///   `changements()` d'abord. Chaque entrée est ainsi placée devant une entrée déjà à sa place
    ///   finale (RFC 7950 §7.8.6 : traitement un par un, dans l'ordre des éléments).
    ///
    /// Une différence vide donne une édition vide. Complexité O(taille de la différence × profondeur).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) {
    /// use nos_data::fusion::Suppression;
    /// let e = d.en_edition(Suppression::Delete);
    /// println!("{}", e.racines.len());
    /// # }
    /// ```
    pub fn en_edition(&self, suppression: Suppression) -> Edition {
        if self.est_vide() {
            return Edition::nouvelle(self.schema.clone());
        }

        let mut constructeur = ConstructeurEdition::nouveau(&self.schema, suppression);
        for (i, c) in self.changements.iter().enumerate() {
            constructeur.ajouter_changement(i, c);
        }

        constructeur.construire()
    }
}

impl PartialEq for Difference {
    /// Même empreinte de schéma et même ensemble de changements (l'ordre est ignoré ; chaque chemin
    /// n'apparaît qu'une fois).
    fn eq(&self, autre: &Difference) -> bool {
        if self.empreinte_schema() != autre.empreinte_schema() {
            return false;
        }
        if self.changements.len() != autre.changements.len() {
            return false;
        }

        let mut carte = HashMap::with_capacity(self.changements.len());
        for c in &self.changements {
            carte.insert(&c.chemin, c);
        }

        for c_autre in &autre.changements {
            match carte.get(&c_autre.chemin) {
                Some(&c_self) if c_self == c_autre => {}
                _ => return false,
            }
        }

        true
    }
}

impl Eq for Difference {}

/// Calcule la différence entre `a` (avant) et `b` (après).
///
/// Erreurs : `SchemaDifferent { attendu: empreinte de a, trouve: empreinte de b }`. Les nœuds
/// marqués « défaut » comptent comme des nœuds ordinaires. Complexité : O(n log n) sur le nombre de
/// nœuds ; pour une liste `ordered-by user`, O((n + m) · log(n + m)) (départage B1, voir
/// `trouver_plsc`). L'algorithme de plus longue sous-suite commune est libre ; le nombre de
/// `Deplace` est imposé par I10.
///
/// ```no_run
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees, b: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let d = nos_data::diff::diff(a, b)?;
/// assert_eq!(d.est_vide(), a == b);
/// # Ok(()) }
/// ```
pub fn diff(a: &ArbreDonnees, b: &ArbreDonnees) -> Result<Difference, ErreurDonnees> {
    if a.empreinte_schema() != b.empreinte_schema() {
        return Err(ErreurDonnees::SchemaDifferent {
            attendu: a.empreinte_schema(),
            trouve: b.empreinte_schema(),
        });
    }

    if a == b {
        return Ok(Difference::vide(a.schema().clone()));
    }

    let mut changements = Vec::new();
    diff_enfants(a, b, a.racines(), b.racines(), &mut changements)?;

    Ok(Difference {
        schema: a.schema().clone(),
        changements,
    })
}

fn ordonner_changements_utilisateur<'a>(changements: &[&'a Changement]) -> Vec<&'a Changement> {
    if changements.len() <= 1 {
        return changements.to_vec();
    }

    // Regrouper par parent
    let mut par_parent: HashMap<CheminDonnees, Vec<(usize, &'a Changement)>> = HashMap::new();
    for (i, c) in changements.iter().enumerate() {
        let parent = c.chemin.parent().unwrap_or_else(CheminDonnees::racine);
        par_parent.entry(parent).or_default().push((i, *c));
    }

    let mut resultat = Vec::with_capacity(changements.len());

    for (_, groupe) in par_parent {
        let n = groupe.len();
        if n == 1 {
            resultat.push(groupe[0].1);
            continue;
        }

        // Index par (nom_noeud, &predicat) -> index dans groupe
        let mut index_par_noeud: HashMap<(&str, &Predicat), usize> = HashMap::with_capacity(n);
        for (idx, (_, c)) in groupe.iter().enumerate() {
            if let Some(derniere) = c.chemin.derniere_etape() {
                index_par_noeud.insert((&derniere.nom, &derniere.predicat), idx);
            }
        }

        let mut in_degree = vec![0usize; n];
        let mut adj = vec![Vec::new(); n];

        for i in 0..n {
            let (_, ci) = groupe[i];
            let pos_ref = match &ci.genre {
                GenreChangement::Cree {
                    position: Some(Position::Avant(p) | Position::Apres(p)),
                    ..
                } => Some(p),
                GenreChangement::Deplace {
                    apres: Position::Avant(p) | Position::Apres(p),
                    ..
                } => Some(p),
                _ => None,
            };

            if let Some(pred_ref) = pos_ref
                && let Some(derniere) = ci.chemin.derniere_etape()
                && let Some(&j) = index_par_noeud.get(&(&derniere.nom as &str, pred_ref))
                && i != j
            {
                adj[j].push(i);
                in_degree[i] += 1;
            }
        }

        let mut heap = std::collections::BinaryHeap::new();
        for i in 0..n {
            if in_degree[i] == 0 {
                heap.push(std::cmp::Reverse((groupe[i].0, i)));
            }
        }

        let mut ordre_groupe = Vec::with_capacity(n);
        let mut vus = vec![false; n];

        while let Some(std::cmp::Reverse((_, u))) = heap.pop() {
            vus[u] = true;
            ordre_groupe.push(groupe[u].1);
            for &v in &adj[u] {
                in_degree[v] = in_degree[v].saturating_sub(1);
                if in_degree[v] == 0 && !vus[v] {
                    heap.push(std::cmp::Reverse((groupe[v].0, v)));
                }
            }
        }

        // Si cycle résiduel, ajouter le reste
        for i in 0..n {
            if !vus[i] {
                ordre_groupe.push(groupe[i].1);
            }
        }

        resultat.extend(ordre_groupe);
    }

    resultat
}

/// Applique `d` à `arbre`, strictement.
///
/// Les conditions sont vérifiées sur l'état **initial** de `arbre` (avant toute modification) :
/// `Supprime` : le nœud existe et son sous-arbre est égal (I6) à `ancien` ; `Cree` : le nœud n'existe
/// pas (un nœud marqué « défaut » compte comme existant) ; `ValeurModifiee` : la feuille existe et sa
/// valeur est `avant` ; `Deplace` : l'entrée existe. Sinon `Conflit { chemin, raison }`. Puis les
/// changements sont appliqués dans un ordre sûr choisi par l'implémentation (suppressions d'abord ;
/// pour une liste `ordered-by user`, les entrées créées ou déplacées dans l'ordre inverse de leur
/// séquence, voir `en_edition`). Aucun nœud n'est supprimé implicitement par la règle des choix (I3) :
/// si le résultat contenait deux cas d'un même choix : `CasMultiples`. Une position qui désigne
/// une entrée absente de l'état final : `Conflit`.
///
/// Erreurs : `SchemaDifferent` (empreintes de `arbre` et de `d`), `Conflit`, `CasMultiples`.
/// Atomique (I11) : chaque écriture est journalisée (contenu réel et marques « défaut » des nœuds
/// touchés, ordre d'origine des listes `ordered-by user` dont l'ordre change, relevé une fois par
/// liste) ; en cas d'erreur le journal est rejoué à l'envers, sans copie de l'arbre.
///
/// Complexité : O(taille de la différence × profondeur × log largeur), plus la comparaison et la
/// copie des sous-arbres supprimés, plus O(largeur) une fois par parent concerné (contrôle des
/// choix et des positions de référence) et une fois par liste utilisateur dont l'ordre change.
///
/// ```no_run
/// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, d: &nos_data::diff::Difference) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// nos_data::diff::appliquer(a, d)?;
/// # Ok(()) }
/// ```
pub fn appliquer(arbre: &mut ArbreDonnees, d: &Difference) -> Result<(), ErreurDonnees> {
    if arbre.empreinte_schema() != d.empreinte_schema() {
        return Err(ErreurDonnees::SchemaDifferent {
            attendu: arbre.empreinte_schema(),
            trouve: d.empreinte_schema(),
        });
    }

    if d.est_vide() {
        return Ok(());
    }

    // 1. Validation stricte sur l'état initial
    for c in &d.changements {
        match &c.genre {
            GenreChangement::Supprime { ancien, .. } => {
                let _vue = arbre
                    .obtenir(&c.chemin)
                    .ok_or_else(|| ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "le nœud à supprimer n'existe pas".to_owned(),
                    })?;
                let sa = arbre
                    .sous_arbre(&c.chemin)
                    .ok_or_else(|| ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "impossible d'extraire le sous-arbre".to_owned(),
                    })?;
                if &sa != ancien {
                    return Err(ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "le sous-arbre actuel diffère de l'état attendu".to_owned(),
                    });
                }
            }
            GenreChangement::Cree { position, .. } => {
                if arbre.obtenir(&c.chemin).is_some() {
                    return Err(ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "le nœud à créer existe déjà".to_owned(),
                    });
                }
                if let Some(Position::Avant(pred) | Position::Apres(pred)) = position
                    && let Some(derniere) = c.chemin.derniere_etape()
                    && derniere.predicat == *pred
                {
                    let attr = if matches!(pred, Predicat::Valeur(_)) {
                        "value"
                    } else {
                        "key"
                    };
                    return Err(ErreurDonnees::AttributInvalide {
                        chemin: c.chemin.clone(),
                        attribut: attr.to_owned(),
                        valeur: texte_predicat(pred),
                    });
                }
            }
            GenreChangement::ValeurModifiee { avant, .. } => {
                let vue = arbre
                    .obtenir(&c.chemin)
                    .ok_or_else(|| ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "la feuille à modifier n'existe pas".to_owned(),
                    })?;
                if vue.schema().est_cle() {
                    return Err(ErreurDonnees::CleImmuable {
                        chemin: c.chemin.clone(),
                    });
                }
                if !vue
                    .valeur()
                    .is_some_and(|actuel| egales_pour_noeud(vue.schema(), actuel, avant))
                {
                    return Err(ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "la valeur actuelle diffère de la valeur attendue".to_owned(),
                    });
                }
            }
            GenreChangement::Deplace { apres, .. } => {
                if arbre.obtenir(&c.chemin).is_none() {
                    return Err(ErreurDonnees::Conflit {
                        chemin: c.chemin.clone(),
                        raison: "l'entrée à déplacer n'existe pas".to_owned(),
                    });
                }
                if let Position::Avant(pred) | Position::Apres(pred) = apres
                    && let Some(derniere) = c.chemin.derniere_etape()
                    && derniere.predicat == *pred
                {
                    let attr = if matches!(pred, Predicat::Valeur(_)) {
                        "value"
                    } else {
                        "key"
                    };
                    return Err(ErreurDonnees::AttributInvalide {
                        chemin: c.chemin.clone(),
                        attribut: attr.to_owned(),
                        valeur: texte_predicat(pred),
                    });
                }
            }
        }
    }

    // 2. Choix (I3) : `appliquer` n'efface jamais un nœud implicitement. Sous chaque parent où un
    //    nœud d'un `case` est créé, les enfants qui restent (non supprimés) et les nœuds créés ne
    //    doivent pas occuper deux cas d'un même choix (choix imbriqués compris). Les enfants d'un
    //    parent (premier niveau compris) sont lus une seule fois.
    let schema_arc = arbre.schema().clone();
    let supprimes_set: HashSet<CheminDonnees> = d
        .changements
        .iter()
        .filter(|c| matches!(c.genre, GenreChangement::Supprime { .. }))
        .map(|c| c.chemin.clone())
        .collect();

    let mut chaines_crees: HashMap<CheminDonnees, Vec<Vec<(u32, u32)>>> = HashMap::new();
    for c in &d.changements {
        if let GenreChangement::Cree { .. } = c.genre {
            let (_, noeud_schema) = c.chemin.resoudre(&schema_arc)?;
            let chaine = chaine_des_cas(noeud_schema);
            if !chaine.is_empty() {
                let parent = c.chemin.parent().unwrap_or_else(CheminDonnees::racine);
                chaines_crees.entry(parent).or_default().push(chaine);
            }
        }
    }
    for (parent, crees) in &chaines_crees {
        let mut occupes: HashMap<u32, u32> = HashMap::new();
        let mut par_schema: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        let mut restants: Vec<Vec<(u32, u32)>> = Vec::new();
        for enfant in enfants_de(arbre, parent) {
            let chaine = par_schema
                .entry(enfant.schema().id().rang())
                .or_insert_with(|| chaine_des_cas(enfant.schema()));
            if !chaine.is_empty() && !supprimes_set.contains(&enfant.chemin()) {
                restants.push(chaine.clone());
            }
        }
        for chaine in restants.iter().chain(crees) {
            for &(choix, cas) in chaine {
                if *occupes.entry(choix).or_insert(cas) != cas {
                    return Err(ErreurDonnees::CasMultiples {
                        chemin: parent.clone(),
                    });
                }
            }
        }
    }

    // 3. Vérification des positions de référence dans l'état final (une lecture des enfants par
    //    parent concerné).
    let mut creations_par_parent: HashMap<CheminDonnees, HashSet<(String, Predicat)>> =
        HashMap::new();
    for c in &d.changements {
        if let GenreChangement::Cree { .. } = c.genre {
            let parent_ch = c.chemin.parent().unwrap_or_else(CheminDonnees::racine);
            if let Some(derniere) = c.chemin.derniere_etape() {
                creations_par_parent
                    .entry(parent_ch)
                    .or_default()
                    .insert((derniere.nom.clone(), derniere.predicat.clone()));
            }
        }
    }

    let mut entrees_finales_par_parent: HashMap<CheminDonnees, HashSet<(String, Predicat)>> =
        HashMap::new();
    for c in &d.changements {
        let pos_ref = match &c.genre {
            GenreChangement::Cree {
                position: Some(Position::Avant(pred) | Position::Apres(pred)),
                ..
            } => Some(pred),
            GenreChangement::Deplace {
                apres: Position::Avant(pred) | Position::Apres(pred),
                ..
            } => Some(pred),
            _ => None,
        };

        if pos_ref.is_some() {
            let parent_ch = c.chemin.parent().unwrap_or_else(CheminDonnees::racine);
            entrees_finales_par_parent.entry(parent_ch).or_default();
        }
    }

    for (parent_ch, set) in &mut entrees_finales_par_parent {
        for e in enfants_de(arbre, parent_ch) {
            if !supprimes_set.contains(&e.chemin()) {
                let et = e.etape();
                set.insert((et.nom, et.predicat));
            }
        }
        if let Some(crees) = creations_par_parent.get(parent_ch) {
            set.extend(crees.iter().cloned());
        }
    }

    for c in &d.changements {
        let pos_ref = match &c.genre {
            GenreChangement::Cree {
                position: Some(Position::Avant(pred)),
                ..
            } => Some(pred),
            GenreChangement::Deplace {
                apres: Position::Avant(pred),
                ..
            } => Some(pred),
            _ => None,
        };

        if let Some(pred) = pos_ref {
            let parent_ch = c.chemin.parent().unwrap_or_else(CheminDonnees::racine);
            let nom = c
                .chemin
                .derniere_etape()
                .map(|e| e.nom.clone())
                .unwrap_or_default();
            if let Some(set) = entrees_finales_par_parent.get(&parent_ch)
                && !set.contains(&(nom, pred.clone()))
            {
                return Err(ErreurDonnees::Conflit {
                    chemin: c.chemin.clone(),
                    raison: "l'entrée de référence pour l'insertion n'existe pas dans l'état final"
                        .to_owned(),
                });
            }
        }
    }

    // 4. Application, chaque écriture étant journalisée (voir `fusion::ArbreJournalise` : contenu
    //    réel et marques « défaut » des nœuds touchés, ordre d'origine des listes utilisateur).
    let mut supprimes: Vec<&Changement> = d
        .changements
        .iter()
        .filter(|c| matches!(c.genre, GenreChangement::Supprime { .. }))
        .collect();
    supprimes.sort_by_key(|c| std::cmp::Reverse(c.chemin.etapes().len()));

    let mut utilisateur_changements: Vec<&Changement> = Vec::new();
    let mut autres_creations: Vec<&Changement> = Vec::new();
    for c in &d.changements {
        match &c.genre {
            GenreChangement::Cree {
                position: Some(_), ..
            }
            | GenreChangement::Deplace { .. } => utilisateur_changements.push(c),
            GenreChangement::Cree { position: None, .. } => autres_creations.push(c),
            _ => {}
        }
    }
    let utilisateur_ordonne = ordonner_changements_utilisateur(&utilisateur_changements);

    let mut journal = ArbreJournalise::nouveau(arbre);
    let resultat = executer_changements(
        &mut journal,
        &supprimes,
        &d.changements,
        &autres_creations,
        &utilisateur_ordonne,
    );
    match resultat {
        Ok(()) => {
            journal.valider();
            Ok(())
        }
        Err(e) => {
            journal.abandonner();
            Err(e)
        }
    }
}

/// Étape 4 de [`appliquer`] : suppressions, valeurs, créations, puis listes utilisateur.
fn executer_changements(
    journal: &mut ArbreJournalise<'_>,
    supprimes: &[&Changement],
    tous: &[Changement],
    autres_creations: &[&Changement],
    utilisateur_ordonne: &[&Changement],
) -> Result<(), ErreurDonnees> {
    for c in supprimes {
        journal.supprimer(&c.chemin)?;
    }
    for c in tous {
        if let GenreChangement::ValeurModifiee { apres, .. } = &c.genre {
            journal.definir_feuille(&c.chemin, apres.clone())?;
        }
    }
    for c in autres_creations {
        if let GenreChangement::Cree { contenu, .. } = &c.genre {
            journal.greffer(&c.chemin, contenu.clone())?;
        }
    }
    for c in utilisateur_ordonne {
        match &c.genre {
            GenreChangement::Cree { contenu, position } => {
                journal.greffer(&c.chemin, contenu.clone())?;
                if let Some(pos) = position
                    && *pos != Position::Dernier
                {
                    journal.placer(&c.chemin, pos.clone())?;
                }
            }
            GenreChangement::Deplace { apres, .. } => {
                journal.placer(&c.chemin, apres.clone())?;
            }
            _ => {}
        }
    }
    Ok(())
}

// -------------------------------------------------------------------------------------------------
// Comparaison et parcours de deux arbres
// -------------------------------------------------------------------------------------------------

/// Clé de tri des instances pour le départage lexicographique.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CleTri(Vec<Valeur>);

fn comparer_cles(noeud: NoeudSchema<'_>, a: &CleTri, b: &CleTri) -> std::cmp::Ordering {
    let schemas = match noeud.genre() {
        GenreNoeud::Liste => noeud.cles(),
        GenreNoeud::ListeFeuilles => vec![noeud],
        _ => Vec::new(),
    };
    for ((va, vb), schema_cle) in a.0.iter().zip(&b.0).zip(schemas) {
        if egales_pour_noeud(schema_cle, va, vb) {
            continue;
        }
        let ordre = va.cmp(vb);
        if ordre != std::cmp::Ordering::Equal {
            return ordre;
        }
    }
    a.0.len().cmp(&b.0.len())
}

fn cle_tri_normalisee(vue: &VueNoeud<'_>, noeud: NoeudSchema<'_>) -> CleTri {
    let mut cle = extraire_cle_tri(vue, noeud);
    let schemas = match noeud.genre() {
        GenreNoeud::Liste => noeud.cles(),
        GenreNoeud::ListeFeuilles => vec![noeud],
        _ => Vec::new(),
    };
    for (valeur, schema_cle) in cle.0.iter_mut().zip(schemas) {
        *valeur = normaliser_cle_union(schema_cle, valeur);
    }
    cle
}

fn normaliser_cle_union(schema: NoeudSchema<'_>, valeur: &Valeur) -> Valeur {
    if schema
        .type_feuille()
        .is_some_and(|type_feuille| type_feuille.genre() == nos_yang::schema::GenreType::Union)
        && let Ok(canonique) = schema.canoniser(&valeur.canonique())
    {
        Valeur::Chaine(canonique.texte)
    } else {
        valeur.clone()
    }
}

fn extraire_cle_tri(vue: &VueNoeud<'_>, noeud_schema: NoeudSchema<'_>) -> CleTri {
    match noeud_schema.genre() {
        GenreNoeud::Liste => {
            let cles = noeud_schema.cles();
            let mut vals = Vec::with_capacity(cles.len());
            for cle_schema in cles {
                if let Some(enfant) = vue.enfant(&Etape::simple(None, cle_schema.nom()))
                    && let Some(v) = enfant.valeur()
                {
                    vals.push(v.clone());
                }
            }
            CleTri(vals)
        }
        GenreNoeud::ListeFeuilles => {
            if let Some(v) = vue.valeur() {
                CleTri(vec![v.clone()])
            } else {
                CleTri(Vec::new())
            }
        }
        _ => CleTri(Vec::new()),
    }
}

const LIMITE_CLES: u64 = 1 << 32;

fn rang_de_cle(noeud: NoeudSchema<'_>) -> Option<usize> {
    if !noeud.est_cle() {
        return None;
    }
    noeud
        .parent_donnees()?
        .cles()
        .iter()
        .position(|cle| *cle == noeud)
}

fn ordre_schema(noeud: NoeudSchema<'_>) -> u64 {
    match rang_de_cle(noeud) {
        Some(rang) => rang as u64,
        None => LIMITE_CLES + u64::from(noeud.id().rang()),
    }
}

fn calculer_position_dans_liste(nodes: &[VueNoeud<'_>], idx: usize) -> Position {
    if idx + 1 >= nodes.len() {
        Position::Dernier
    } else {
        Position::Avant(nodes[idx + 1].etape().predicat)
    }
}

fn est_descendant_strict(parent: &CheminDonnees, descendant: &CheminDonnees) -> bool {
    let ep = parent.etapes();
    let ed = descendant.etapes();
    ed.len() > ep.len() && ed.starts_with(ep)
}

fn avec_chemin(e: ErreurDonnees, ch: CheminDonnees) -> ErreurDonnees {
    match e {
        ErreurDonnees::ValeurInvalide {
            raison,
            valeur,
            etiquette_app,
            ..
        } => ErreurDonnees::ValeurInvalide {
            chemin: ch,
            raison,
            valeur,
            etiquette_app,
        },
        autre => autre,
    }
}

/// Différence récursive entre les enfants de deux nœuds (ou les racines).
fn diff_enfants(
    a: &ArbreDonnees,
    b: &ArbreDonnees,
    enfants_a: Vec<VueNoeud<'_>>,
    enfants_b: Vec<VueNoeud<'_>>,
    changements: &mut Vec<Changement>,
) -> Result<(), ErreurDonnees> {
    let groupes_a = grouper_par_noeud_schema(enfants_a);
    let groupes_b = grouper_par_noeud_schema(enfants_b);

    let mut ia = 0;
    let mut ib = 0;

    while ia < groupes_a.len() && ib < groupes_b.len() {
        let (schema_a, ref nodes_a) = groupes_a[ia];
        let (schema_b, ref nodes_b) = groupes_b[ib];

        let ord_a = ordre_schema(schema_a);
        let ord_b = ordre_schema(schema_b);

        if ord_a < ord_b {
            // Le schéma existe dans A seulement -> suppression
            for (idx, na) in nodes_a.iter().enumerate() {
                let pos = if schema_a.ordonne_par_utilisateur() {
                    Some(calculer_position_dans_liste(nodes_a, idx))
                } else {
                    None
                };
                if let Some(ancien) = a.sous_arbre(&na.chemin()) {
                    changements.push(Changement {
                        chemin: na.chemin(),
                        genre: GenreChangement::Supprime {
                            ancien,
                            ancienne_position: pos,
                        },
                    });
                }
            }
            ia += 1;
        } else if ord_b < ord_a {
            // Le schéma existe dans B seulement -> création
            for (idx, nb) in nodes_b.iter().enumerate() {
                let pos = if schema_b.ordonne_par_utilisateur() {
                    Some(calculer_position_dans_liste(nodes_b, idx))
                } else {
                    None
                };
                if let Some(contenu) = b.sous_arbre(&nb.chemin()) {
                    changements.push(Changement {
                        chemin: nb.chemin(),
                        genre: GenreChangement::Cree {
                            contenu,
                            position: pos,
                        },
                    });
                }
            }
            ib += 1;
        } else {
            // Le même nœud de schéma existe dans les deux
            diff_groupe_schema(a, b, schema_a, nodes_a, nodes_b, changements)?;
            ia += 1;
            ib += 1;
        }
    }

    while ia < groupes_a.len() {
        let (schema_a, ref nodes_a) = groupes_a[ia];
        for (idx, na) in nodes_a.iter().enumerate() {
            let pos = if schema_a.ordonne_par_utilisateur() {
                Some(calculer_position_dans_liste(nodes_a, idx))
            } else {
                None
            };
            if let Some(ancien) = a.sous_arbre(&na.chemin()) {
                changements.push(Changement {
                    chemin: na.chemin(),
                    genre: GenreChangement::Supprime {
                        ancien,
                        ancienne_position: pos,
                    },
                });
            }
        }
        ia += 1;
    }

    while ib < groupes_b.len() {
        let (schema_b, ref nodes_b) = groupes_b[ib];
        for (idx, nb) in nodes_b.iter().enumerate() {
            let pos = if schema_b.ordonne_par_utilisateur() {
                Some(calculer_position_dans_liste(nodes_b, idx))
            } else {
                None
            };
            if let Some(contenu) = b.sous_arbre(&nb.chemin()) {
                changements.push(Changement {
                    chemin: nb.chemin(),
                    genre: GenreChangement::Cree {
                        contenu,
                        position: pos,
                    },
                });
            }
        }
        ib += 1;
    }

    Ok(())
}

fn grouper_par_noeud_schema<'a>(
    enfants: Vec<VueNoeud<'a>>,
) -> Vec<(NoeudSchema<'a>, Vec<VueNoeud<'a>>)> {
    let mut groupes: Vec<(NoeudSchema<'a>, Vec<VueNoeud<'a>>)> = Vec::new();
    for e in enfants {
        let s = e.schema();
        if let Some((dernier_schema, liste)) = groupes.last_mut()
            && *dernier_schema == s
        {
            liste.push(e);
            continue;
        }
        groupes.push((s, vec![e]));
    }
    groupes
}

/// Différence pour un groupe d'instances d'un même nœud de schéma.
fn diff_groupe_schema(
    a: &ArbreDonnees,
    b: &ArbreDonnees,
    schema: NoeudSchema<'_>,
    nodes_a: &[VueNoeud<'_>],
    nodes_b: &[VueNoeud<'_>],
    changements: &mut Vec<Changement>,
) -> Result<(), ErreurDonnees> {
    match schema.genre() {
        GenreNoeud::Feuille => {
            if let (Some(na), Some(nb)) = (nodes_a.first(), nodes_b.first())
                && let (Some(v_a), Some(v_b)) = (na.valeur(), nb.valeur())
                && !egales_pour_diff(schema, v_a, v_b)
            {
                changements.push(Changement {
                    chemin: nb.chemin(),
                    genre: GenreChangement::ValeurModifiee {
                        avant: v_a.clone(),
                        apres: v_b.clone(),
                    },
                });
            }
        }
        GenreNoeud::Conteneur { presence } => {
            if let (Some(na), Some(nb)) = (nodes_a.first(), nodes_b.first()) {
                let _ = presence;
                diff_enfants(a, b, na.enfants(), nb.enfants(), changements)?;
            }
        }
        GenreNoeud::Liste | GenreNoeud::ListeFeuilles => {
            if schema.ordonne_par_utilisateur() {
                diff_liste_utilisateur(a, b, schema, nodes_a, nodes_b, changements)?;
            } else {
                diff_liste_systeme(a, b, schema, nodes_a, nodes_b, changements)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Compare une feuille dans le sens A → B du diff.
///
/// Une chaîne JSON cible la branche `string` d'une union même si une autre branche accepte le même
/// texte. Cette demande de représentation doit donc être propagée comme `ValeurModifiee`. Dans le
/// sens inverse, une valeur chaîne relue ensuite comme branche non-chaîne (par exemple XML) est la
/// même donnée et ne produit aucun diff. Les clés de listes gardent la comparaison canonique
/// symétrique `egales_pour_noeud`, car leur identité ne dépend pas de la branche lexicalement relue.
fn egales_pour_diff(noeud: NoeudSchema<'_>, a: &Valeur, b: &Valeur) -> bool {
    if a == b {
        return true;
    }
    if !noeud
        .type_feuille()
        .is_some_and(|t| t.genre() == nos_yang::schema::GenreType::Union)
    {
        return false;
    }

    let Ok(canonique_a) = noeud.canoniser(&a.canonique()) else {
        return false;
    };
    let Ok(canonique_b) = noeud.canoniser(&b.canonique()) else {
        return false;
    };
    if canonique_a.texte != canonique_b.texte {
        return false;
    }

    !(matches!(b, Valeur::Chaine(_)) && !matches!(a, Valeur::Chaine(_)))
}

/// Différence d'une liste ou liste de feuilles `ordered-by system`.
fn diff_liste_systeme(
    a: &ArbreDonnees,
    b: &ArbreDonnees,
    schema: NoeudSchema<'_>,
    nodes_a: &[VueNoeud<'_>],
    nodes_b: &[VueNoeud<'_>],
    changements: &mut Vec<Changement>,
) -> Result<(), ErreurDonnees> {
    let mut tries_a: Vec<_> = nodes_a
        .iter()
        .map(|vue| (cle_tri_normalisee(vue, schema), vue))
        .collect();
    let mut tries_b: Vec<_> = nodes_b
        .iter()
        .map(|vue| (cle_tri_normalisee(vue, schema), vue))
        .collect();
    tries_a.sort_by(|(cle_a, _), (cle_b, _)| comparer_cles(schema, cle_a, cle_b));
    tries_b.sort_by(|(cle_a, _), (cle_b, _)| comparer_cles(schema, cle_a, cle_b));

    let mut ia = 0;
    let mut ib = 0;

    while ia < tries_a.len() && ib < tries_b.len() {
        let (cle_a, na) = &tries_a[ia];
        let (cle_b, nb) = &tries_b[ib];

        match comparer_cles(schema, cle_a, cle_b) {
            std::cmp::Ordering::Less => {
                if let Some(ancien) = a.sous_arbre(&na.chemin()) {
                    changements.push(Changement {
                        chemin: na.chemin(),
                        genre: GenreChangement::Supprime {
                            ancien,
                            ancienne_position: None,
                        },
                    });
                }
                ia += 1;
            }
            std::cmp::Ordering::Greater => {
                if let Some(contenu) = b.sous_arbre(&nb.chemin()) {
                    changements.push(Changement {
                        chemin: nb.chemin(),
                        genre: GenreChangement::Cree {
                            contenu,
                            position: None,
                        },
                    });
                }
                ib += 1;
            }
            std::cmp::Ordering::Equal => {
                if schema.genre() == GenreNoeud::Liste {
                    diff_enfants(a, b, na.enfants(), nb.enfants(), changements)?;
                }
                ia += 1;
                ib += 1;
            }
        }
    }

    while ia < tries_a.len() {
        let na = tries_a[ia].1;
        if let Some(ancien) = a.sous_arbre(&na.chemin()) {
            changements.push(Changement {
                chemin: na.chemin(),
                genre: GenreChangement::Supprime {
                    ancien,
                    ancienne_position: None,
                },
            });
        }
        ia += 1;
    }

    while ib < tries_b.len() {
        let nb = tries_b[ib].1;
        if let Some(contenu) = b.sous_arbre(&nb.chemin()) {
            changements.push(Changement {
                chemin: nb.chemin(),
                genre: GenreChangement::Cree {
                    contenu,
                    position: None,
                },
            });
        }
        ib += 1;
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct EntreeCommune {
    predicat: Predicat,
    cle: CleTri,
    idx_a: usize,
}

/// Différence d'une liste ou liste de feuilles `ordered-by user`.
fn diff_liste_utilisateur(
    a: &ArbreDonnees,
    b: &ArbreDonnees,
    schema: NoeudSchema<'_>,
    nodes_a: &[VueNoeud<'_>],
    nodes_b: &[VueNoeud<'_>],
    changements: &mut Vec<Changement>,
) -> Result<(), ErreurDonnees> {
    let mut map_a: HashMap<Predicat, usize> = HashMap::with_capacity(nodes_a.len());
    for (i, na) in nodes_a.iter().enumerate() {
        map_a.insert(na.etape().predicat, i);
    }

    let mut set_b: HashSet<Predicat> = HashSet::with_capacity(nodes_b.len());
    for nb in nodes_b {
        set_b.insert(nb.etape().predicat);
    }

    let mut communs_b = Vec::new();
    for nb in nodes_b {
        let pred = nb.etape().predicat;
        if let Some(&ia) = map_a.get(&pred) {
            communs_b.push(EntreeCommune {
                predicat: pred,
                cle: extraire_cle_tri(nb, schema),
                idx_a: ia,
            });
        }
    }

    // 1. Calcul de la PLSC avec départage symétrique
    let plsc = trouver_plsc(&communs_b);

    // 2. Rapprochement des nœuds supprimés par ancres dans A
    // L'ancre est la dernière entrée de A qui précède et qui existe dans B
    let mut ancres_supprimes: HashMap<Option<Predicat>, Vec<usize>> = HashMap::new();
    let mut ancre_courante: Option<Predicat> = None;

    for (ia, na) in nodes_a.iter().enumerate() {
        let pred = na.etape().predicat;
        if set_b.contains(&pred) {
            ancre_courante = Some(pred);
        } else {
            ancres_supprimes
                .entry(ancre_courante.clone())
                .or_default()
                .push(ia);
        }
    }

    // 3. Émission dans l'ordre strict de la documentation
    // D'abord les entrées supprimées n'ayant aucune ancre commune qui les précède dans A
    if let Some(supps_tete) = ancres_supprimes.get(&None) {
        for &ia in supps_tete {
            let na = &nodes_a[ia];
            let pos_a = calculer_position_dans_liste(nodes_a, ia);
            if let Some(ancien) = a.sous_arbre(&na.chemin()) {
                changements.push(Changement {
                    chemin: na.chemin(),
                    genre: GenreChangement::Supprime {
                        ancien,
                        ancienne_position: Some(pos_a),
                    },
                });
            }
        }
    }

    // Ensuite parcours dans l'ordre de B
    for (ib, nb) in nodes_b.iter().enumerate() {
        let pred_b = nb.etape().predicat;
        if let Some(&ia) = map_a.get(&pred_b) {
            let na = &nodes_a[ia];
            // Entrée commune : déplacée si hors de la PLSC
            if !plsc.contains(&pred_b) {
                let pos_a = calculer_position_dans_liste(nodes_a, ia);
                let pos_b = calculer_position_dans_liste(nodes_b, ib);
                changements.push(Changement {
                    chemin: nb.chemin(),
                    genre: GenreChangement::Deplace {
                        avant: pos_a,
                        apres: pos_b,
                    },
                });
            }
            // Changements internes de l'entrée
            if schema.genre() == GenreNoeud::Liste {
                diff_enfants(a, b, na.enfants(), nb.enfants(), changements)?;
            }
            // Suppressions rattachées à cette ancre
            if let Some(supps) = ancres_supprimes.get(&Some(pred_b)) {
                for &ia_supp in supps {
                    let na_supp = &nodes_a[ia_supp];
                    let pos_a = calculer_position_dans_liste(nodes_a, ia_supp);
                    if let Some(ancien) = a.sous_arbre(&na_supp.chemin()) {
                        changements.push(Changement {
                            chemin: na_supp.chemin(),
                            genre: GenreChangement::Supprime {
                                ancien,
                                ancienne_position: Some(pos_a),
                            },
                        });
                    }
                }
            }
        } else {
            // Entrée créée dans B
            let pos_b = calculer_position_dans_liste(nodes_b, ib);
            if let Some(contenu) = b.sous_arbre(&nb.chemin()) {
                changements.push(Changement {
                    chemin: nb.chemin(),
                    genre: GenreChangement::Cree {
                        contenu,
                        position: Some(pos_b),
                    },
                });
            }
        }
    }

    Ok(())
}

/// Entrées qui ne bougent pas : la plus longue sous-suite commune choisie par la règle B1.
///
/// `communs_b` donne, dans l'ordre de B, les entrées présentes des deux côtés avec leur rang dans
/// A (`idx_a`, deux à deux différents). Une sous-suite commune est une sous-suite de `communs_b`
/// dont les `idx_a` croissent. Parmi celles de longueur maximale, on rend celle dont l'ensemble
/// des clés, trié, est le plus petit lexicographiquement (B1).
///
/// Méthode, O(n log n) :
///
/// 1. `fin[i]` (longueur de la plus longue sous-suite qui finit par `i`) et `debut[i]` (qui commence
///    par `i`) par la méthode des « piles » de patience, avec recherche dichotomique ;
/// 2. `i` est sur une sous-suite maximale (longueur `L`) si et seulement si
///    `fin[i] + debut[i] - 1 == L`, et il y occupe alors toujours le rang `fin[i]` : on range ces
///    entrées en `L` couches. Dans une couche, l'ordre de B fait décroître `idx_a` ;
/// 3. on prend les entrées par clé croissante ; une entrée est gardée si elle est compatible avec
///    les entrées déjà gardées. C'est exact : la plus petite clé compatible est forcément dans
///    l'ensemble minimal (un ensemble qui ne la contient pas a, au premier écart, une clé plus
///    grande). Les entrées compatibles d'une couche forment un intervalle de cette couche ; garder
///    une entrée réduit son intervalle à elle seule, puis on propage vers les couches voisines
///    (successeurs vers le haut, prédécesseurs vers le bas), en s'arrêtant dès qu'un intervalle ne
///    change plus. Chaque pas de propagation qui continue réduit un intervalle d'au moins une
///    entrée : au total O(n) pas, chacun en O(log n).
fn trouver_plsc(communs_b: &[EntreeCommune]) -> HashSet<Predicat> {
    let rangs: Vec<usize> = communs_b.iter().map(|c| c.idx_a).collect();
    let mut par_cle: Vec<usize> = (0..communs_b.len()).collect();
    par_cle.sort_by(|&i, &j| communs_b[i].cle.cmp(&communs_b[j].cle).then(i.cmp(&j)));
    plsc_b1(&rangs, &par_cle)
        .into_iter()
        .map(|i| communs_b[i].predicat.clone())
        .collect()
}

/// Cœur de [`trouver_plsc`] : `a` (valeurs deux à deux différentes) et `par_cle` (les indices de
/// `a` par clé croissante). Rend les indices gardés.
fn plsc_b1(a: &[usize], par_cle: &[usize]) -> Vec<usize> {
    let n = a.len();
    if n == 0 {
        return Vec::new();
    }

    // 1. Longueurs de la plus longue sous-suite croissante qui finit (resp. commence) en i.
    let mut fin = vec![0usize; n];
    let mut piles: Vec<usize> = Vec::new();
    for (i, &x) in a.iter().enumerate() {
        let p = piles.partition_point(|&t| t < x);
        if p == piles.len() {
            piles.push(x);
        } else {
            piles[p] = x;
        }
        fin[i] = p + 1;
    }
    let l = piles.len();
    let mut debut = vec![0usize; n];
    // De droite à gauche : on cherche une suite décroissante, donc croissante sur `MAX - x`.
    let mut piles: Vec<usize> = Vec::new();
    for i in (0..n).rev() {
        let x = usize::MAX - a[i];
        let p = piles.partition_point(|&t| t < x);
        if p == piles.len() {
            piles.push(x);
        } else {
            piles[p] = x;
        }
        debut[i] = p + 1;
    }

    // 2. Couches des entrées qui sont sur une sous-suite maximale.
    let mut couches: Vec<Vec<usize>> = vec![Vec::new(); l];
    let mut rang_couche = vec![usize::MAX; n];
    for i in 0..n {
        if fin[i] + debut[i] == l + 1 {
            let k = fin[i] - 1;
            rang_couche[i] = couches[k].len();
            couches[k].push(i);
        }
    }

    // 3. Intervalles d'entrées encore compatibles, couche par couche.
    let mut bas: Vec<usize> = vec![0; l];
    let mut haut: Vec<usize> = couches.iter().map(|c| c.len().saturating_sub(1)).collect();
    let mut fixee = vec![false; l];
    let mut restantes = l;

    for &y in par_cle {
        if restantes == 0 {
            break;
        }
        let r = rang_couche[y];
        if r == usize::MAX {
            continue;
        }
        let k = fin[y] - 1;
        if fixee[k] || r < bas[k] || r > haut[k] {
            continue;
        }
        fixee[k] = true;
        restantes -= 1;
        bas[k] = r;
        haut[k] = r;

        // Vers le haut : successeurs de l'intervalle de la couche j - 1 dans la couche j.
        for j in k + 1..l {
            let prec = &couches[j - 1];
            let x_bas = prec[bas[j - 1]];
            let x_haut = prec[haut[j - 1]];
            let c = &couches[j];
            // Successeurs de x : plus loin dans B (préfixe exclu) et plus loin dans A (préfixe).
            let g = c.partition_point(|&z| z <= x_bas);
            let d = c.partition_point(|&z| a[z] > a[x_haut]).saturating_sub(1);
            let (nb, nh) = (bas[j].max(g), haut[j].min(d));
            if (nb, nh) == (bas[j], haut[j]) {
                break;
            }
            bas[j] = nb;
            haut[j] = nh;
        }
        // Vers le bas : prédécesseurs de l'intervalle de la couche j + 1 dans la couche j.
        for j in (0..k).rev() {
            let suiv = &couches[j + 1];
            let z_bas = suiv[bas[j + 1]];
            let z_haut = suiv[haut[j + 1]];
            let c = &couches[j];
            let g = c.partition_point(|&x| a[x] > a[z_bas]);
            let d = c.partition_point(|&x| x < z_haut).saturating_sub(1);
            let (nb, nh) = (bas[j].max(g), haut[j].min(d));
            if (nb, nh) == (bas[j], haut[j]) {
                break;
            }
            bas[j] = nb;
            haut[j] = nh;
        }
    }

    couches
        .iter()
        .zip(&bas)
        .filter_map(|(c, &b)| c.get(b).copied())
        .collect()
}

// -------------------------------------------------------------------------------------------------
// Construction de l'édition canonique
// -------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct NoeudEditionInterne {
    chemin: CheminDonnees,
    valeur: Option<Valeur>,
    operation: Option<GenreOperation>,
    insertion: Option<Insertion>,
    est_supprime: bool,
    ordre_changement: usize,
    ordre_arbre: usize,
    enfants: HashMap<CheminDonnees, NoeudEditionInterne>,
}

impl NoeudEditionInterne {
    fn nouveau(chemin: CheminDonnees) -> Self {
        NoeudEditionInterne {
            chemin,
            valeur: None,
            operation: None,
            insertion: None,
            est_supprime: false,
            ordre_changement: usize::MAX,
            ordre_arbre: 0,
            enfants: HashMap::new(),
        }
    }
}

fn ajouter_cles_si_liste(schema: &ContexteYang, noeud: &mut NoeudEditionInterne) {
    if let Ok((_, noeud_schema)) = noeud.chemin.resoudre(schema)
        && noeud_schema.genre() == GenreNoeud::Liste
        && let Some(derniere) = noeud.chemin.derniere_etape()
        && let Predicat::Cles(ref kvs) = derniere.predicat
    {
        for cle_schema in noeud_schema.cles() {
            let cle_chemin = noeud
                .chemin
                .joindre(Etape::simple(Some(cle_schema.module()), cle_schema.nom()));
            if noeud.enfants.contains_key(&cle_chemin) {
                continue;
            }
            if let Some((_, val_str)) = kvs.iter().find(|(k, _)| k == cle_schema.nom())
                && let Ok(val) = Valeur::depuis_lexical(cle_schema, val_str)
            {
                noeud
                    .enfants
                    .entry(cle_chemin.clone())
                    .or_insert_with(|| NoeudEditionInterne {
                        chemin: cle_chemin,
                        valeur: Some(val),
                        operation: None,
                        insertion: None,
                        est_supprime: false,
                        ordre_changement: usize::MAX,
                        ordre_arbre: 0,
                        enfants: HashMap::new(),
                    });
            }
        }
    }
}

fn index_changement_min(e: &NoeudEditionInterne) -> usize {
    let mut min = e.ordre_changement;
    for enf in e.enfants.values() {
        min = min.min(index_changement_min(enf));
    }
    min
}

fn importer_contenu(dest: &mut NoeudEditionInterne, vue: VueNoeud<'_>, compteur: &mut usize) {
    dest.valeur = vue.valeur().cloned();
    for enf in vue.enfants() {
        let mut enf_dest = NoeudEditionInterne::nouveau(enf.chemin());
        *compteur += 1;
        enf_dest.ordre_arbre = *compteur;
        importer_contenu(&mut enf_dest, enf, compteur);
        dest.enfants.insert(enf.chemin(), enf_dest);
    }
}

fn cle_tri_edition(noeud: &NoeudEditionInterne, schema: NoeudSchema<'_>) -> CleTri {
    match schema.genre() {
        GenreNoeud::Liste => {
            let cles_schema = schema.cles();
            let mut valeurs = Vec::with_capacity(cles_schema.len());
            let derniere = noeud.chemin.derniere_etape();
            if let Some(d) = derniere
                && let Predicat::Cles(ref kvs) = d.predicat
            {
                for c_schema in cles_schema {
                    if let Some((_, v_str)) = kvs.iter().find(|(k, _)| k == c_schema.nom())
                        && let Ok(v) = Valeur::depuis_lexical(c_schema, v_str)
                    {
                        valeurs.push(v);
                    }
                }
            }
            CleTri(valeurs)
        }
        GenreNoeud::ListeFeuilles => {
            let derniere = noeud.chemin.derniere_etape();
            if let Some(d) = derniere
                && let Predicat::Valeur(ref v_str) = d.predicat
            {
                if let Ok(v) = Valeur::depuis_lexical(schema, v_str) {
                    CleTri(vec![v])
                } else {
                    CleTri(Vec::new())
                }
            } else {
                CleTri(Vec::new())
            }
        }
        _ => CleTri(Vec::new()),
    }
}

struct ConstructeurEdition {
    schema: Arc<ContexteYang>,
    suppression: Suppression,
    racines: HashMap<CheminDonnees, NoeudEditionInterne>,
}

impl ConstructeurEdition {
    fn nouveau(schema: &Arc<ContexteYang>, suppression: Suppression) -> Self {
        ConstructeurEdition {
            schema: schema.clone(),
            suppression,
            racines: HashMap::new(),
        }
    }

    fn assurer_ancetres(&mut self, chemin: &CheminDonnees) -> &mut NoeudEditionInterne {
        let etapes = chemin.etapes();
        let racine_chemin = match etapes.first() {
            Some(e) => CheminDonnees::depuis_etapes(vec![e.clone()]),
            None => CheminDonnees::racine(),
        };
        let mut courant = self
            .racines
            .entry(racine_chemin.clone())
            .or_insert_with(|| NoeudEditionInterne::nouveau(racine_chemin));

        ajouter_cles_si_liste(&self.schema, courant);

        for len in 2..=etapes.len() {
            let sous_chemin = CheminDonnees::depuis_etapes(etapes[..len].to_vec());
            courant = courant
                .enfants
                .entry(sous_chemin.clone())
                .or_insert_with(|| NoeudEditionInterne::nouveau(sous_chemin));
            ajouter_cles_si_liste(&self.schema, courant);
        }

        courant
    }

    fn ajouter_changement(&mut self, idx: usize, c: &Changement) {
        let suppr = self.suppression;
        let schema = self.schema.clone();
        let noeud = self.assurer_ancetres(&c.chemin);
        noeud.ordre_changement = idx;

        match &c.genre {
            GenreChangement::Supprime { ancien, .. } => {
                noeud.operation = Some(GenreOperation::from(suppr));
                noeud.est_supprime = true;
                if let Ok((_, noeud_schema)) = c.chemin.resoudre(&schema)
                    && noeud_schema.genre() == GenreNoeud::ListeFeuilles
                {
                    noeud.valeur = ancien.vue().valeur().cloned();
                }
            }
            GenreChangement::Cree { contenu, position } => {
                noeud.insertion = position.as_ref().map(|p| Insertion {
                    position: p.clone(),
                });
                // Greffer tous les descendants de `contenu` dans `noeud`
                let mut compteur = 0;
                importer_contenu(noeud, contenu.vue(), &mut compteur);
            }
            GenreChangement::ValeurModifiee { apres, .. } => {
                noeud.valeur = Some(apres.clone());
            }
            GenreChangement::Deplace { apres, .. } => {
                noeud.insertion = Some(Insertion {
                    position: apres.clone(),
                });
                if let Ok((_, noeud_schema)) = c.chemin.resoudre(&schema)
                    && noeud_schema.genre() == GenreNoeud::ListeFeuilles
                    && let Some(derniere) = c.chemin.derniere_etape()
                    && let Predicat::Valeur(ref s) = derniere.predicat
                    && let Ok(val) = Valeur::depuis_lexical(noeud_schema, s)
                {
                    noeud.valeur = Some(val);
                }
            }
        }
    }

    fn convertir_noeud(&self, interne: NoeudEditionInterne) -> NoeudEdition {
        let mut enfants_interne: Vec<NoeudEditionInterne> = interne.enfants.into_values().collect();
        self.trier_enfants(&interne.chemin, &mut enfants_interne);

        let enfants = enfants_interne
            .into_iter()
            .map(|e| self.convertir_noeud(e))
            .collect();

        NoeudEdition {
            chemin: interne.chemin,
            valeur: interne.valeur,
            operation: interne.operation,
            insertion: interne.insertion,
            enfants,
        }
    }

    fn trier_enfants(&self, _parent_ch: &CheminDonnees, enfants: &mut [NoeudEditionInterne]) {
        if enfants.is_empty() {
            return;
        }

        // 1. Regrouper les enfants par nœud de schéma
        let mut groupes_schema: Vec<(NoeudSchema<'_>, Vec<NoeudEditionInterne>)> = Vec::new();
        for e in enfants.iter().cloned() {
            if let Ok((_, s)) = e.chemin.resoudre(&self.schema) {
                if let Some((_, liste)) = groupes_schema.iter_mut().find(|(gs, _)| *gs == s) {
                    liste.push(e);
                } else {
                    groupes_schema.push((s, vec![e]));
                }
            }
        }

        // 2. Trier chaque groupe selon son genre
        for (schema, instances) in &mut groupes_schema {
            if schema.ordonne_par_utilisateur() {
                // Liste ou liste de feuilles ordonnée par l'utilisateur :
                // Groupe 1 : non créées / non déplacées
                // Groupe 2 : créées ou déplacées (portent insertion)
                let mut g1 = Vec::new();
                let mut g2 = Vec::new();

                for inst in instances.drain(..) {
                    if inst.insertion.is_some() {
                        g2.push(inst);
                    } else {
                        g1.push(inst);
                    }
                }

                g1.sort_by(|a, b| {
                    let ca = index_changement_min(a);
                    let cb = index_changement_min(b);
                    if ca != cb {
                        ca.cmp(&cb)
                    } else {
                        a.ordre_arbre.cmp(&b.ordre_arbre)
                    }
                });

                // Tri topologique sur g2 : émise après l'entrée créée ou déplacée qui la suit dans B,
                // départagée par l'ordre inverse dans changements().
                let n2 = g2.len();
                let mut predicat_idx: HashMap<Predicat, usize> = HashMap::with_capacity(n2);
                for (idx, inst) in g2.iter().enumerate() {
                    if let Some(d) = inst.chemin.derniere_etape() {
                        predicat_idx.insert(d.predicat.clone(), idx);
                    }
                }

                let mut in_degree = vec![0usize; n2];
                let mut adj = vec![Vec::new(); n2];

                for i in 0..n2 {
                    if let Some(ref ins) = g2[i].insertion
                        && let Position::Avant(ref p_suivante) = ins.position
                        && let Some(&j) = predicat_idx.get(p_suivante)
                        && i != j
                    {
                        // j (l'entrée qui la suit dans B) doit être émise avant i
                        adj[j].push(i);
                        in_degree[i] += 1;
                    }
                }

                let mut heap = std::collections::BinaryHeap::new();
                for i in 0..n2 {
                    if in_degree[i] == 0 {
                        heap.push((g2[i].ordre_changement, i));
                    }
                }

                let mut g2_ordonne = Vec::with_capacity(n2);
                let mut vus = vec![false; n2];

                while let Some((_, u)) = heap.pop() {
                    vus[u] = true;
                    for &v in &adj[u] {
                        in_degree[v] = in_degree[v].saturating_sub(1);
                        if in_degree[v] == 0 && !vus[v] {
                            heap.push((g2[v].ordre_changement, v));
                        }
                    }
                    g2_ordonne.push(u);
                }

                let mut non_vus: Vec<usize> = (0..n2).filter(|&i| !vus[i]).collect();
                non_vus.sort_by_key(|&i| std::cmp::Reverse(g2[i].ordre_changement));
                g2_ordonne.extend(non_vus);

                let mut g2_opts: Vec<Option<NoeudEditionInterne>> =
                    g2.into_iter().map(Some).collect();
                let mut g2_final = Vec::with_capacity(n2);
                for idx in g2_ordonne {
                    if let Some(inst) = g2_opts[idx].take() {
                        g2_final.push(inst);
                    }
                }

                instances.extend(g1);
                instances.extend(g2_final);
            } else if matches!(
                schema.genre(),
                GenreNoeud::Liste | GenreNoeud::ListeFeuilles
            ) {
                // Liste ordonnée par le système : triée par clé / valeur (ordre de Valeur)
                instances.sort_by(|a, b| {
                    let ca = cle_tri_edition(a, *schema);
                    let cb = cle_tri_edition(b, *schema);
                    ca.cmp(&cb)
                });
            }
        }

        // 3. Trier les groupes de schéma entre eux
        groupes_schema.sort_by(|(sa, inst_a), (sb, inst_b)| {
            // Choix : frères du même choix -> suppressions d'abord
            if let (Some((ca, _)), Some((cb, _))) = (sa.choix_parent(), sb.choix_parent())
                && ca == cb
            {
                let a_a_suppr = inst_a.iter().any(|e| e.est_supprime);
                let b_a_suppr = inst_b.iter().any(|e| e.est_supprime);
                if a_a_suppr != b_a_suppr {
                    return if a_a_suppr {
                        std::cmp::Ordering::Less
                    } else {
                        std::cmp::Ordering::Greater
                    };
                }
            }

            ordre_schema(*sa).cmp(&ordre_schema(*sb))
        });

        // 4. Reconstituer la liste aplatie
        let mut resultat = Vec::with_capacity(enfants.len());
        for (_, instances) in groupes_schema {
            resultat.extend(instances);
        }
        if resultat.len() == enfants.len() {
            enfants.clone_from_slice(&resultat);
        }
    }

    fn construire(mut self) -> Edition {
        let mut racines_interne: Vec<NoeudEditionInterne> =
            std::mem::take(&mut self.racines).into_values().collect();
        self.trier_enfants(&CheminDonnees::racine(), &mut racines_interne);

        let racines = racines_interne
            .into_iter()
            .map(|r| self.convertir_noeud(r))
            .collect();

        Edition {
            schema: self.schema.clone(),
            racines,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    const YANG_TEST: &str = r#"
module t-diff {
  yang-version 1.1; namespace "urn:test:diff"; prefix td;
  container racine {
    leaf nom { type string; }
    list regle {
      key id;
      ordered-by user;
      leaf id { type uint32; }
      leaf action { type string; }
    }
    list union-cle {
      key id;
      leaf id { type union { type uint8; type string; } }
    }
  }
}
"#;

    fn test_ctx() -> Arc<ContexteYang> {
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_TEST, FormatSource::Yang)
            .expect("module valide")
            .compiler()
            .expect("compilation");
        Arc::new(ctx)
    }

    #[test]
    fn normalisation_tri_union_aligne_les_ordres_lexical_et_numerique() {
        let ctx = test_ctx();
        let liste = ctx.noeud("/t-diff:racine/union-cle").expect("liste");
        let cle = liste.cles().into_iter().next().expect("clé");
        let mut cles = [Valeur::Uint8(2), Valeur::Uint8(11), Valeur::Uint8(7)]
            .into_iter()
            .map(|valeur| normaliser_cle_union(cle, &valeur))
            .collect::<Vec<_>>();
        cles.sort();

        assert_eq!(
            normaliser_cle_union(cle, &Valeur::Uint8(42)),
            Valeur::Chaine("42".to_owned())
        );
        assert_eq!(
            normaliser_cle_union(cle, &Valeur::Chaine("42".to_owned())),
            Valeur::Chaine("42".to_owned())
        );
        assert_eq!(
            cles,
            vec![
                Valeur::Chaine("11".to_owned()),
                Valeur::Chaine("2".to_owned()),
                Valeur::Chaine("7".to_owned())
            ]
        );
    }

    const T_DONNEES: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  container racine {
    leaf nom-hote { type string; }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } }
    }
    list port {
      key id;
      leaf id { type uint32; }
    }
    choice mode {
      case acces { leaf vlan { type uint16; } }
      case tronc { leaf-list vlans { type uint16; } }
    }
  }
}
"#;

    fn t_donnees_ctx() -> Arc<ContexteYang> {
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_DONNEES, FormatSource::Yang)
            .expect("module valide")
            .compiler()
            .expect("compilation");
        Arc::new(ctx)
    }

    #[test]
    fn test_edition_liste_creee() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let a = ArbreDonnees::nouveau(ctx.clone());
        let mut b = ArbreDonnees::nouveau(ctx.clone());
        b.placer(
            &CheminDonnees::analyser("/t-donnees:racine/regle[seq='2']").unwrap(),
            Position::Dernier,
        )
        .unwrap();
        b.placer(
            &CheminDonnees::analyser("/t-donnees:racine/regle[seq='3']").unwrap(),
            Position::Dernier,
        )
        .unwrap();

        let d = diff(&a, &b).unwrap();
        let e = d.en_edition(Suppression::Delete);

        let mut c = a.clone();
        crate::fusion::appliquer_edition(&mut c, &e, crate::fusion::OperationParDefaut::Fusion)
            .unwrap();
        assert_eq!(c, b);
    }

    #[test]
    fn test_plsc_cas_limites() {
        // exigence: BRIEF-TEST-3
        // 1. Liste vide
        let vides: Vec<EntreeCommune> = Vec::new();
        assert!(trouver_plsc(&vides).is_empty());

        // 2. Éléments identiques
        let cle1 = CleTri(vec![Valeur::Uint32(1)]);
        let cle2 = CleTri(vec![Valeur::Uint32(2)]);
        let pred1 = Predicat::Valeur("1".to_owned());
        let pred2 = Predicat::Valeur("2".to_owned());

        let identiques = vec![
            EntreeCommune {
                predicat: pred1.clone(),
                cle: cle1.clone(),
                idx_a: 0,
            },
            EntreeCommune {
                predicat: pred2.clone(),
                cle: cle2.clone(),
                idx_a: 1,
            },
        ];
        let plsc = trouver_plsc(&identiques);
        assert_eq!(plsc.len(), 2);
        assert!(plsc.contains(&pred1));
        assert!(plsc.contains(&pred2));

        // 3. Éléments inversés [2, 1]
        let inverses = vec![
            EntreeCommune {
                predicat: pred2.clone(),
                cle: cle2.clone(),
                idx_a: 1,
            },
            EntreeCommune {
                predicat: pred1.clone(),
                cle: cle1.clone(),
                idx_a: 0,
            },
        ];
        let plsc_inv = trouver_plsc(&inverses);
        assert_eq!(plsc_inv.len(), 1);
        // Départage : cle 1 est plus petite que cle 2
        assert!(plsc_inv.contains(&pred1));
    }

    #[test]
    fn test_en_edition_vide() {
        // exigence: BRIEF-TEST-3
        let ctx = test_ctx();
        let d = Difference::vide(ctx.clone());
        let e = d.en_edition(Suppression::Delete);
        assert!(e.est_vide());
        assert_eq!(e.racines.len(), 0);
        assert!(d.est_vide());
        assert_eq!(d.changements().len(), 0);
        assert_eq!(d.chemins_touches().len(), 0);
        assert_eq!(d.schema().empreinte(), ctx.empreinte());
        assert_eq!(
            d.resume(),
            ResumeDifference {
                crees: 0,
                supprimes: 0,
                modifies: 0,
                deplaces: 0,
            }
        );
    }

    #[test]
    fn test_depuis_changements_et_erreurs() {
        // exigence: BRIEF-TEST-3
        let ctx = test_ctx();
        let ch_nom = CheminDonnees::analyser("/t-diff:racine/nom").unwrap();
        let ch_inconnu = CheminDonnees::analyser("/t-diff:racine/inconnu").unwrap();

        // 1. Element duplique
        let err_dup = Difference::depuis_changements(
            ctx.clone(),
            vec![
                Changement {
                    chemin: ch_nom.clone(),
                    genre: GenreChangement::ValeurModifiee {
                        avant: Valeur::Chaine("a".to_owned()),
                        apres: Valeur::Chaine("b".to_owned()),
                    },
                },
                Changement {
                    chemin: ch_nom.clone(),
                    genre: GenreChangement::ValeurModifiee {
                        avant: Valeur::Chaine("b".to_owned()),
                        apres: Valeur::Chaine("c".to_owned()),
                    },
                },
            ],
        );
        assert!(matches!(
            err_dup,
            Err(ErreurDonnees::ElementDuplique { .. })
        ));

        // 2. Conflit ancêtre / descendant
        let mut arbre_base = ArbreDonnees::nouveau(ctx.clone());
        arbre_base.definir_texte(&ch_nom, "test").unwrap();
        let ch_racine = CheminDonnees::analyser("/t-diff:racine").unwrap();
        let sous_arbre_racine = arbre_base.sous_arbre(&ch_racine).unwrap();
        let sous_arbre_nom = arbre_base.sous_arbre(&ch_nom).unwrap();

        let err_conflit = Difference::depuis_changements(
            ctx.clone(),
            vec![
                Changement {
                    chemin: ch_racine.clone(),
                    genre: GenreChangement::Supprime {
                        ancien: sous_arbre_racine,
                        ancienne_position: None,
                    },
                },
                Changement {
                    chemin: ch_nom.clone(),
                    genre: GenreChangement::Cree {
                        contenu: sous_arbre_nom.clone(),
                        position: None,
                    },
                },
            ],
        );
        assert!(matches!(err_conflit, Err(ErreurDonnees::Conflit { .. })));

        // 3. Chemin inconnu
        let err_inc = Difference::depuis_changements(
            ctx.clone(),
            vec![Changement {
                chemin: ch_inconnu,
                genre: GenreChangement::Cree {
                    contenu: sous_arbre_nom,
                    position: None,
                },
            }],
        );
        assert!(matches!(err_inc, Err(ErreurDonnees::CheminInconnu { .. })));

        // 4. Succès
        let d_ok = Difference::depuis_changements(
            ctx.clone(),
            vec![Changement {
                chemin: ch_nom.clone(),
                genre: GenreChangement::ValeurModifiee {
                    avant: Valeur::Chaine("a".to_owned()),
                    apres: Valeur::Chaine("b".to_owned()),
                },
            }],
        )
        .expect("diff valide");
        assert_eq!(
            d_ok.resume(),
            ResumeDifference {
                crees: 0,
                supprimes: 0,
                modifies: 1,
                deplaces: 0,
            }
        );
        assert_eq!(d_ok.chemins_touches(), vec![ch_nom.clone()]);
    }

    #[test]
    fn test_inverse_tous_genres() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let ch_r1 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='1']").unwrap();
        let ch_r2 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='2']").unwrap();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        a.placer(&ch_r1, Position::Dernier).unwrap();
        a.placer(&ch_r2, Position::Dernier).unwrap();

        let mut b = ArbreDonnees::nouveau(ctx.clone());
        b.placer(&ch_r2, Position::Dernier).unwrap();
        b.placer(&ch_r1, Position::Dernier).unwrap();

        let d = diff(&a, &b).unwrap();
        let inv = d.inverse();
        assert_eq!(inv.changements().len(), 1);
        let mut c = b.clone();
        appliquer(&mut c, &inv).unwrap();
        assert_eq!(c, a);
    }

    #[test]
    fn test_plsc_10k_30_paires_echangees() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        for i in 0..10_000u32 {
            let ch =
                CheminDonnees::analyser(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            a.placer(&ch, Position::Dernier).unwrap();
        }

        let mut b = a.clone();
        // Échanger 30 paires voisines dans b
        for k in 0..30u32 {
            let i = k * 100;
            let ch_i =
                CheminDonnees::analyser(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            let next_seq = i + 2;
            let pos = if next_seq < 10_000 {
                Position::Avant(Predicat::Cles(vec![(
                    "seq".to_owned(),
                    next_seq.to_string(),
                )]))
            } else {
                Position::Dernier
            };
            b.placer(&ch_i, pos).unwrap();
        }

        let t0 = std::time::Instant::now();
        let d = diff(&a, &b).unwrap();
        let duree = t0.elapsed();
        assert!(duree.as_secs() < 2, "diff a pris {:?}", duree);

        let mut a_copie = a.clone();
        appliquer(&mut a_copie, &d).unwrap();
        assert_eq!(a_copie, b);
    }

    #[test]
    fn test_point3_depuis_changements_refuse_valeur_modifiee_cle() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let ch_cle = CheminDonnees::analyser("/t-donnees:racine/regle[seq='1']/seq").unwrap();
        let err = Difference::depuis_changements(
            ctx,
            vec![Changement {
                chemin: ch_cle.clone(),
                genre: GenreChangement::ValeurModifiee {
                    avant: Valeur::Uint32(1),
                    apres: Valeur::Uint32(2),
                },
            }],
        );
        assert!(matches!(err, Err(ErreurDonnees::CleImmuable { chemin }) if chemin == ch_cle));
    }

    #[test]
    fn test_point3_appliquer_valeur_modifiee_cle_apres_suppression_arbre_inchange() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        let ch_r1 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='1']").unwrap();
        let ch_r2 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='2']").unwrap();
        a.placer(&ch_r1, Position::Dernier).unwrap();
        a.placer(&ch_r2, Position::Dernier).unwrap();
        let copie_avant = a.clone();

        let sa_r1 = a.sous_arbre(&ch_r1).unwrap();
        let ch_cle_r2 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='2']/seq").unwrap();

        // Différence forgée : supprime regle[1], puis ValeurModifiee sur la clé de regle[2]
        let d = Difference {
            schema: ctx,
            changements: vec![
                Changement {
                    chemin: ch_r1,
                    genre: GenreChangement::Supprime {
                        ancien: sa_r1,
                        ancienne_position: Some(Position::Avant(Predicat::Cles(vec![(
                            "seq".to_owned(),
                            "2".to_owned(),
                        )]))),
                    },
                },
                Changement {
                    chemin: ch_cle_r2.clone(),
                    genre: GenreChangement::ValeurModifiee {
                        avant: Valeur::Uint32(2),
                        apres: Valeur::Uint32(99),
                    },
                },
            ],
        };

        let res = appliquer(&mut a, &d);
        assert!(matches!(res, Err(ErreurDonnees::CleImmuable { .. })));
        assert_eq!(a, copie_avant);
    }

    #[test]
    fn test_point3_appliquer_cree_avant_lui_meme_arbre_inchange() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        let ch_r1 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='1']").unwrap();
        a.placer(&ch_r1, Position::Dernier).unwrap();
        let copie_avant = a.clone();

        let mut b = ArbreDonnees::nouveau(ctx.clone());
        let ch_r2 = CheminDonnees::analyser("/t-donnees:racine/regle[seq='2']").unwrap();
        b.placer(&ch_r2, Position::Dernier).unwrap();
        let sa_r2 = b.sous_arbre(&ch_r2).unwrap();

        // Différence forgée : Cree regle[2] avec Avant([seq='2']) (référence à lui-même)
        let d = Difference {
            schema: ctx,
            changements: vec![Changement {
                chemin: ch_r2,
                genre: GenreChangement::Cree {
                    contenu: sa_r2,
                    position: Some(Position::Avant(Predicat::Cles(vec![(
                        "seq".to_owned(),
                        "2".to_owned(),
                    )]))),
                },
            }],
        };

        let res = appliquer(&mut a, &d);
        assert!(matches!(res, Err(ErreurDonnees::AttributInvalide { .. })));
        assert_eq!(a, copie_avant);
    }

    #[test]
    fn test_point4_deux_cree_cas_differents_cas_multiples() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        let copie_avant = a.clone();

        let mut b1 = ArbreDonnees::nouveau(ctx.clone());
        let ch_vlan = CheminDonnees::analyser("/t-donnees:racine/vlan").unwrap();
        b1.definir_feuille(&ch_vlan, Valeur::Uint16(10)).unwrap();
        let sa_vlan = b1.sous_arbre(&ch_vlan).unwrap();

        let mut b2 = ArbreDonnees::nouveau(ctx.clone());
        let ch_vlans = CheminDonnees::analyser("/t-donnees:racine/vlans[.='20']").unwrap();
        b2.definir_feuille(&ch_vlans, Valeur::Uint16(20)).unwrap();
        let sa_vlans = b2.sous_arbre(&ch_vlans).unwrap();

        let d = Difference {
            schema: ctx,
            changements: vec![
                Changement {
                    chemin: ch_vlan,
                    genre: GenreChangement::Cree {
                        contenu: sa_vlan,
                        position: None,
                    },
                },
                Changement {
                    chemin: ch_vlans,
                    genre: GenreChangement::Cree {
                        contenu: sa_vlans,
                        position: None,
                    },
                },
            ],
        };

        let res = appliquer(&mut a, &d);
        assert!(matches!(res, Err(ErreurDonnees::CasMultiples { .. })));
        assert_eq!(a, copie_avant);
    }

    #[test]
    fn test_point4_supprimer_descendant_frere_ne_supprime_pas_frere() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        let ch_vlan = CheminDonnees::analyser("/t-donnees:racine/vlan").unwrap();
        a.definir_feuille(&ch_vlan, Valeur::Uint16(10)).unwrap();
        let copie_avant = a.clone();

        let mut b = ArbreDonnees::nouveau(ctx.clone());
        let ch_vlans = CheminDonnees::analyser("/t-donnees:racine/vlans[.='20']").unwrap();
        b.definir_feuille(&ch_vlans, Valeur::Uint16(20)).unwrap();
        let sa_vlans = b.sous_arbre(&ch_vlans).unwrap();

        let d = Difference {
            schema: ctx,
            changements: vec![Changement {
                chemin: ch_vlans,
                genre: GenreChangement::Cree {
                    contenu: sa_vlans,
                    position: None,
                },
            }],
        };

        let res = appliquer(&mut a, &d);
        assert!(matches!(res, Err(ErreurDonnees::CasMultiples { .. })));
        assert_eq!(a, copie_avant);
    }

    #[test]
    fn test_point5_appliquer_10k_creations_liste_utilisateur_perf() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let a = ArbreDonnees::nouveau(ctx.clone());
        let mut b = ArbreDonnees::nouveau(ctx.clone());

        let mut changements = Vec::with_capacity(10_000);
        for i in 0..10_000u32 {
            let ch =
                CheminDonnees::analyser(&format!("/t-donnees:racine/regle[seq='{i}']")).unwrap();
            b.placer(&ch, Position::Dernier).unwrap();
            let sa = b.sous_arbre(&ch).unwrap();
            changements.push(Changement {
                chemin: ch,
                genre: GenreChangement::Cree {
                    contenu: sa,
                    position: Some(Position::Dernier),
                },
            });
        }

        let d = Difference {
            schema: ctx,
            changements,
        };

        let mut arbre = a;
        let t0 = std::time::Instant::now();
        appliquer(&mut arbre, &d).unwrap();
        let duree = t0.elapsed();
        assert!(
            duree.as_secs() < 5,
            "appliquer 10k créations a pris {:?}",
            duree
        );
        assert_eq!(arbre, b);
    }

    #[test]
    fn test_point6_en_edition_topologique_contre_exemple() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        for &s in &[1, 2, 3, 4, 5] {
            let ch =
                CheminDonnees::analyser(&format!("/t-donnees:racine/regle[seq='{s}']")).unwrap();
            a.placer(&ch, Position::Dernier).unwrap();
        }

        let mut b = ArbreDonnees::nouveau(ctx.clone());
        for &s in &[3, 4, 5, 1, 2] {
            let ch =
                CheminDonnees::analyser(&format!("/t-donnees:racine/regle[seq='{s}']")).unwrap();
            b.placer(&ch, Position::Dernier).unwrap();
        }

        let d = diff(&a, &b).unwrap();
        let ed_inv = d.inverse().en_edition(Suppression::Delete);

        let mut b_copie = b;
        crate::fusion::appliquer_edition(
            &mut b_copie,
            &ed_inv,
            crate::fusion::OperationParDefaut::Fusion,
        )
        .unwrap();
        assert_eq!(b_copie, a);
    }

    #[test]
    fn test_point8_en_edition_systeme_cles_croissantes_ordre_valeur() {
        // exigence: BRIEF-TEST-3
        let ctx = t_donnees_ctx();
        let a = ArbreDonnees::nouveau(ctx.clone());
        let mut b = ArbreDonnees::nouveau(ctx.clone());
        let ch_p9 = CheminDonnees::analyser("/t-donnees:racine/port[id='9']").unwrap();
        let ch_p10 = CheminDonnees::analyser("/t-donnees:racine/port[id='10']").unwrap();
        b.creer(&ch_p9).unwrap();
        b.creer(&ch_p10).unwrap();

        let d = diff(&a, &b).unwrap();
        let ed = d.en_edition(Suppression::Delete);
        // Les enfants de racine doivent être ordonnés : port[id='9'] avant port[id='10']
        let racine_ed = &ed.racines[0];
        assert_eq!(racine_ed.enfants.len(), 2);
        assert_eq!(racine_ed.enfants[0].chemin, ch_p9);
        assert_eq!(racine_ed.enfants[1].chemin, ch_p10);
    }

    // ---------------------------------------------------------------------------------------------
    // Tests ajoutés à la deuxième relecture (départage B1, journal d'annulation, premier niveau).
    // ---------------------------------------------------------------------------------------------

    const T_PREMIER: &str = r#"
module t-premier {
  yang-version 1.1; namespace "urn:test:premier"; prefix tp;
  list top { key id; ordered-by user; leaf id { type uint32; } }
  choice c {
    case x { leaf lx { type string; } }
    case y { leaf ly { type string; } }
  }
  container boite {
    leaf mtu { type uint16; default 1500; }
    list liste { key id; ordered-by user; leaf id { type uint32; } }
    choice mode {
      case cas-liste { list entree { key id; ordered-by user; leaf id { type uint32; } } }
      case cas-autre { leaf rien { type string; } }
    }
  }
}
"#;

    fn t_premier_ctx() -> Arc<ContexteYang> {
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_PREMIER, FormatSource::Yang)
            .expect("module valide")
            .compiler()
            .expect("compilation");
        Arc::new(ctx)
    }

    fn ch(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin valide")
    }

    fn cle_id(id: u32) -> Predicat {
        Predicat::Cles(vec![("id".to_owned(), id.to_string())])
    }

    /// Ordre des entrées d'une liste (valeur de la première clé, ou valeur de l'entrée).
    fn ordre_liste(arbre: &ArbreDonnees, parent: &str, nom: &str) -> Vec<String> {
        let enfants = if parent.is_empty() {
            arbre.racines()
        } else {
            arbre
                .obtenir(&ch(parent))
                .map(|v| v.enfants())
                .unwrap_or_default()
        };
        enfants
            .into_iter()
            .filter(|e| e.nom() == nom)
            .map(|e| match e.etape().predicat {
                Predicat::Cles(c) => c[0].1.clone(),
                Predicat::Valeur(v) => v,
                Predicat::Aucun => String::new(),
            })
            .collect()
    }

    /// Chemin et marque « défaut » de chaque nœud (l'égalité `==` des arbres ignore les marques).
    fn marques(arbre: &ArbreDonnees) -> Vec<(CheminDonnees, bool)> {
        arbre
            .parcourir()
            .map(|(c, v)| (c, v.est_defaut()))
            .collect()
    }

    fn entree(cle: u32, idx_a: usize) -> EntreeCommune {
        EntreeCommune {
            predicat: Predicat::Valeur(cle.to_string()),
            cle: CleTri(vec![Valeur::Uint32(cle)]),
            idx_a,
        }
    }

    /// Recherche exhaustive : parmi les sous-suites croissantes (sur `idx_a`) de longueur maximale,
    /// celle dont l'ensemble des clés, trié, est le plus petit.
    fn plsc_exhaustive(communs: &[EntreeCommune]) -> Vec<u32> {
        let n = communs.len();
        let mut meilleur: Option<Vec<u32>> = None;
        for masque in 0u32..(1u32 << n) {
            let choisis: Vec<usize> = (0..n).filter(|i| masque & (1 << i) != 0).collect();
            if choisis
                .windows(2)
                .any(|w| communs[w[0]].idx_a >= communs[w[1]].idx_a)
            {
                continue;
            }
            let mut cles: Vec<u32> = choisis
                .iter()
                .map(|&i| match communs[i].cle.0[0] {
                    Valeur::Uint32(v) => v,
                    _ => u32::MAX,
                })
                .collect();
            cles.sort_unstable();
            meilleur = match meilleur {
                None => Some(cles),
                Some(m) if cles.len() > m.len() || (cles.len() == m.len() && cles < m) => {
                    Some(cles)
                }
                Some(m) => Some(m),
            };
        }
        meilleur.unwrap_or_default()
    }

    fn cles_de(plsc: &HashSet<Predicat>) -> Vec<u32> {
        let mut v: Vec<u32> = plsc
            .iter()
            .map(|p| match p {
                Predicat::Valeur(s) => s.parse().expect("entier"),
                _ => u32::MAX,
            })
            .collect();
        v.sort_unstable();
        v
    }

    fn permutations(n: usize) -> Vec<Vec<usize>> {
        fn rec(reste: &mut Vec<usize>, courant: &mut Vec<usize>, sortie: &mut Vec<Vec<usize>>) {
            if reste.is_empty() {
                sortie.push(courant.clone());
                return;
            }
            for i in 0..reste.len() {
                let x = reste.remove(i);
                courant.push(x);
                rec(reste, courant, sortie);
                courant.pop();
                reste.insert(i, x);
            }
        }
        let mut sortie = Vec::new();
        rec(&mut (0..n).collect(), &mut Vec::new(), &mut sortie);
        sortie
    }

    fn regle(seq: u32) -> CheminDonnees {
        ch(&format!("/t-donnees:racine/regle[seq='{seq}']"))
    }

    #[test]
    fn b1_contre_exemple_2341_3124() {
        // exigence: RFC7950-7.8.6-MUST-1
        // A = [2, 3, 4, 1], B = [3, 1, 2, 4] : longueur 2 ; candidats {1, 3}, {2, 4}, {3, 4} ;
        // B1 garde {1, 3}, donc 2 et 4 sont déplacés.
        let a = [2u32, 3, 4, 1];
        let b = [3u32, 1, 2, 4];
        let communs: Vec<EntreeCommune> = b
            .iter()
            .map(|k| entree(*k, a.iter().position(|x| x == k).expect("commun")))
            .collect();
        assert_eq!(cles_de(&trouver_plsc(&communs)), vec![1, 3]);

        // Même chose de bout en bout avec `diff`.
        let ctx = t_donnees_ctx();
        let mut ta = ArbreDonnees::nouveau(ctx.clone());
        let mut tb = ArbreDonnees::nouveau(ctx);
        for k in a {
            ta.placer(&regle(k), Position::Dernier).expect("placer");
        }
        for k in b {
            tb.placer(&regle(k), Position::Dernier).expect("placer");
        }
        let d = diff(&ta, &tb).expect("diff");
        let deplaces: Vec<CheminDonnees> = d
            .changements()
            .iter()
            .filter(|c| matches!(c.genre, GenreChangement::Deplace { .. }))
            .map(|c| c.chemin.clone())
            .collect();
        assert_eq!(deplaces, vec![regle(2), regle(4)]);
        assert_eq!(d.inverse(), diff(&tb, &ta).expect("diff inverse"));
        let mut c = ta.clone();
        appliquer(&mut c, &d).expect("appliquer");
        assert_eq!(c, tb);
    }

    #[test]
    fn b1_exhaustif_jusqu_a_7_entrees() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Toutes les permutations jusqu'à 7 entrées. Jusqu'à 5 entrées, toutes les attributions de
        // clés sont essayées ; à 6 et 7, trois attributions (identité, inverse, mélangée).
        for n in 0..=7usize {
            let perms = permutations(n);
            let ordres_cles: Vec<Vec<usize>> = if n <= 5 {
                perms.clone()
            } else {
                vec![
                    (0..n).collect(),
                    (0..n).rev().collect(),
                    (0..n).map(|i| (i * 5 + 2) % n).collect(),
                ]
            };
            for cles in &ordres_cles {
                for perm in &perms {
                    // perm[j] = rang dans A de l'entrée j de B ; l'entrée de rang r a la clé cles[r].
                    let communs: Vec<EntreeCommune> =
                        perm.iter().map(|&ia| entree(cles[ia] as u32, ia)).collect();
                    let attendu = plsc_exhaustive(&communs);
                    assert_eq!(
                        cles_de(&trouver_plsc(&communs)),
                        attendu,
                        "perm {perm:?}, clés {cles:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn b1_10k_30_paires_echangees_deplaces_et_duree() {
        // exigence: BRIEF-PERF-1
        let ctx = t_donnees_ctx();
        let mut a = ArbreDonnees::nouveau(ctx);
        for i in 0..10_000u32 {
            a.placer(&regle(i), Position::Dernier).expect("placer");
        }
        let mut b = a.clone();
        for k in 0..30u32 {
            let i = k * 300 + 7;
            // Échange de i et i + 1 : i passe avant i + 2.
            b.placer(
                &regle(i),
                Position::Avant(Predicat::Cles(vec![(
                    "seq".to_owned(),
                    (i + 2).to_string(),
                )])),
            )
            .expect("placer");
        }
        let t0 = std::time::Instant::now();
        let d = diff(&a, &b).expect("diff");
        let duree = t0.elapsed();
        assert_eq!(d.resume().deplaces, 30);
        assert_eq!(d.changements().len(), 30);
        // B1 : dans chaque paire échangée (i + 1, i), l'entrée de plus petite clé (i) reste ; c'est
        // donc i + 1 qui est déplacée.
        for k in 0..30u32 {
            let i = k * 300 + 7;
            assert_eq!(d.changements()[k as usize].chemin, regle(i + 1));
        }
        let mut c = a.clone();
        appliquer(&mut c, &d).expect("appliquer");
        assert_eq!(c, b);
        assert!(duree.as_secs() < 2, "diff a pris {duree:?}");
    }

    fn deux_creations_croisees(ctx: &Arc<ContexteYang>) -> Vec<Changement> {
        let mut source = ArbreDonnees::nouveau(ctx.clone());
        for i in [10u32, 11] {
            source
                .placer(
                    &ch(&format!("/t-premier:boite/liste[id='{i}']")),
                    Position::Dernier,
                )
                .expect("placer");
        }
        [(10u32, 11u32), (11, 10)]
            .into_iter()
            .map(|(i, j)| {
                let chemin = ch(&format!("/t-premier:boite/liste[id='{i}']"));
                Changement {
                    genre: GenreChangement::Cree {
                        contenu: source.sous_arbre(&chemin).expect("entrée"),
                        position: Some(Position::Avant(cle_id(j))),
                    },
                    chemin,
                }
            })
            .collect()
    }

    #[test]
    fn appliquer_echec_rend_l_ordre_d_origine() {
        // exigence: RFC7950-7.8.6-MUST-1
        // A = [1, 2, 3] ; la différence supprime 2, met 1 en dernier, puis deux créations qui se
        // désignent l'une l'autre échouent : l'arbre doit revenir à [1, 2, 3].
        let ctx = t_premier_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        for i in 1..=3u32 {
            a.placer(
                &ch(&format!("/t-premier:boite/liste[id='{i}']")),
                Position::Dernier,
            )
            .expect("placer");
        }
        let copie = a.clone();
        let mut changements = vec![
            Changement {
                chemin: ch("/t-premier:boite/liste[id='2']"),
                genre: GenreChangement::Supprime {
                    ancien: a
                        .sous_arbre(&ch("/t-premier:boite/liste[id='2']"))
                        .expect("2"),
                    ancienne_position: Some(Position::Avant(cle_id(3))),
                },
            },
            Changement {
                chemin: ch("/t-premier:boite/liste[id='1']"),
                genre: GenreChangement::Deplace {
                    avant: Position::Avant(cle_id(2)),
                    apres: Position::Dernier,
                },
            },
        ];
        changements.extend(deux_creations_croisees(&ctx));
        let d = Difference {
            schema: ctx,
            changements,
        };
        assert!(appliquer(&mut a, &d).is_err());
        assert_eq!(
            ordre_liste(&a, "/t-premier:boite", "liste"),
            vec!["1", "2", "3"]
        );
        assert_eq!(a, copie);
        assert_eq!(marques(&a), marques(&copie));
    }

    #[test]
    fn appliquer_echec_garde_la_marque_defaut() {
        // exigence: RFC6243-2.3.3-MUST-2
        let ctx = t_premier_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        let mtu = ch("/t-premier:boite/mtu");
        a.definir_defaut(&mtu, Valeur::Uint16(1500))
            .expect("défaut");
        a.placer(&ch("/t-premier:boite/liste[id='1']"), Position::Dernier)
            .expect("placer");
        let copie = a.clone();
        let mut changements = vec![Changement {
            chemin: mtu.clone(),
            genre: GenreChangement::ValeurModifiee {
                avant: Valeur::Uint16(1500),
                apres: Valeur::Uint16(9000),
            },
        }];
        changements.extend(deux_creations_croisees(&ctx));
        let d = Difference {
            schema: ctx,
            changements,
        };
        assert!(appliquer(&mut a, &d).is_err());
        let vue = a.obtenir(&mtu).expect("mtu présent");
        assert_eq!(vue.valeur(), Some(&Valeur::Uint16(1500)));
        assert!(vue.est_defaut());
        assert_eq!(a, copie);
        assert_eq!(marques(&a), marques(&copie));
    }

    #[test]
    fn premier_niveau_avant_entree_existante() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Liste utilisateur de premier niveau : A = [1], B = [2, 1] : `Cree` de 2 `Avant(1)`.
        let ctx = t_premier_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        a.placer(&ch("/t-premier:top[id='1']"), Position::Dernier)
            .expect("placer");
        let mut b = ArbreDonnees::nouveau(ctx);
        b.placer(&ch("/t-premier:top[id='2']"), Position::Dernier)
            .expect("placer");
        b.placer(&ch("/t-premier:top[id='1']"), Position::Dernier)
            .expect("placer");
        let d = diff(&a, &b).expect("diff");
        appliquer(&mut a, &d).expect("appliquer au premier niveau");
        assert_eq!(a, b);
        assert_eq!(ordre_liste(&a, "", "top"), vec!["2", "1"]);
    }

    #[test]
    fn premier_niveau_cas_multiples() {
        // exigence: RFC7950-7.8.6-MUST-1
        // Choix de premier niveau : `lx` existe et n'est pas supprimé ; créer `ly` donne CasMultiples.
        let ctx = t_premier_ctx();
        let mut a = ArbreDonnees::nouveau(ctx.clone());
        a.definir_texte(&ch("/t-premier:lx"), "x").expect("lx");
        let copie = a.clone();
        let mut source = ArbreDonnees::nouveau(ctx.clone());
        source.definir_texte(&ch("/t-premier:ly"), "y").expect("ly");
        let d = Difference {
            schema: ctx,
            changements: vec![Changement {
                chemin: ch("/t-premier:ly"),
                genre: GenreChangement::Cree {
                    contenu: source.sous_arbre(&ch("/t-premier:ly")).expect("ly"),
                    position: None,
                },
            }],
        };
        let res = appliquer(&mut a, &d);
        assert!(
            matches!(res, Err(ErreurDonnees::CasMultiples { .. })),
            "{res:?}"
        );
        assert_eq!(a, copie);
    }

    #[test]
    fn liste_dans_un_cas_creations_nombreuses_duree() {
        // exigence: BRIEF-PERF-1
        // Liste utilisateur placée dans un `case` : n entrées existantes, n entrées créées. On
        // compare n = 2 000 et n = 8 000 : un coût linéaire (ou n log n) est multiplié par 4 à 5,
        // un coût quadratique par 16. La comparaison ne dépend pas de la vitesse de la machine.
        fn mesurer(n: u32) -> std::time::Duration {
            let ctx = t_premier_ctx();
            let mut a = ArbreDonnees::nouveau(ctx);
            for i in 0..n {
                a.placer(
                    &ch(&format!("/t-premier:boite/entree[id='{i}']")),
                    Position::Dernier,
                )
                .expect("placer");
            }
            let mut b = a.clone();
            for i in n..2 * n {
                b.placer(
                    &ch(&format!("/t-premier:boite/entree[id='{i}']")),
                    Position::Dernier,
                )
                .expect("placer");
            }
            let d = diff(&a, &b).expect("diff");
            assert_eq!(d.resume().crees, n as usize);
            let t0 = std::time::Instant::now();
            appliquer(&mut a, &d).expect("appliquer");
            let duree = t0.elapsed();
            assert_eq!(a, b);
            duree
        }
        let petit = mesurer(2_000);
        let grand = mesurer(8_000);
        assert!(
            grand < petit * 10,
            "croissance trop forte : {petit:?} pour 2 000, {grand:?} pour 8 000"
        );
        assert!(grand.as_secs() < 10, "appliquer a pris {grand:?}");
    }
}
