//! Différence entre deux arbres (contrat de WP102).
//!
//! [`diff`] calcule ce qui change entre une configuration A et une configuration B ; [`appliquer`]
//! applique cette différence à A ; [`Difference::en_edition`] produit l'édition `<edit-config>` qui
//! sera envoyée à l'équipement. Propriétés (I7 à I11, pour des arbres **sans nœud marqué** « défaut »
//! ; normaliser d'abord avec `forme_reduite`) :
//!
//! - **I7** `appliquer(&mut a, &diff(&a, &b)?)` donne un arbre égal à `b` ;
//! - **I8** pour `s` valant `Suppression::Delete` ou `Suppression::Remove`,
//!   `appliquer_edition(&mut a, &diff(&a, &b)?.en_edition(s), OperationParDefaut::Fusion)` donne un
//!   arbre égal à `b` ;
//! - **I9** `diff(a, b)` est vide si et seulement si `a == b` ; `diff(a, b).inverse() == diff(b, a)`
//!   (l'égalité de [`Difference`] ne tient pas compte de l'ordre des changements) ;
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
//!    `Valeur`, clé par clé) de A et de B ;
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
//! B vers A), donc `diff(a, b).inverse() == diff(b, a)` tient (I9).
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

use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema};

use crate::arbre::{ArbreDonnees, Position, SousArbre};
use crate::chemin::CheminDonnees;
use crate::erreurs::ErreurDonnees;
use crate::fusion::{Edition, Suppression};
use crate::valeur::Valeur;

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
/// `==` compare les **ensembles** de changements (l'ordre ne compte pas), ce qui rend I9 vérifiable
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
        _schema: Arc<ContexteYang>,
        _changements: Vec<Changement>,
    ) -> Result<Difference, ErreurDonnees> {
        unimplemented!()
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
    /// `diff(b, a)` n'est pas reconstitué, voir `==`). Vérifie `d.inverse().inverse() == d` et I9.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _i = d.inverse(); }
    /// ```
    pub fn inverse(&self) -> Difference {
        unimplemented!()
    }

    /// Décompte par genre de changement.
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let r = d.resume(); println!("{}", r.crees + r.supprimes); }
    /// ```
    pub fn resume(&self) -> ResumeDifference {
        unimplemented!()
    }

    /// Chemins des changements, triés, sans doublon. Le tri est l'ordre `Ord` de `CheminDonnees`, donc
    /// **textuel** sur les valeurs de clés (`[id='10']` avant `[id='9']`).
    ///
    /// ```no_run
    /// # fn exemple(d: &nos_data::diff::Difference) { let _c = d.chemins_touches(); }
    /// ```
    pub fn chemins_touches(&self) -> Vec<CheminDonnees> {
        unimplemented!()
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
    ///   nouveau, sinon le `delete` échouerait en `data-missing`), chacun groupe gardant l'ordre du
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
    pub fn en_edition(&self, _suppression: Suppression) -> Edition {
        unimplemented!()
    }
}

impl PartialEq for Difference {
    /// Même empreinte de schéma et même ensemble de changements (l'ordre est ignoré ; chaque chemin
    /// n'apparaît qu'une fois).
    fn eq(&self, _autre: &Difference) -> bool {
        unimplemented!()
    }
}

impl Eq for Difference {}

/// Calcule la différence entre `a` (avant) et `b` (après).
///
/// Erreurs : `SchemaDifferent { attendu: empreinte de a, trouve: empreinte de b }`. Les nœuds
/// marqués « défaut » comptent comme des nœuds ordinaires. Complexité : O(n log n) sur le nombre de
/// nœuds ; pour une liste `ordered-by user`, O((n + m) · D) où D est le nombre d'entrées déplacées,
/// créées ou supprimées. L'algorithme de plus longue sous-suite commune est libre ; le nombre de
/// `Deplace` est imposé par I10.
///
/// ```no_run
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees, b: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let d = nos_data::diff::diff(a, b)?;
/// assert_eq!(d.est_vide(), a == b);
/// # Ok(()) }
/// ```
pub fn diff(_a: &ArbreDonnees, _b: &ArbreDonnees) -> Result<Difference, ErreurDonnees> {
    unimplemented!()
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
/// Atomique (I11). Complexité O(taille de la différence × profondeur × log largeur) plus la
/// comparaison des sous-arbres supprimés.
///
/// ```no_run
/// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, d: &nos_data::diff::Difference) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// nos_data::diff::appliquer(a, d)?;
/// # Ok(()) }
/// ```
pub fn appliquer(_arbre: &mut ArbreDonnees, _d: &Difference) -> Result<(), ErreurDonnees> {
    unimplemented!()
}
