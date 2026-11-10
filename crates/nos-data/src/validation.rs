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
//! `unique`, `min-elements` et `max-elements` sont hors J1.

use std::sync::Arc;

use nos_yang::contexte::ContexteYang;

use crate::arbre::ArbreDonnees;
use crate::erreurs::RapportValidation;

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
pub fn valider(
    _arbre: &ArbreDonnees,
    _options: &OptionsValidation,
) -> Result<(), RapportValidation> {
    unimplemented!()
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
    _arbre: &ArbreDonnees,
    _cible: &Arc<ContexteYang>,
) -> Result<ArbreDonnees, RapportValidation> {
    unimplemented!()
}
