//! Extensions YANG reconnues par le module M1 (contrat de WP301).
//!
//! Une **extension** (RFC 7950 §6.3.1, §7.19) est un mot-clé ajouté à YANG par un module :
//! `extension servicepoint { argument name; }`. Elle s'utilise toujours avec le préfixe du module
//! qui la définit : `ncs:servicepoint "l3vpn";`.
//!
//! Ce fichier donne trois choses :
//!
//! - les types [`DefinitionExtension`] (ce qu'un module déclare) et [`UsageExtension`] (une
//!   instance écrite sur un nœud) ;
//! - des méthodes ajoutées à [`NoeudSchema`] et à [`ContexteYang`] pour retrouver les instances
//!   d'extension d'un schéma, dont `ncs:servicepoint` ([`NoeudSchema::point_de_service`]) ;
//! - les constantes [`MODULE_TAILF_NCS`] et [`EXTENSION_SERVICEPOINT`].
//!
//! # Ce que M1 fait et ne fait pas
//!
//! M1 **lit** les extensions et vérifie leur forme à `compiler()` (extension définie, argument
//! présent ou absent selon la définition : [`ErreurYang::ExtensionInvalide`](crate::erreurs::ErreurYang::ExtensionInvalide)). Il n'interprète
//! que `servicepoint` ; toute autre extension est seulement listée, sans aucun effet sur le
//! schéma ni sur l'empreinte du contexte.
//!
//! Les règles complètes (ordre, `uses`, `augment`, cas limites) sont dans la proposition de contrat
//! WP301, section 2 ; les invariants `E1` à `E8` y sont numérotés.
//!
//! # Exemple
//!
//! ```no_run
//! use nos_yang::extensions::{EXTENSION_SERVICEPOINT, MODULE_TAILF_NCS};
//! # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
//! for (point, noeud) in ctx.points_de_service() {
//!     println!("{point} -> {}", noeud.chemin_schema());
//! }
//! let memes = ctx.noeuds_avec_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT);
//! assert!(memes.len() >= ctx.points_de_service().len());
//! # }
//! ```

use crate::contexte::ContexteYang;
use crate::schema::NoeudSchema;

/// Nom du module qui définit `servicepoint` (le **nom du module**, pas son préfixe `ncs`).
pub const MODULE_TAILF_NCS: &str = "tailf-ncs";

/// Nom local de l'extension qui désigne un point de service.
pub const EXTENSION_SERVICEPOINT: &str = "servicepoint";

/// Une extension déclarée par un module (`extension nom { argument arg; }`).
///
/// ```
/// use nos_yang::extensions::DefinitionExtension;
///
/// let d = DefinitionExtension::nouvelle("tailf-ncs", "servicepoint", Some("name"));
/// assert_eq!(d.module(), "tailf-ncs");
/// assert_eq!(d.nom(), "servicepoint");
/// assert_eq!(d.argument(), Some("name"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionExtension {
    /// Module qui déclare l'extension.
    module: String,
    /// Nom local de l'extension.
    nom: String,
    /// Nom de l'argument déclaré, `None` si l'extension n'a pas d'`argument`.
    argument: Option<String>,
}

impl DefinitionExtension {
    /// Construit une définition, sans aucun contrôle (pour les tests et les appelants qui
    /// fabriquent des valeurs à la main).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// let d = DefinitionExtension::nouvelle("ex", "marque", None);
    /// assert_eq!(d.argument(), None);
    /// ```
    pub fn nouvelle(module: &str, nom: &str, argument: Option<&str>) -> DefinitionExtension {
        DefinitionExtension {
            module: module.to_owned(),
            nom: nom.to_owned(),
            argument: argument.map(str::to_owned),
        }
    }

    /// Nom du module qui déclare l'extension (pour une extension déclarée dans un sous-module :
    /// le module auquel il appartient).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::nouvelle("m", "e", None).module(), "m");
    /// ```
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Nom local de l'extension (sans préfixe).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::nouvelle("m", "e", None).nom(), "e");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Nom de l'argument déclaré par `argument`, `None` si l'extension n'en a pas.
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::nouvelle("m", "e", Some("a")).argument(), Some("a"));
    /// ```
    pub fn argument(&self) -> Option<&str> {
        self.argument.as_deref()
    }
}

/// Une instance d'extension écrite dans un modèle, par exemple `ncs:servicepoint "l3vpn";`.
///
/// L'instance est désignée par le module qui **définit** l'extension, jamais par le préfixe écrit
/// dans le texte : deux modèles qui importent `tailf-ncs` sous des préfixes différents donnent la
/// même valeur. L'argument est la chaîne finale (guillemets retirés, morceaux `"a" + "b"`
/// concaténés), sans autre transformation : la chaîne vide et l'UTF-8 sont conservés tels quels.
///
/// ```
/// use nos_yang::extensions::UsageExtension;
///
/// let u = UsageExtension::nouvelle(
///     "tailf-ncs",
///     "servicepoint",
///     "http://tail-f.com/ns/ncs",
///     Some("l3vpn"),
///     Vec::new(),
///     Vec::new(),
/// );
/// assert_eq!(u.module(), "tailf-ncs");
/// assert_eq!(u.argument(), Some("l3vpn"));
/// assert!(u.sous_instructions().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageExtension {
    /// Module qui définit l'extension.
    module: String,
    /// Nom local de l'extension.
    nom: String,
    /// Espace de noms du module qui définit l'extension.
    espace_de_noms: String,
    /// Argument de l'instance, `None` si l'instance n'en a pas.
    argument: Option<String>,
    /// Sous-instructions qui sont elles-mêmes des instances d'extension, dans l'ordre du texte.
    sous_instructions: Vec<UsageExtension>,
    /// Sous-instructions YANG ordinaires (mot-clé, argument), dans l'ordre du texte.
    instructions_yang: Vec<(String, Option<String>)>,
}

impl UsageExtension {
    /// Construit une instance, sans aucun contrôle (pour les tests et les appelants qui
    /// fabriquent des valeurs à la main).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.nom(), "e");
    /// ```
    pub fn nouvelle(
        module: &str,
        nom: &str,
        espace_de_noms: &str,
        argument: Option<&str>,
        sous_instructions: Vec<UsageExtension>,
        instructions_yang: Vec<(String, Option<String>)>,
    ) -> UsageExtension {
        UsageExtension {
            module: module.to_owned(),
            nom: nom.to_owned(),
            espace_de_noms: espace_de_noms.to_owned(),
            argument: argument.map(str::to_owned),
            sous_instructions,
            instructions_yang,
        }
    }

    /// Nom du module qui **définit** l'extension (jamais le préfixe écrit dans le texte).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.module(), "m");
    /// ```
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Nom local de l'extension (sans préfixe).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.nom(), "e");
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Espace de noms du module qui définit l'extension.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.espace_de_noms(), "urn:m");
    /// ```
    pub fn espace_de_noms(&self) -> &str {
        &self.espace_de_noms
    }

    /// Argument de l'instance : `None` si l'extension n'a pas d'argument, `Some("")` pour un
    /// argument vide écrit `""`.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", Some(""), Vec::new(), Vec::new());
    /// assert_eq!(u.argument(), Some(""));
    /// ```
    pub fn argument(&self) -> Option<&str> {
        self.argument.as_deref()
    }

    /// Les sous-instructions qui sont elles-mêmes des instances d'extension, dans l'ordre du texte.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert!(u.sous_instructions().is_empty());
    /// ```
    pub fn sous_instructions(&self) -> &[UsageExtension] {
        &self.sous_instructions
    }

    /// Les sous-instructions YANG ordinaires (mot-clé, argument), dans l'ordre du texte. Seul le
    /// premier niveau est rendu : les enfants de ces instructions ne le sont pas.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::nouvelle(
    ///     "m",
    ///     "e",
    ///     "urn:m",
    ///     None,
    ///     Vec::new(),
    ///     vec![("description".to_owned(), Some("texte".to_owned()))],
    /// );
    /// assert_eq!(u.instructions_yang().len(), 1);
    /// ```
    pub fn instructions_yang(&self) -> &[(String, Option<String>)] {
        &self.instructions_yang
    }
}

impl<'c> NoeudSchema<'c> {
    /// Toutes les instances d'extension portées par le nœud, après expansion de `uses` et
    /// d'`augment`. Jamais d'erreur : liste vide si le nœud n'en porte aucune.
    ///
    /// Ordre : d'abord les instances écrites sur le nœud lui-même (ordre du texte), puis celles
    /// venues d'un `uses` (écrites sous `uses` ou sous un `refine`), puis celles venues d'un
    /// `augment` qui cible le nœud (dans l'ordre de [`ContexteYang::modules`]). Voir la section 2
    /// de la proposition WP301.
    ///
    /// Corps : `unimplemented!("WP310")`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// for e in n.extensions() {
    ///     println!("{}:{} = {:?}", e.module(), e.nom(), e.argument());
    /// }
    /// # }
    /// ```
    pub fn extensions(&self) -> Vec<UsageExtension> {
        unimplemented!("WP310")
    }

    /// La première instance de [`NoeudSchema::extensions`] dont le module qui définit l'extension
    /// est `module` et dont le nom local est `nom`. `None` si aucune.
    ///
    /// Corps : `unimplemented!("WP310")`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// let e = n.extension("tailf-ncs", "servicepoint");
    /// assert!(e.is_none() || e.is_some_and(|u| u.argument().is_some()));
    /// # }
    /// ```
    pub fn extension(&self, _module: &str, _nom: &str) -> Option<UsageExtension> {
        unimplemented!("WP310")
    }

    /// L'argument de `ncs:servicepoint` (module `tailf-ncs`, extension `servicepoint`) quand le
    /// nœud est une `list` ou un `container` qui la porte ; `None` sinon (autre genre de nœud,
    /// extension absente, argument absent). Si le nœud porte plusieurs `servicepoint`, c'est la
    /// première de [`NoeudSchema::extensions`].
    ///
    /// Corps : `unimplemented!("WP310")`.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NoeudSchema<'_>) {
    /// if let Some(point) = n.point_de_service() {
    ///     println!("point de service : {point}");
    /// }
    /// # }
    /// ```
    pub fn point_de_service(&self) -> Option<String> {
        unimplemented!("WP310")
    }
}

impl ContexteYang {
    /// Tous les nœuds du schéma qui portent l'extension (`module` = module qui la définit, `nom` =
    /// nom local), **dans l'ordre croissant de [`IdNoeudSchema::rang`](crate::contexte::IdNoeudSchema::rang)**
    /// (ordre du document, déterministe). Vide si aucun nœud ne la porte, ou si le module est
    /// inconnu (jamais d'erreur).
    ///
    /// Corps : `unimplemented!("WP310")`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let noeuds = ctx.noeuds_avec_extension("tailf-ncs", "servicepoint");
    /// assert!(noeuds.windows(2).all(|p| p[0].id().rang() < p[1].id().rang()));
    /// # }
    /// ```
    pub fn noeuds_avec_extension(&self, _module: &str, _nom: &str) -> Vec<NoeudSchema<'_>> {
        unimplemented!("WP310")
    }

    /// Les points de service du schéma : couples (argument de `ncs:servicepoint`, nœud), dans
    /// l'ordre de [`ContexteYang::noeuds_avec_extension`]. Deux nœuds qui portent le même point
    /// sont tous deux rendus (ce n'est pas une erreur de M1).
    ///
    /// Corps : `unimplemented!("WP310")`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// let noms: Vec<String> = ctx.points_de_service().into_iter().map(|(p, _)| p).collect();
    /// println!("{noms:?}");
    /// # }
    /// ```
    pub fn points_de_service(&self) -> Vec<(String, NoeudSchema<'_>)> {
        unimplemented!("WP310")
    }

    /// Les extensions déclarées par un module (`extension` de son texte, puis de ses
    /// sous-modules dans l'ordre des `include`), dans l'ordre du texte. Vide si le module n'existe
    /// pas (jamais d'erreur). Le module est choisi comme par [`ContexteYang::module`].
    ///
    /// Corps : `unimplemented!("WP310")`.
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) {
    /// for d in ctx.definitions_extensions("tailf-ncs") {
    ///     println!("{} (argument : {:?})", d.nom(), d.argument());
    /// }
    /// # }
    /// ```
    pub fn definitions_extensions(&self, _module: &str) -> Vec<DefinitionExtension> {
        unimplemented!("WP310")
    }
}
