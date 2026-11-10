//! Arbre de données typé (contrat de WP102).
//!
//! [`ArbreDonnees`] est une configuration (ou des données d'état) validée contre un schéma : il
//! garde un `Arc<ContexteYang>` et ne contient que des nœuds du schéma. Les fichiers
//! `diff.rs`, `defauts.rs`, `validation.rs` et `codec_xml.rs` n'utilisent que l'API publique
//! ci-dessous (lecture par [`VueNoeud`], écriture par les méthodes `definir_*`, `creer`,
//! `supprimer`, `placer`, `greffer`).
//!
//! # Invariants
//!
//! - **I1** chaque valeur est conforme au type de sa feuille et en forme canonique ;
//! - **I2** chaque entrée de liste a toutes ses clés ; une clé ne change jamais (`CleImmuable`) et
//!   ne se supprime pas seule ;
//! - **I3** au plus un cas de chaque choix est présent ; écrire un nœud d'un autre cas supprime les
//!   nœuds du cas précédent (RFC 7950 §8.2) ;
//! - **I4** aucun conteneur sans `presence` n'est vide : il disparaît avec son dernier enfant et n'est
//!   jamais créé vide ;
//! - **I5** ordre des enfants d'un nœud : clés (ordre de `key`), puis les autres nœuds dans l'ordre de
//!   `NoeudSchema::enfants_donnees` ; les entrées d'une liste ou d'une liste de feuilles `ordered-by
//!   system` sont triées par valeurs de clés (ordre de `Valeur`, clé par clé), celles d'une liste
//!   `ordered-by user` sont dans l'ordre de l'utilisateur ;
//! - **I6** `==` est sémantique : mêmes nœuds, mêmes valeurs, même ordre pour les seules listes
//!   `ordered-by user` ; la marque « valeur par défaut » est ignorée ; deux arbres de schémas
//!   d'empreintes différentes ne sont jamais égaux.
//!
//! Les écritures sont **atomiques** : en cas d'erreur, l'arbre est inchangé.
//!
//! # Contextes
//!
//! Deux arbres peuvent avoir des `Arc<ContexteYang>` distincts d'empreinte égale. Depuis la
//! correction de WP101, un `IdNoeudSchema` est le rang du nœud dans l'ordre canonique et vaut
//! entre deux contextes de **même empreinte** : l'implémentation peut le comparer et le passer d'un
//! arbre à l'autre à cette condition seulement (toute opération qui combine deux arbres vérifie
//! d'abord l'égalité des empreintes : `SchemaDifferent`).
//!
//! # Marque « valeur par défaut »
//!
//! Un nœud (feuille ou entrée de liste de feuilles) peut porter `est_defaut() == true` : il a été
//! ajouté par `definir_defaut` (calcul des défauts, attribut `wd:default`). Pour `appliquer_edition`,
//! un nœud marqué est **absent** (RFC 6243 §2.3.3, mode explicite) ; pour `==`, `diff` et
//! `appliquer` (de `diff.rs`), il compte comme un nœud ordinaire.

use std::marker::PhantomData;
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use nos_yang::schema::NoeudSchema;

use crate::chemin::{CheminDonnees, Etape, Predicat};
use crate::erreurs::ErreurDonnees;
use crate::valeur::Valeur;

/// Datastore conventionnel (RFC 8342 §5.1).
///
/// ```
/// use nos_data::arbre::IdDatastore;
///
/// assert_eq!(IdDatastore::Running.identite(), "ietf-datastores:running");
/// assert_eq!(IdDatastore::Running.nom(), "running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IdDatastore {
    /// `running`.
    Running,
    /// `candidate`.
    Candidate,
    /// `startup`.
    Startup,
    /// `intended`.
    Intended,
    /// `operational`.
    Operational,
}

impl IdDatastore {
    /// Identité YANG `ietf-datastores:<nom>` (RFC 8342 §5).
    ///
    /// ```
    /// use nos_data::arbre::IdDatastore;
    ///
    /// assert_eq!(IdDatastore::Operational.identite(), "ietf-datastores:operational");
    /// ```
    pub fn identite(&self) -> &'static str {
        match self {
            IdDatastore::Running => "ietf-datastores:running",
            IdDatastore::Candidate => "ietf-datastores:candidate",
            IdDatastore::Startup => "ietf-datastores:startup",
            IdDatastore::Intended => "ietf-datastores:intended",
            IdDatastore::Operational => "ietf-datastores:operational",
        }
    }

    /// Nom court (`running`, `candidate`, `startup`, `intended`, `operational`), celui de l'élément
    /// NETCONF `<running/>`.
    ///
    /// ```
    /// use nos_data::arbre::IdDatastore;
    ///
    /// assert_eq!(IdDatastore::Candidate.nom(), "candidate");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            IdDatastore::Running => "running",
            IdDatastore::Candidate => "candidate",
            IdDatastore::Startup => "startup",
            IdDatastore::Intended => "intended",
            IdDatastore::Operational => "operational",
        }
    }
}

/// Où placer une entrée d'une liste ou d'une liste de feuilles `ordered-by user`.
///
/// `Avant` et `Apres` portent le prédicat d'une entrée **sœur** : `Predicat::Cles` (toutes les clés,
/// noms sans préfixe) pour une liste, `Predicat::Valeur` pour une liste de feuilles. `Predicat::Aucun`
/// est invalide (`AttributInvalide`).
///
/// ```
/// use nos_data::arbre::Position;
/// use nos_data::chemin::Predicat;
///
/// let p = Position::Avant(Predicat::Cles(vec![("id".to_owned(), "2".to_owned())]));
/// assert_ne!(p, Position::Dernier);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Position {
    /// En tête (`insert="first"`).
    Premier,
    /// En queue (`insert="last"`).
    Dernier,
    /// Juste avant l'entrée désignée (`insert="before"`).
    Avant(Predicat),
    /// Juste après l'entrée désignée (`insert="after"`).
    Apres(Predicat),
}

/// Vue en lecture seule d'un nœud de l'arbre. `Copy`, empruntée à l'arbre (ou au `SousArbre`).
///
/// ```no_run
/// # fn exemple(arbre: &nos_data::arbre::ArbreDonnees) {
/// for r in arbre.racines() {
///     println!("{} {}", r.module(), r.nom());
/// }
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct VueNoeud<'a> {
    _arbre: PhantomData<&'a ArbreDonnees>,
}

impl<'a> VueNoeud<'a> {
    /// Nom local du nœud.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { assert_eq!(v.nom(), "interface"); }
    /// ```
    pub fn nom(&self) -> &'a str {
        unimplemented!()
    }

    /// Nom du module qui définit le nœud.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { assert_eq!(v.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'a str {
        unimplemented!()
    }

    /// Nœud de schéma correspondant (jamais `Choix` ni `Cas`).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { let _g = v.schema().genre(); }
    /// ```
    pub fn schema(&self) -> NoeudSchema<'a> {
        unimplemented!()
    }

    /// Chemin normalisé du nœud depuis la racine de l'arbre. Pour une vue prise dans un
    /// `SousArbre`, le chemin est prolongé à partir du chemin d'origine du sous-arbre.
    /// Complexité O(profondeur).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { println!("{}", v.chemin()); }
    /// ```
    pub fn chemin(&self) -> CheminDonnees {
        unimplemented!()
    }

    /// Le pas qui désigne ce nœud depuis son parent : module `Some`, prédicat `Cles` (ordre de `key`,
    /// valeurs canoniques) pour une entrée de liste, `Valeur` pour une entrée de liste de feuilles,
    /// `Aucun` sinon. Complexité O(nombre de clés).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { let _e = v.etape(); }
    /// ```
    pub fn etape(&self) -> Etape {
        unimplemented!()
    }

    /// Valeur d'une feuille ou d'une entrée de liste de feuilles ; `None` pour les autres genres.
    /// Une feuille `empty` rend `Some(&Valeur::Vide)`.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { let _x = v.valeur(); }
    /// ```
    pub fn valeur(&self) -> Option<&'a Valeur> {
        unimplemented!()
    }

    /// Enfants dans l'ordre I5 (clés d'abord). Vide pour une feuille ou une entrée de liste de
    /// feuilles. Complexité O(nombre d'enfants).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) {
    /// let noms: Vec<&str> = v.enfants().iter().map(|e| e.nom()).collect();
    /// # let _ = noms; }
    /// ```
    pub fn enfants(&self) -> Vec<VueNoeud<'a>> {
        unimplemented!()
    }

    /// L'enfant désigné par `etape`. Le pas peut être non normalisé (module `None`, clés dans le
    /// désordre, valeurs non canoniques) : il est normalisé avant la recherche ; un pas invalide
    /// donne `None`. Complexité O(log n) au plus sur la largeur du nœud.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) {
    /// use nos_data::chemin::Etape;
    /// let _mtu = v.enfant(&Etape::simple(None, "mtu"));
    /// # }
    /// ```
    pub fn enfant(&self, _etape: &Etape) -> Option<VueNoeud<'a>> {
        unimplemented!()
    }

    /// `true` si le nœud porte la marque « valeur par défaut » (voir `definir_defaut`).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { assert!(!v.est_defaut()); }
    /// ```
    pub fn est_defaut(&self) -> bool {
        unimplemented!()
    }
}

/// Parcours en profondeur (préfixe) d'un arbre, dans l'ordre I5. Voir [`ArbreDonnees::parcourir`].
///
/// ```no_run
/// # fn exemple(arbre: &nos_data::arbre::ArbreDonnees) {
/// let n = arbre.parcourir().count();
/// assert_eq!(n, arbre.taille());
/// # }
/// ```
#[derive(Debug)]
pub struct ParcoursArbre<'a> {
    _arbre: PhantomData<&'a ArbreDonnees>,
}

impl<'a> Iterator for ParcoursArbre<'a> {
    type Item = (CheminDonnees, VueNoeud<'a>);

    /// Nœud suivant ; chaque nœud est rendu avant ses enfants.
    fn next(&mut self) -> Option<Self::Item> {
        unimplemented!()
    }
}

/// Un nœud et ses descendants, détaché de l'arbre. `Clone`, `Debug`, `Send + Sync`.
///
/// `==` est sémantique (I6) : même schéma (empreinte), même pas racine, mêmes descendants, marques
/// ignorées.
///
/// ```no_run
/// # fn exemple(arbre: &nos_data::arbre::ArbreDonnees, c: &nos_data::chemin::CheminDonnees) {
/// if let Some(s) = arbre.sous_arbre(c) {
///     assert_eq!(s.vue().chemin(), *c);
/// }
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct SousArbre {
    schema: Arc<ContexteYang>,
}

impl SousArbre {
    /// Vue sur la racine du sous-arbre ; la navigation est celle d'un arbre. `vue().chemin()` part
    /// du chemin d'origine du sous-arbre.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { let _n = s.vue().nom(); }
    /// ```
    pub fn vue(&self) -> VueNoeud<'_> {
        unimplemented!()
    }

    /// Chemin d'origine du nœud racine du sous-arbre.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { let _c = s.chemin(); }
    /// ```
    pub fn chemin(&self) -> CheminDonnees {
        unimplemented!()
    }

    /// Nombre de nœuds (même définition que `ArbreDonnees::taille`).
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { assert!(s.taille() >= 1); }
    /// ```
    pub fn taille(&self) -> usize {
        unimplemented!()
    }

    /// Empreinte du schéma du sous-arbre.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { let _e = s.empreinte_schema(); }
    /// ```
    pub fn empreinte_schema(&self) -> EmpreinteSchema {
        self.schema.empreinte()
    }
}

impl PartialEq for SousArbre {
    /// Égalité sémantique (I6).
    fn eq(&self, _autre: &SousArbre) -> bool {
        unimplemented!()
    }
}

impl Eq for SousArbre {}

/// Arbre de données validé contre un schéma. `Send + Sync + Clone + Debug`.
///
/// `clone` est en O(n). `==` est en O(n) et sémantique (I6).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_data::arbre::ArbreDonnees;
/// use nos_data::chemin::CheminDonnees;
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let ctx = Arc::new(nos_yang::contexte::ConstructeurContexte::nouveau().compiler()?);
/// let mut a = ArbreDonnees::nouveau(ctx);
/// a.definir_texte(&CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?, "1500")?;
/// assert_eq!(a.taille(), 4); // reseau, interface, nom (clé), mtu
/// # Ok(()) }
/// ```
#[derive(Debug, Clone)]
pub struct ArbreDonnees {
    schema: Arc<ContexteYang>,
}

impl ArbreDonnees {
    /// Arbre vide pour ce schéma.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
    /// let a = nos_data::arbre::ArbreDonnees::nouveau(ctx);
    /// assert!(a.est_vide());
    /// # }
    /// ```
    pub fn nouveau(schema: Arc<ContexteYang>) -> ArbreDonnees {
        ArbreDonnees { schema }
    }

    /// Le contexte de schéma de l'arbre.
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { let _ctx = a.schema(); }
    /// ```
    pub fn schema(&self) -> &Arc<ContexteYang> {
        &self.schema
    }

    /// Empreinte du schéma (`schema().empreinte()`).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { println!("{}", a.empreinte_schema()); }
    /// ```
    pub fn empreinte_schema(&self) -> EmpreinteSchema {
        self.schema.empreinte()
    }

    /// `true` si l'arbre n'a aucun nœud.
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { assert!(a.est_vide() == (a.taille() == 0)); }
    /// ```
    pub fn est_vide(&self) -> bool {
        unimplemented!()
    }

    /// Nombre de nœuds : chaque conteneur, entrée de liste, feuille (clés comprises) et entrée de
    /// liste de feuilles compte pour 1. Les nœuds marqués « défaut » comptent. **O(1)** (l'arbre tient le
    /// compte).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { let _n = a.taille(); }
    /// ```
    pub fn taille(&self) -> usize {
        unimplemented!()
    }

    /// Le nœud désigné par `chemin`, ou `None` s'il n'existe pas ou si le chemin est invalide. Le
    /// chemin peut être non normalisé (il est résolu d'abord). La racine (chemin vide) n'est pas un
    /// nœud : `None`. Complexité O(profondeur × log largeur).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']")?;
    /// if let Some(v) = a.obtenir(&c) { println!("{}", v.nom()); }
    /// # Ok(()) }
    /// ```
    pub fn obtenir(&self, _chemin: &CheminDonnees) -> Option<VueNoeud<'_>> {
        unimplemented!()
    }

    /// Nœuds de premier niveau, dans l'ordre I5 (ordre des modules puis du schéma).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { let _r = a.racines(); }
    /// ```
    pub fn racines(&self) -> Vec<VueNoeud<'_>> {
        unimplemented!()
    }

    /// Parcours préfixe de tous les nœuds avec leur chemin normalisé, dans l'ordre I5. O(n) (plus
    /// O(profondeur) par chemin construit).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) {
    /// for (chemin, vue) in a.parcourir() { println!("{chemin} {}", vue.nom()); }
    /// # }
    /// ```
    pub fn parcourir(&self) -> ParcoursArbre<'_> {
        unimplemented!()
    }

    /// Définit la feuille (ou ajoute l'entrée de liste de feuilles) désignée par `chemin`.
    ///
    /// Crée les parents : conteneurs, entrées de liste (clés comprises, prises du prédicat). La
    /// valeur est vérifiée par `Valeur::conforme_a`. Pour une `ListeFeuilles`, le prédicat `[.='v']`
    /// doit être égal à `valeur` ; l'entrée est ajoutée en dernier si la liste est `ordered-by user`
    /// (sans effet si elle existe déjà). Écrire une clé avec sa valeur actuelle est sans effet.
    /// Retire la marque « défaut » du nœud. Applique I3 (suppression des nœuds d'un autre cas).
    ///
    /// Erreurs : résolution du chemin (`CheminInconnu`, `ClesManquantes`, `PredicatInvalide`,
    /// `ValeurInvalide`, `GenreIncompatible` si le nœud n'est ni feuille ni liste de feuilles),
    /// `ValeurInvalide` (valeur non conforme), `PredicatInvalide` (`[.='v']` différent de la valeur),
    /// `CleImmuable` (le chemin désigne la feuille clé d'une entrée, par exemple
    /// `/interface[nom='eth0']/nom`, avec une valeur différente de celle du prédicat). Atomique.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::valeur::Valeur;
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// a.definir_feuille(&c, Valeur::Uint16(1500))?;
    /// # Ok(()) }
    /// ```
    pub fn definir_feuille(
        &mut self,
        _chemin: &CheminDonnees,
        _valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }

    /// Comme `definir_feuille`, avec la valeur lue par `Valeur::depuis_lexical` d'après le type de
    /// la feuille désignée. Erreur `ValeurInvalide` avec `chemin` = chemin de l'instance.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// a.definir_texte(&CheminDonnees::analyser("/ex-reseau:reseau/description")?, "coeur")?;
    /// # Ok(()) }
    /// ```
    pub fn definir_texte(
        &mut self,
        _chemin: &CheminDonnees,
        _texte: &str,
    ) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }

    /// Crée le nœud sans valeur désigné par `chemin` : conteneur **avec** `presence`, entrée de
    /// liste (avec ses clés), entrée de liste de feuilles, feuille de type `empty`. Rend `Ok(true)`
    /// si créé, `Ok(false)` s'il existait déjà (un nœud marqué « défaut » est remplacé par un nœud
    /// explicite : `Ok(true)`). Crée les parents ; ajoute en dernier dans une liste `ordered-by user` ;
    /// applique I3 ; retire la marque.
    ///
    /// Erreurs : résolution du chemin ; `GenreIncompatible` pour un conteneur sans `presence` (I4),
    /// une feuille d'un autre type que `empty` ou tout autre genre. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// let nouvelle = a.creer(&CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth1']")?)?;
    /// assert!(nouvelle);
    /// # Ok(()) }
    /// ```
    pub fn creer(&mut self, _chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        unimplemented!()
    }

    /// Supprime le nœud et tout son sous-arbre (marqué « défaut » ou non). `Ok(false)` s'il
    /// n'existait pas (chemin valide). Les ancêtres conteneurs sans `presence` devenus vides sont
    /// supprimés (I4) ; ceux avec `presence` et les entrées de liste restent.
    ///
    /// Erreurs : résolution du chemin ; `CleImmuable` pour une feuille clé désignée seule ;
    /// `GenreIncompatible` pour la racine. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// let existait = a.supprimer(&CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth1']")?)?;
    /// # let _ = existait; Ok(()) }
    /// ```
    pub fn supprimer(&mut self, _chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        unimplemented!()
    }

    /// Crée ou déplace une entrée d'une liste (ou d'une liste de feuilles) `ordered-by user`.
    ///
    /// L'entrée est créée (sans autre contenu que ses clés, ou avec sa valeur) si elle n'existe pas,
    /// sinon déplacée sans changer son contenu. `Premier` / `Dernier` : en tête / en queue ;
    /// `Avant(p)` / `Apres(p)` : à côté de l'entrée sœur désignée par `p` (RFC 7950 §7.7.9, §7.8.6).
    /// Placer une entrée à sa place actuelle est sans effet.
    ///
    /// Erreurs : résolution du chemin ; `GenreIncompatible` si la liste n'est pas `ordered-by user`
    /// (ou si le nœud n'est ni liste ni liste de feuilles) ; `AttributInvalide` (`attribut` `"key"` ou
    /// `"value"`) si `p` n'est pas du bon genre, n'a pas exactement les clés de la liste, a une
    /// valeur invalide pour leur type, ou désigne l'entrée elle-même ; `InstanceManquante` si
    /// l'entrée de référence n'existe pas. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::arbre::Position;
    /// use nos_data::chemin::{CheminDonnees, Predicat};
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/regle[id='3']")?;
    /// a.placer(&c, Position::Avant(Predicat::Cles(vec![("id".to_owned(), "1".to_owned())])))?;
    /// # Ok(()) }
    /// ```
    pub fn placer(
        &mut self,
        _chemin: &CheminDonnees,
        _position: Position,
    ) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }

    /// Copie détachée du nœud désigné et de ses descendants, ou `None` s'il n'existe pas.
    /// Complexité O(taille du sous-arbre).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees, c: &nos_data::chemin::CheminDonnees) {
    /// let _s = a.sous_arbre(c);
    /// # }
    /// ```
    pub fn sous_arbre(&self, _chemin: &CheminDonnees) -> Option<SousArbre> {
        unimplemented!()
    }

    /// Remplace par `sous_arbre` le nœud désigné par `chemin` (ou le crée, avec ses parents, s'il
    /// n'existe pas). Une entrée existante d'une liste `ordered-by user` garde sa place ; une
    /// nouvelle est ajoutée en dernier. Applique I3 et I4. Les marques « défaut » du sous-arbre sont
    /// conservées.
    ///
    /// Erreurs : résolution du chemin ; `SchemaDifferent` si les empreintes diffèrent ;
    /// `PredicatInvalide` si le dernier pas de `chemin` n'est pas celui du sous-arbre (même module,
    /// même nom, mêmes clés) ; `GenreIncompatible` pour la racine. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, b: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']")?;
    /// if let Some(s) = b.sous_arbre(&c) { a.greffer(&c, s)?; }
    /// # Ok(()) }
    /// ```
    pub fn greffer(
        &mut self,
        _chemin: &CheminDonnees,
        _sous_arbre: SousArbre,
    ) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }

    /// Nouvel arbre qui contient les sous-arbres demandés, avec leurs ancêtres et, pour chaque
    /// entrée de liste ancêtre, ses clés (et rien d'autre). Les chemins absents ou invalides sont
    /// ignorés. Si un chemin désigne un ancêtre d'un autre, le plus haut l'emporte (tout son
    /// sous-arbre). L'ordre des chemins est sans effet. Les marques sont conservées. Pour une liste
    /// `ordered-by user`, l'ordre relatif des entrées retenues est celui de l'arbre source.
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// let petit = a.extraire(&[CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?]);
    /// assert!(petit.taille() <= a.taille());
    /// # Ok(()) }
    /// ```
    pub fn extraire(&self, _chemins: &[CheminDonnees]) -> ArbreDonnees {
        unimplemented!()
    }

    /// Crée une feuille (ou une entrée de liste de feuilles) marquée `est_defaut() == true`, avec
    /// ses parents (non marqués).
    ///
    /// `valeur` doit être l'un des défauts effectifs du nœud (`NoeudSchema::defauts`, lus par
    /// `Valeur::depuis_lexical`). Cette fonction ne vérifie pas que le défaut est « en usage »
    /// (c'est le rôle de `forme_complete`). Si le nœud existe déjà marqué : sans effet ; s'il existe
    /// explicite : `DonneesExistantes`.
    ///
    /// Erreurs : résolution du chemin ; `ValeurInvalide` si `valeur` n'est pas un défaut effectif
    /// (ou pas conforme) ; `GenreIncompatible` pour un nœud qui n'est ni feuille ni liste de
    /// feuilles ; `DonneesExistantes`. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::valeur::Valeur;
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// a.definir_defaut(&c, Valeur::Uint16(1500))?;
    /// assert!(a.obtenir(&c).is_some_and(|v| v.est_defaut()));
    /// # Ok(()) }
    /// ```
    pub fn definir_defaut(
        &mut self,
        _chemin: &CheminDonnees,
        _valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        unimplemented!()
    }

    /// Retire la marque « défaut » du nœud (il devient explicite). Rend `true` si une marque a été
    /// retirée, `false` sinon (nœud absent, invalide ou non marqué).
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, c: &nos_data::chemin::CheminDonnees) {
    /// let _retiree = a.retirer_marque(c);
    /// # }
    /// ```
    pub fn retirer_marque(&mut self, _chemin: &CheminDonnees) -> bool {
        unimplemented!()
    }
}

impl PartialEq for ArbreDonnees {
    /// Égalité sémantique (I6). Deux arbres d'empreintes de schéma différentes ne sont pas égaux.
    fn eq(&self, _autre: &ArbreDonnees) -> bool {
        unimplemented!()
    }
}

impl Eq for ArbreDonnees {}

/// Vérification à la compilation : l'arbre et ses vues sont partageables entre fils.
const fn exige_send_sync<T: Send + Sync>() {}
const _: () = exige_send_sync::<ArbreDonnees>();
const _: () = exige_send_sync::<SousArbre>();
const _: () = exige_send_sync::<VueNoeud<'static>>();
