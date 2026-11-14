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

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema, IdNoeudSchema};
use nos_yang::schema::{GenreNoeud, GenreType, NoeudSchema};

use crate::chemin::{
    CheminDonnees, Etape, PasResolu, Predicat, avec_chemin, resoudre_depuis_contexte, resoudre_pas,
    texte_predicat,
};
use crate::erreurs::ErreurDonnees;
use crate::valeur::{Valeur, egales_pour_noeud};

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
    arene: &'a Arene,
    ctx: &'a ContexteYang,
    base: &'a [Etape],
    id: Id,
    schema: NoeudSchema<'a>,
}

impl<'a> VueNoeud<'a> {
    /// Vue sur le nœud `id` ; `None` si le schéma ne connaît pas son nœud de schéma (impossible pour
    /// un nœud inséré par cette bibliothèque).
    fn nouvelle(
        arene: &'a Arene,
        ctx: &'a ContexteYang,
        base: &'a [Etape],
        id: Id,
    ) -> Option<VueNoeud<'a>> {
        let schema = ctx.noeud_par_id(arene.noeud(id).schema)?;
        Some(VueNoeud {
            arene,
            ctx,
            base,
            id,
            schema,
        })
    }

    /// Nom local du nœud.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { assert_eq!(v.nom(), "interface"); }
    /// ```
    pub fn nom(&self) -> &'a str {
        self.schema.nom()
    }

    /// Nom du module qui définit le nœud.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { assert_eq!(v.module(), "ex-reseau"); }
    /// ```
    pub fn module(&self) -> &'a str {
        self.schema.module()
    }

    /// Nœud de schéma correspondant (jamais `Choix` ni `Cas`).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { let _g = v.schema().genre(); }
    /// ```
    pub fn schema(&self) -> NoeudSchema<'a> {
        self.schema
    }

    /// Chemin normalisé du nœud depuis la racine de l'arbre. Pour une vue prise dans un
    /// `SousArbre`, le chemin est prolongé à partir du chemin d'origine du sous-arbre.
    /// Complexité O(profondeur).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { println!("{}", v.chemin()); }
    /// ```
    pub fn chemin(&self) -> CheminDonnees {
        let mut etapes = Vec::new();
        let mut courant = Some(*self);
        while let Some(vue) = courant {
            etapes.push(vue.etape());
            let parent = self.arene.noeud(vue.id).parent;
            courant = if parent == AUCUN {
                None
            } else {
                VueNoeud::nouvelle(self.arene, self.ctx, self.base, parent)
            };
        }
        etapes.reverse();
        let mut tout = self.base.to_vec();
        tout.extend(etapes);
        CheminDonnees::depuis_etapes(tout)
    }

    /// Le pas qui désigne ce nœud depuis son parent : module `Some`, prédicat `Cles` (ordre de `key`,
    /// valeurs canoniques) pour une entrée de liste, `Valeur` pour une entrée de liste de feuilles,
    /// `Aucun` sinon. Complexité O(nombre de clés).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { let _e = v.etape(); }
    /// ```
    pub fn etape(&self) -> Etape {
        let predicat = match self.schema.genre() {
            GenreNoeud::Liste => Predicat::Cles(
                self.schema
                    .cles()
                    .iter()
                    .zip(self.arene.valeurs_des_cles(self.id))
                    .map(|(cle, valeur)| (cle.nom().to_owned(), valeur.canonique()))
                    .collect(),
            ),
            GenreNoeud::ListeFeuilles => {
                Predicat::Valeur(self.valeur().map(Valeur::canonique).unwrap_or_default())
            }
            _ => Predicat::Aucun,
        };
        Etape {
            module: Some(self.schema.module().to_owned()),
            nom: self.schema.nom().to_owned(),
            predicat,
        }
    }

    /// Valeur d'une feuille ou d'une entrée de liste de feuilles ; `None` pour les autres genres.
    /// Une feuille `empty` rend `Some(&Valeur::Vide)`.
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { let _x = v.valeur(); }
    /// ```
    pub fn valeur(&self) -> Option<&'a Valeur> {
        self.arene.noeud(self.id).valeur.as_ref()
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
        self.arene
            .enfants_ids(self.id)
            .into_iter()
            .filter_map(|enfant| VueNoeud::nouvelle(self.arene, self.ctx, self.base, enfant))
            .collect()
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
    pub fn enfant(&self, etape: &Etape) -> Option<VueNoeud<'a>> {
        let racine = |_: &str, _: &str| -> Option<NoeudSchema<'a>> { None };
        let prefixe = Vec::<Etape>::new;
        let pas = resoudre_pas(Some(self.schema), etape, &racine, &prefixe).ok()?;
        let enfant = self.arene.chercher(self.id, pas.noeud, &pas.cles)?;
        VueNoeud::nouvelle(self.arene, self.ctx, self.base, enfant)
    }

    /// `true` si le nœud porte la marque « valeur par défaut » (voir `definir_defaut`).
    ///
    /// ```no_run
    /// # fn exemple(v: nos_data::arbre::VueNoeud<'_>) { assert!(!v.est_defaut()); }
    /// ```
    pub fn est_defaut(&self) -> bool {
        self.arene.noeud(self.id).defaut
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
    arene: &'a Arene,
    ctx: &'a ContexteYang,
    /// Un niveau par ancêtre : ses enfants restant à rendre, le prochain en dernier.
    pile: Vec<Vec<Id>>,
    chemin: Vec<Etape>,
}

impl<'a> Iterator for ParcoursArbre<'a> {
    type Item = (CheminDonnees, VueNoeud<'a>);

    /// Nœud suivant ; chaque nœud est rendu avant ses enfants.
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let enfant = match self.pile.last_mut()?.pop() {
                Some(enfant) => enfant,
                None => {
                    self.pile.pop();
                    if !self.pile.is_empty() {
                        self.chemin.pop();
                    }
                    continue;
                }
            };
            let vue = VueNoeud::nouvelle(self.arene, self.ctx, &[], enfant)?;
            self.chemin.push(vue.etape());
            let mut fils = self.arene.enfants_ids(enfant);
            fils.reverse();
            self.pile.push(fils);
            return Some((CheminDonnees::depuis_etapes(self.chemin.clone()), vue));
        }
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
    arene: Arene,
    origine: CheminDonnees,
}

impl SousArbre {
    /// Vue sur la racine du sous-arbre ; la navigation est celle d'un arbre. `vue().chemin()` part
    /// du chemin d'origine du sous-arbre.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { let _n = s.vue().nom(); }
    /// ```
    pub fn vue(&self) -> VueNoeud<'_> {
        match self.vue_si_possible() {
            Some(vue) => vue,
            // SÛRETÉ : `vue_si_possible` ne rend `None` que si le contexte ne connaît pas
            // l'identifiant de schéma de la racine ou si l'arène est vide. Or un `SousArbre` n'est
            // construit que par `ArbreDonnees::sous_arbre`, qui copie un nœud existant de l'arbre
            // (donc d'identifiant issu de ce même contexte, partagé par `Arc` et immuable) ; le
            // contexte ne change jamais et l'arène du sous-arbre n'est modifiée par aucune API
            // publique. La branche est donc impossible ; la signature de `vue` n'offre pas de
            // valeur de repli.
            None => etat_impossible(),
        }
    }

    /// Chemin d'origine du nœud racine du sous-arbre.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { let _c = s.chemin(); }
    /// ```
    pub fn chemin(&self) -> CheminDonnees {
        self.origine.clone()
    }

    /// Nombre de nœuds (même définition que `ArbreDonnees::taille`).
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { assert!(s.taille() >= 1); }
    /// ```
    pub fn taille(&self) -> usize {
        self.arene.vivants
    }

    /// Empreinte du schéma du sous-arbre.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_data::arbre::SousArbre) { let _e = s.empreinte_schema(); }
    /// ```
    pub fn empreinte_schema(&self) -> EmpreinteSchema {
        self.schema.empreinte()
    }

    /// Identifiant du nœud racine du sous-arbre.
    fn racine_id(&self) -> Option<Id> {
        self.arene.enfants_ids(AUCUN).first().copied()
    }

    /// Chemin du parent du nœud racine (le prolongement des chemins des vues).
    fn base(&self) -> &[Etape] {
        self.origine
            .etapes()
            .split_last()
            .map_or(&[][..], |(_, base)| base)
    }

    /// Vue sur la racine, `None` si le schéma ne connaît pas son nœud (impossible pour un sous-arbre
    /// construit par `ArbreDonnees::sous_arbre`).
    fn vue_si_possible(&self) -> Option<VueNoeud<'_>> {
        VueNoeud::nouvelle(&self.arene, &self.schema, self.base(), self.racine_id()?)
    }
}

impl PartialEq for SousArbre {
    /// Égalité sémantique (I6).
    fn eq(&self, autre: &SousArbre) -> bool {
        self.schema.empreinte() == autre.schema.empreinte()
            && match (self.racine_id(), autre.racine_id()) {
                (Some(a), Some(b)) => noeuds_egaux(&self.arene, a, &autre.arene, b),
                (None, None) => true,
                _ => false,
            }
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
    arene: Arene,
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
        ArbreDonnees {
            schema,
            arene: Arene::default(),
        }
    }

    /// Réserve de la capacité pour au moins `capacite` nœuds supplémentaires dans l'arène interne.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) { a.reserver(1024); }
    /// ```
    #[doc(hidden)]
    pub fn reserver(&mut self, capacite: usize) {
        self.arene.noeuds.reserve(capacite);
    }

    /// Crée un constructeur en bloc réutilisant les préfixes de chemins et le cache de schéma.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let mut c = a.constructeur();
    /// c.inserer("/ex-reseau:reseau/description", Some("coeur"))?;
    /// # Ok(()) }
    /// ```
    #[doc(hidden)]
    pub fn constructeur(&mut self) -> ConstructeurArbre<'_> {
        ConstructeurArbre::nouveau(self)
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
        self.arene.vivants == 0
    }

    /// Nombre de nœuds : chaque conteneur, entrée de liste, feuille (clés comprises) et entrée de
    /// liste de feuilles compte pour 1. Les nœuds marqués « défaut » comptent. **O(1)** (l'arbre tient le
    /// compte).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { let _n = a.taille(); }
    /// ```
    pub fn taille(&self) -> usize {
        self.arene.vivants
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
    pub fn obtenir(&self, chemin: &CheminDonnees) -> Option<VueNoeud<'_>> {
        let pas = resoudre_noeud(&self.schema, chemin).ok()?;
        let ids = self.arene.chemin_existant(&pas);
        if ids.len() != pas.len() {
            return None;
        }
        VueNoeud::nouvelle(&self.arene, &self.schema, &[], *ids.last()?)
    }

    /// Nœuds de premier niveau, dans l'ordre I5 (ordre des modules puis du schéma).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees) { let _r = a.racines(); }
    /// ```
    pub fn racines(&self) -> Vec<VueNoeud<'_>> {
        self.arene
            .enfants_ids(AUCUN)
            .into_iter()
            .filter_map(|id| VueNoeud::nouvelle(&self.arene, &self.schema, &[], id))
            .collect()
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
        let mut racines = self.arene.enfants_ids(AUCUN);
        racines.reverse();
        ParcoursArbre {
            arene: &self.arene,
            ctx: &self.schema,
            pile: vec![racines],
            chemin: Vec::new(),
        }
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
    /// `ValeurInvalide` (valeur non conforme, ou `instance-identifier` qui n'est pas déjà sous sa
    /// forme normalisée ou dont le chemin ne se résout pas), `PredicatInvalide` (`[.='v']`
    /// différent de la valeur),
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
        chemin: &CheminDonnees,
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.ecrire_feuille(&self.schema, &pas, valeur)
    }

    /// Comme `definir_feuille`, avec la valeur lue par `Valeur::depuis_lexical` d'après le type de
    /// la feuille désignée. Erreur `ValeurInvalide` avec `chemin` = chemin de l'instance. Un
    /// `instance-identifier` est **normalisé** contre le schéma complet de l'arbre
    /// (`CheminDonnees::resoudre` : clés dans l'ordre de `key`, valeurs canoniques, clés
    /// manquantes refusées), quel que soit le nœud de premier niveau visé.
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// a.definir_texte(&CheminDonnees::analyser("/ex-reseau:reseau/description")?, "coeur")?;
    /// # Ok(()) }
    /// ```
    pub fn definir_texte(
        &mut self,
        chemin: &CheminDonnees,
        texte: &str,
    ) -> Result<(), ErreurDonnees> {
        definir_texte_interne(&self.schema, &mut self.arene, chemin, texte)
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
    pub fn creer(&mut self, chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.creer_chemin(&pas)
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
    pub fn supprimer(&mut self, chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.supprimer_chemin(&pas)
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
        chemin: &CheminDonnees,
        position: Position,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.placer_chemin(&pas, position)
    }

    /// Copie détachée du nœud désigné et de ses descendants, ou `None` s'il n'existe pas.
    /// Complexité O(taille du sous-arbre).
    ///
    /// ```no_run
    /// # fn exemple(a: &nos_data::arbre::ArbreDonnees, c: &nos_data::chemin::CheminDonnees) {
    /// let _s = a.sous_arbre(c);
    /// # }
    /// ```
    pub fn sous_arbre(&self, chemin: &CheminDonnees) -> Option<SousArbre> {
        let pas = resoudre_noeud(&self.schema, chemin).ok()?;
        let ids = self.arene.chemin_existant(&pas);
        if ids.len() != pas.len() {
            return None;
        }
        let mut arene = Arene::default();
        let dernier = pas.last()?;
        let id = *ids.last()?;
        let cles_stockees = self.arene.cles_de(id);
        arene.importer(
            &self.arene,
            id,
            AUCUN,
            (
                ordre_de(dernier.noeud),
                genre_de(dernier.noeud),
                &cles_stockees,
                union_cles_peuvent_avoir_un_alias(dernier.noeud, &cles_stockees),
            ),
            Place::Tri,
            Selection::Tout,
        );
        Some(SousArbre {
            schema: Arc::clone(&self.schema),
            arene,
            origine: chemin_de(&pas),
        })
    }

    /// Remplace par `sous_arbre` le nœud désigné par `chemin` (ou le crée, avec ses parents, s'il
    /// n'existe pas). Une entrée existante d'une liste `ordered-by user` garde sa place ; une
    /// nouvelle est ajoutée en dernier. Applique I3 et I4. Les marques « défaut » du sous-arbre sont
    /// conservées.
    ///
    /// Erreurs : `SchemaDifferent` si les empreintes diffèrent (contrôlé avant tout le reste) ;
    /// résolution du chemin ;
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
        chemin: &CheminDonnees,
        sous_arbre: SousArbre,
    ) -> Result<(), ErreurDonnees> {
        if sous_arbre.schema.empreinte() != self.schema.empreinte() {
            return Err(ErreurDonnees::SchemaDifferent {
                attendu: self.schema.empreinte(),
                trouve: sous_arbre.schema.empreinte(),
            });
        }
        let pas = resoudre_noeud(&self.schema, chemin)?;
        let chemin = chemin_de(&pas);
        let (dernier, ancetres) = pas.split_last().ok_or_else(racine_non_noeud)?;
        let racine = sous_arbre.racine_id();
        let etape_sous = sous_arbre.vue_si_possible().map(|v| v.etape());
        let racine = match (racine, etape_sous) {
            (Some(racine), Some(etape)) if etape == dernier.etape => racine,
            _ => {
                return Err(ErreurDonnees::PredicatInvalide {
                    chemin,
                    raison: "le dernier pas du chemin ne désigne pas la racine du sous-arbre"
                        .to_owned(),
                });
            }
        };
        if dernier.noeud.est_cle() {
            let attendue = ancetres
                .last()
                .zip(rang_de_cle(dernier.noeud))
                .and_then(|(parent, rang)| parent.cles.get(rang));
            if !sous_arbre
                .arene
                .noeud(racine)
                .valeur
                .as_ref()
                .zip(attendue)
                .is_some_and(|(actuelle, attendue)| {
                    egales_pour_noeud(dernier.noeud, actuelle, attendue)
                })
            {
                return Err(ErreurDonnees::CleImmuable { chemin });
            }
        }
        self.arene
            .greffer_chemin(ancetres, dernier, &sous_arbre.arene, racine);
        Ok(())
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
    pub fn extraire(&self, chemins: &[CheminDonnees]) -> ArbreDonnees {
        let mut choisis: HashSet<Id> = HashSet::new();
        for chemin in chemins {
            let Ok(pas) = resoudre_noeud(&self.schema, chemin) else {
                continue;
            };
            let ids = self.arene.chemin_existant(&pas);
            if ids.len() == pas.len() {
                choisis.extend(ids.last().copied());
            }
        }
        let mut ancetres: HashSet<Id> = HashSet::new();
        for &id in &choisis {
            let mut parent = self.arene.noeud(id).parent;
            while parent != AUCUN && ancetres.insert(parent) {
                parent = self.arene.noeud(parent).parent;
            }
        }
        let filtre = Filtre {
            choisis: &choisis,
            ancetres: &ancetres,
        };
        let mut arene = Arene::default();
        arene.importer_enfants(&self.arene, AUCUN, AUCUN, Selection::Filtre(&filtre));
        ArbreDonnees {
            schema: Arc::clone(&self.schema),
            arene,
        }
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
    /// feuilles ; `DonneesExistantes` ; `CasMultiples` (un autre cas du même choix est présent : rien
    /// n'est effacé) ; `PredicatInvalide` (le prédicat `[.='v']` d'une liste de feuilles diffère de
    /// la valeur). Une valeur `instance-identifier` doit être déjà normalisée (`ValeurInvalide`
    /// sinon). Atomique.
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
        chemin: &CheminDonnees,
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.definir_defaut_chemin(&self.schema, &pas, valeur)
    }

    /// Retire la marque « défaut » du nœud (il devient explicite). Rend `true` si une marque a été
    /// retirée, `false` sinon (nœud absent, invalide ou non marqué).
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, c: &nos_data::chemin::CheminDonnees) {
    /// let _retiree = a.retirer_marque(c);
    /// # }
    /// ```
    pub fn retirer_marque(&mut self, chemin: &CheminDonnees) -> bool {
        let Ok(pas) = resoudre_noeud(&self.schema, chemin) else {
            return false;
        };
        let ids = self.arene.chemin_existant(&pas);
        match ids.last() {
            Some(&id) if ids.len() == pas.len() => {
                let noeud = self.arene.noeud_mut(id);
                std::mem::replace(&mut noeud.defaut, false)
            }
            _ => false,
        }
    }
}

impl PartialEq for ArbreDonnees {
    /// Égalité sémantique (I6). Deux arbres d'empreintes de schéma différentes ne sont pas égaux.
    fn eq(&self, autre: &ArbreDonnees) -> bool {
        self.empreinte_schema() == autre.empreinte_schema()
            && self.arene.vivants == autre.arene.vivants
            && enfants_egaux(&self.arene, AUCUN, &autre.arene, AUCUN)
    }
}

impl Eq for ArbreDonnees {}

// ---------------------------------------------------------------------------------------------
// Représentation interne
//
// Les nœuds vivent dans une arène (`Vec<Noeud>`) adressée par index. Les enfants d'un nœud sont
// rangés en groupes, un par nœud de schéma, triés par `ordre` (clés d'abord, dans l'ordre de `key`,
// puis le rang du nœud de schéma, qui suit `enfants_donnees`) : I5. Un groupe est
// - `Un` : un conteneur ou une feuille (au plus une instance) ;
// - `Systeme` : une liste ou liste de feuilles `ordered-by system`, dans un `BTreeMap` trié par
//   valeurs d'identification (clé par clé, ordre de `Valeur`) ;
// - `Utilisateur` : une liste `ordered-by user`, chaînée (`prec` / `suiv` dans chaque nœud) avec une
//   table de hachage valeurs d'identification vers nœud.
//
// Complexités (la « largeur » est celle des données) : recherche, insertion et suppression d'une
// entrée en O(log largeur) pour une liste système, en O(1) pour une liste utilisateur (y compris
// `placer` avant, après, en tête ou en queue) ; chaque pas d'un chemin ajoute une recherche binaire
// dans les groupes du nœud (au plus la largeur du *schéma* de ce nœud, un petit nombre). `taille`
// O(1) (compteur) ; `clone`, `==` et `parcourir` O(n). Un nœud supprimé libère son emplacement,
// réutilisé ensuite.
// ---------------------------------------------------------------------------------------------

/// Index d'un nœud dans l'arène.
type Id = usize;

/// Parent des nœuds de premier niveau ; « pas de voisin » dans la chaîne d'une liste utilisateur.
const AUCUN: Id = usize::MAX;

/// Les `ordre` inférieurs sont les clés d'une liste (leur valeur est le rang dans `key`).
const LIMITE_CLES: u64 = 1 << 32;

/// Façon de ranger les instances d'un nœud de schéma.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Genre {
    Un,
    Systeme,
    Utilisateur,
}

/// Où placer une nouvelle instance dans un groupe `Utilisateur` (sans effet pour les autres).
#[derive(Debug, Clone, Copy)]
enum Place {
    /// En queue pour une liste utilisateur ; sans importance sinon.
    Tri,
    Premier,
    Dernier,
    Avant(Id),
    Apres(Id),
}

/// Clé(s) d'identification d'une entrée de liste ou de liste de feuilles, évitant une allocation
/// `Vec<Valeur>` sur le tas lorsqu'il y a zéro ou une seule clé.
#[derive(Debug, Clone, Default)]
enum CleEntree {
    #[default]
    Aucune,
    Une(Valeur),
    Plusieurs(Box<[Valeur]>),
}

impl CleEntree {
    fn depuis_slice(cles: &[Valeur]) -> Self {
        match cles {
            [] => CleEntree::Aucune,
            [une] => CleEntree::Une(une.clone()),
            plusieurs => CleEntree::Plusieurs(plusieurs.into()),
        }
    }

    fn as_slice(&self) -> &[Valeur] {
        match self {
            CleEntree::Aucune => &[],
            CleEntree::Une(v) => std::slice::from_ref(v),
            CleEntree::Plusieurs(s) => s,
        }
    }
}

impl Borrow<[Valeur]> for CleEntree {
    fn borrow(&self) -> &[Valeur] {
        self.as_slice()
    }
}

impl PartialEq for CleEntree {
    fn eq(&self, autre: &Self) -> bool {
        self.as_slice() == autre.as_slice()
    }
}

impl Eq for CleEntree {}

impl PartialOrd for CleEntree {
    fn partial_cmp(&self, autre: &Self) -> Option<Ordering> {
        Some(self.cmp(autre))
    }
}

impl Ord for CleEntree {
    fn cmp(&self, autre: &Self) -> Ordering {
        self.as_slice().cmp(autre.as_slice())
    }
}

impl Hash for CleEntree {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

/// Chaîne d'une liste `ordered-by user`.
#[derive(Debug, Clone)]
struct ListeUtilisateur {
    tete: Id,
    queue: Id,
    index: HashMap<CleEntree, Id>,
}

#[derive(Debug, Clone)]
enum Groupe {
    Un(Id),
    Systeme(BTreeMap<CleEntree, Id>),
    Utilisateur(Box<ListeUtilisateur>),
}

/// Enfants d'un nœud (ou nœuds de premier niveau), groupés par `ordre`.
#[derive(Debug, Clone, Default)]
struct Fratrie {
    groupes: Vec<(u64, Groupe)>,
    alias_union: Option<Box<IndexAlias>>,
}

type IndexAlias = HashMap<(u64, Vec<String>), Id>;

impl Fratrie {
    fn avec_capacite(capacite: usize) -> Self {
        Fratrie {
            groupes: if capacite == 0 {
                Vec::new()
            } else {
                Vec::with_capacity(capacite)
            },
            alias_union: None,
        }
    }

    fn rang(&self, ordre: u64) -> Result<usize, usize> {
        self.groupes.binary_search_by_key(&ordre, |(o, _)| *o)
    }

    fn groupe(&self, ordre: u64) -> Option<&Groupe> {
        self.rang(ordre)
            .ok()
            .and_then(|r| self.groupes.get(r))
            .map(|(_, g)| g)
    }

    fn est_vide(&self) -> bool {
        self.groupes.is_empty()
    }
}

#[derive(Debug, Clone)]
struct Noeud {
    schema: IdNoeudSchema,
    parent: Id,
    ordre: u64,
    defaut: bool,
    valeur: Option<Valeur>,
    /// Voisins dans la chaîne d'une liste `ordered-by user` (`AUCUN` ailleurs).
    prec: Id,
    suiv: Id,
    enfants: Fratrie,
}

#[derive(Debug, Clone, Default)]
struct Arene {
    noeuds: Vec<Noeud>,
    libres: Vec<Id>,
    racine: Fratrie,
    vivants: usize,
}

/// Sélection des nœuds à copier par `Arene::importer`.
#[derive(Clone, Copy)]
enum Selection<'a> {
    /// Tout le sous-arbre.
    Tout,
    /// Les nœuds choisis (avec leur sous-arbre), leurs ancêtres et les clés des entrées ancêtres.
    Filtre(&'a Filtre<'a>),
}

struct Filtre<'a> {
    choisis: &'a HashSet<Id>,
    ancetres: &'a HashSet<Id>,
}

/// Branche qui ne peut pas être atteinte : un nœud de l'arène dont le schéma est inconnu du contexte.
fn etat_impossible() -> ! {
    unreachable!("identifiant de schéma inconnu du contexte de l'arbre")
}

fn racine_non_noeud() -> ErreurDonnees {
    ErreurDonnees::GenreIncompatible {
        chemin: CheminDonnees::racine(),
        raison: "la racine n'est pas un nœud".to_owned(),
    }
}

/// Résout un chemin contre le schéma ; la racine (chemin vide) est refusée.
fn resoudre_noeud<'c>(
    schema: &'c ContexteYang,
    chemin: &CheminDonnees,
) -> Result<Vec<PasResolu<'c>>, ErreurDonnees> {
    let pas = resoudre_depuis_contexte(chemin.etapes(), schema)?;
    if pas.is_empty() {
        Err(racine_non_noeud())
    } else {
        Ok(pas)
    }
}

fn chemin_de(pas: &[PasResolu<'_>]) -> CheminDonnees {
    CheminDonnees::depuis_etapes(pas.iter().map(|p| p.etape.clone()).collect())
}

/// Rang d'une feuille clé dans l'énoncé `key` de sa liste.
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

/// Clé de tri des enfants d'un nœud (voir la description de la représentation).
fn ordre_de(noeud: NoeudSchema<'_>) -> u64 {
    match rang_de_cle(noeud) {
        Some(rang) => rang as u64,
        None => LIMITE_CLES + u64::from(noeud.id().rang()),
    }
}

fn est_liste(noeud: NoeudSchema<'_>) -> bool {
    matches!(noeud.genre(), GenreNoeud::Liste | GenreNoeud::ListeFeuilles)
}

fn genre_de(noeud: NoeudSchema<'_>) -> Genre {
    if !est_liste(noeud) {
        Genre::Un
    } else if noeud.ordonne_par_utilisateur() {
        Genre::Utilisateur
    } else {
        Genre::Systeme
    }
}

/// Les nœuds de données des cas **autres** que celui qui contient `noeud`, pour tous les choix qui
/// l'entourent (I3).
fn noeuds_des_autres_cas<'c>(noeud: NoeudSchema<'c>) -> Vec<NoeudSchema<'c>> {
    fn collecter<'c>(cas: NoeudSchema<'c>, sortie: &mut Vec<NoeudSchema<'c>>) {
        for enfant in cas.enfants() {
            if enfant.genre().est_noeud_de_donnees() {
                sortie.push(enfant);
            } else {
                collecter(enfant, sortie);
            }
        }
    }
    let mut sortie = Vec::new();
    let mut courant = noeud;
    while let Some(parent) = courant.parent() {
        if parent.genre() != GenreNoeud::Cas {
            break;
        }
        let Some(choix) = parent.parent() else {
            break;
        };
        for cas in choix.enfants() {
            if cas != parent {
                collecter(cas, &mut sortie);
            }
        }
        courant = choix;
    }
    sortie
}

/// Vérifie que le dernier pas désigne une feuille ou une liste de feuilles.
fn verifier_feuille(pas: &[PasResolu<'_>]) -> Result<(), ErreurDonnees> {
    let dernier = pas.last().ok_or_else(racine_non_noeud)?;
    if matches!(
        dernier.noeud.genre(),
        GenreNoeud::Feuille | GenreNoeud::ListeFeuilles
    ) {
        Ok(())
    } else {
        Err(ErreurDonnees::GenreIncompatible {
            chemin: chemin_de(pas),
            raison: "ce nœud ne porte pas de valeur".to_owned(),
        })
    }
}

/// Résout un `instance-identifier` contre le schéma complet (celui de l'arbre) : rend sa forme
/// normalisée (clés dans l'ordre de `key`, valeurs canoniques, toutes les clés présentes).
fn normaliser_instance(
    schema: &ContexteYang,
    chemin: &CheminDonnees,
    valeur: &Valeur,
    chemin_feuille: &CheminDonnees,
) -> Result<CheminDonnees, ErreurDonnees> {
    chemin
        .resoudre(schema)
        .map(|(normalise, _)| normalise)
        .map_err(|e| ErreurDonnees::ValeurInvalide {
            chemin: chemin_feuille.clone(),
            valeur: valeur.canonique(),
            raison: format!("instance-identifier invalide : {e}"),
            etiquette_app: None,
        })
}

/// `definir_texte` : un `instance-identifier` est normalisé contre le schéma complet.
fn definir_texte_interne(
    schema: &ContexteYang,
    arene: &mut Arene,
    chemin: &CheminDonnees,
    texte: &str,
) -> Result<(), ErreurDonnees> {
    let pas = resoudre_noeud(schema, chemin)?;
    verifier_feuille(&pas)?;
    let noeud = pas.last().map(|p| p.noeud).ok_or_else(racine_non_noeud)?;
    let valeur =
        Valeur::depuis_lexical(noeud, texte).map_err(|e| avec_chemin(e, chemin_de(&pas)))?;
    if let Valeur::InstanceIdentifier(c) = &valeur {
        let chemin_feuille = chemin_de(&pas);
        let normalisee =
            Valeur::InstanceIdentifier(normaliser_instance(schema, c, &valeur, &chemin_feuille)?);
        return arene.ecrire_feuille(schema, &pas, normalisee);
    }
    arene.ecrire_feuille(schema, &pas, valeur)
}

/// `definir_feuille` et `definir_defaut` : un `instance-identifier` doit déjà être normalisé.
fn verifier_instance(
    schema: &ContexteYang,
    valeur: &Valeur,
    chemin_feuille: &CheminDonnees,
) -> Result<(), ErreurDonnees> {
    if let Valeur::InstanceIdentifier(c) = valeur {
        let normalise = normaliser_instance(schema, c, valeur, chemin_feuille)?;
        if normalise != *c {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin: chemin_feuille.clone(),
                valeur: valeur.canonique(),
                raison: format!("instance-identifier non normalisé (forme attendue : {normalise})"),
                etiquette_app: None,
            });
        }
    }
    Ok(())
}

/// Valeurs d'identification de la référence d'un `Position::Avant` ou `Position::Apres`.
fn cles_de_reference(
    noeud: NoeudSchema<'_>,
    predicat: &Predicat,
    chemin: &CheminDonnees,
) -> Result<Vec<Valeur>, ErreurDonnees> {
    let invalide = |attribut: &str| ErreurDonnees::AttributInvalide {
        chemin: chemin.clone(),
        attribut: attribut.to_owned(),
        valeur: texte_predicat(predicat),
    };
    match (noeud.genre(), predicat) {
        (GenreNoeud::ListeFeuilles, Predicat::Valeur(texte)) => {
            Valeur::depuis_lexical(noeud, texte)
                .map(|valeur| vec![valeur])
                .map_err(|_| invalide("value"))
        }
        (GenreNoeud::ListeFeuilles, _) => Err(invalide("value")),
        (GenreNoeud::Liste, Predicat::Cles(couples)) => {
            let cles = noeud.cles();
            if couples.len() != cles.len() {
                return Err(invalide("key"));
            }
            cles.iter()
                .map(|cle| {
                    let (_, texte) = couples
                        .iter()
                        .find(|(nom, _)| nom == cle.nom())
                        .ok_or_else(|| invalide("key"))?;
                    Valeur::depuis_lexical(*cle, texte).map_err(|_| invalide("key"))
                })
                .collect()
        }
        _ => Err(invalide("key")),
    }
}

/// Texte (`[k='v']` ou `[.='v']`) d'une entrée désignée par ses valeurs d'identification.
fn texte_de_reference(noeud: NoeudSchema<'_>, valeurs: &[Valeur]) -> String {
    let predicat = if noeud.genre() == GenreNoeud::Liste {
        Predicat::Cles(
            noeud
                .cles()
                .iter()
                .zip(valeurs)
                .map(|(cle, valeur)| (cle.nom().to_owned(), valeur.canonique()))
                .collect(),
        )
    } else {
        Predicat::Valeur(valeurs.first().map(Valeur::canonique).unwrap_or_default())
    };
    texte_predicat(&predicat)
}

fn decider<'a>(source: &Arene, selection: Selection<'a>, enfant: Id) -> Option<Selection<'a>> {
    match selection {
        Selection::Tout => Some(Selection::Tout),
        Selection::Filtre(filtre) => {
            if filtre.choisis.contains(&enfant) {
                Some(Selection::Tout)
            } else if filtre.ancetres.contains(&enfant) {
                Some(selection)
            } else if source.noeud(enfant).ordre < LIMITE_CLES {
                Some(Selection::Tout)
            } else {
                None
            }
        }
    }
}

fn noeuds_egaux(a: &Arene, x: Id, b: &Arene, y: Id) -> bool {
    let (nx, ny) = (a.noeud(x), b.noeud(y));
    nx.schema == ny.schema && nx.valeur == ny.valeur && enfants_egaux(a, x, b, y)
}

/// Mêmes enfants, dans le même ordre, deux à deux égaux (sans allouer de vecteur intermédiaire).
fn enfants_egaux(a: &Arene, x: Id, b: &Arene, y: Id) -> bool {
    let (fx, fy) = (&a.fratrie(x).groupes, &b.fratrie(y).groupes);
    if fx.len() != fy.len() {
        return false;
    }
    for ((ox, gx), (oy, gy)) in fx.iter().zip(fy) {
        if ox != oy {
            return false;
        }
        let ok = match (gx, gy) {
            (Groupe::Un(ix), Groupe::Un(iy)) => noeuds_egaux(a, *ix, b, *iy),
            (Groupe::Systeme(tx), Groupe::Systeme(ty)) => {
                tx.len() == ty.len()
                    && tx
                        .values()
                        .zip(ty.values())
                        .all(|(&ix, &iy)| noeuds_egaux(a, ix, b, iy))
            }
            (Groupe::Utilisateur(lx), Groupe::Utilisateur(ly)) => {
                if lx.index.len() != ly.index.len() {
                    false
                } else {
                    let (mut cx, mut cy) = (lx.tete, ly.tete);
                    let mut tous_egaux = true;
                    while cx != AUCUN && cy != AUCUN {
                        if !noeuds_egaux(a, cx, b, cy) {
                            tous_egaux = false;
                            break;
                        }
                        cx = a.noeud(cx).suiv;
                        cy = b.noeud(cy).suiv;
                    }
                    tous_egaux && cx == AUCUN && cy == AUCUN
                }
            }
            _ => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

impl Arene {
    // Les index viennent de l'arène elle-même (ou de `chercher`) : ils sont toujours valides.
    fn noeud(&self, id: Id) -> &Noeud {
        &self.noeuds[id]
    }

    fn noeud_mut(&mut self, id: Id) -> &mut Noeud {
        &mut self.noeuds[id]
    }

    fn fratrie(&self, parent: Id) -> &Fratrie {
        if parent == AUCUN {
            &self.racine
        } else {
            &self.noeud(parent).enfants
        }
    }

    fn fratrie_mut(&mut self, parent: Id) -> &mut Fratrie {
        if parent == AUCUN {
            &mut self.racine
        } else {
            &mut self.noeud_mut(parent).enfants
        }
    }

    fn nb_enfants(&self, parent: Id) -> usize {
        self.fratrie(parent)
            .groupes
            .iter()
            .map(|(_, groupe)| match groupe {
                Groupe::Un(_) => 1,
                Groupe::Systeme(table) => table.len(),
                Groupe::Utilisateur(liste) => liste.index.len(),
            })
            .sum()
    }

    /// Les enfants du parent (`AUCUN` : les nœuds de premier niveau) dans l'ordre I5.
    fn enfants_ids(&self, parent: Id) -> Vec<Id> {
        let mut ids = Vec::with_capacity(self.nb_enfants(parent));
        for (_, groupe) in &self.fratrie(parent).groupes {
            match groupe {
                Groupe::Un(id) => ids.push(*id),
                Groupe::Systeme(table) => ids.extend(table.values().copied()),
                Groupe::Utilisateur(liste) => {
                    let mut courant = liste.tete;
                    while courant != AUCUN {
                        ids.push(courant);
                        courant = self.noeud(courant).suiv;
                    }
                }
            }
        }
        ids
    }

    /// Valeurs des clés d'une entrée de liste (ses premiers groupes), dans l'ordre de `key`.
    fn valeurs_des_cles(&self, entree: Id) -> impl Iterator<Item = &Valeur> {
        self.noeud(entree)
            .enfants
            .groupes
            .iter()
            .take_while(|(ordre, _)| *ordre < LIMITE_CLES)
            .filter_map(|(_, groupe)| match groupe {
                Groupe::Un(id) => self.noeud(*id).valeur.as_ref(),
                _ => None,
            })
    }

    /// Valeurs d'identification d'une entrée : celles de ses clés, ou sa valeur (liste de feuilles).
    fn cles_de(&self, entree: Id) -> Vec<Valeur> {
        match &self.noeud(entree).valeur {
            Some(valeur) => vec![valeur.clone()],
            None => self.valeurs_des_cles(entree).cloned().collect(),
        }
    }

    /// L'enfant du parent qui correspond au nœud de schéma et aux valeurs d'identification.
    fn chercher(&self, parent: Id, noeud: NoeudSchema<'_>, cles: &[Valeur]) -> Option<Id> {
        match self.fratrie(parent).groupe(ordre_de(noeud))? {
            Groupe::Un(id) => Some(*id),
            Groupe::Systeme(table) => table.get(cles).copied().or_else(|| {
                union_cles_peuvent_avoir_un_alias(noeud, cles)
                    .then(|| self.chercher_alias(parent, noeud, cles))
                    .flatten()
            }),
            Groupe::Utilisateur(liste) => liste.index.get(cles).copied().or_else(|| {
                union_cles_peuvent_avoir_un_alias(noeud, cles)
                    .then(|| self.chercher_alias(parent, noeud, cles))
                    .flatten()
            }),
        }
    }

    fn chercher_alias(&self, parent: Id, noeud: NoeudSchema<'_>, cles: &[Valeur]) -> Option<Id> {
        let cle = cles.iter().map(Valeur::canonique).collect::<Vec<_>>();
        self.fratrie(parent)
            .alias_union
            .as_ref()?
            .get(&(ordre_de(noeud), cle))
            .copied()
    }

    fn indexer_alias(&mut self, parent: Id, ordre: u64, cles: &[Valeur], id: Id) {
        let cle = cles.iter().map(Valeur::canonique).collect::<Vec<_>>();
        let index = self
            .fratrie_mut(parent)
            .alias_union
            .get_or_insert_with(Box::default);
        index.insert((ordre, cle), id);
    }

    /// Les nœuds existants le long des pas : le plus long préfixe présent.
    fn chemin_existant(&self, pas: &[PasResolu<'_>]) -> Vec<Id> {
        let mut ids = Vec::with_capacity(pas.len());
        let mut parent = AUCUN;
        for pas in pas {
            match self.chercher(parent, pas.noeud, &pas.cles) {
                Some(id) => {
                    ids.push(id);
                    parent = id;
                }
                None => break,
            }
        }
        ids
    }

    fn allouer(&mut self, noeud: Noeud) -> Id {
        self.vivants += 1;
        if let Some(id) = self.libres.pop() {
            *self.noeud_mut(id) = noeud;
            id
        } else {
            self.noeuds.push(noeud);
            self.noeuds.len() - 1
        }
    }

    /// Range le nœud `id` dans le groupe d'`ordre` donné de la fratrie du parent.
    fn inserer(
        &mut self,
        parent: Id,
        ordre: u64,
        genre: Genre,
        cles: &[Valeur],
        id: Id,
        place_et_alias: (Place, bool),
    ) {
        self.inserer_cle(
            parent,
            ordre,
            genre,
            CleEntree::depuis_slice(cles),
            id,
            place_et_alias,
        );
    }

    fn inserer_cle(
        &mut self,
        parent: Id,
        ordre: u64,
        genre: Genre,
        cles: CleEntree,
        id: Id,
        place_et_alias: (Place, bool),
    ) {
        let (place, index_alias) = place_et_alias;
        let rang = match self.fratrie(parent).groupes.last() {
            Some((dernier_ordre, _)) if ordre > *dernier_ordre => {
                if genre == Genre::Un {
                    self.fratrie_mut(parent)
                        .groupes
                        .push((ordre, Groupe::Un(id)));
                    if index_alias {
                        self.indexer_alias(parent, ordre, cles.as_slice(), id);
                    }
                    return;
                }
                let fratrie = self.fratrie_mut(parent);
                let rang = fratrie.groupes.len();
                let groupe = match genre {
                    Genre::Un => Groupe::Un(id),
                    Genre::Systeme => Groupe::Systeme(BTreeMap::new()),
                    Genre::Utilisateur => Groupe::Utilisateur(Box::new(ListeUtilisateur {
                        tete: AUCUN,
                        queue: AUCUN,
                        index: HashMap::new(),
                    })),
                };
                fratrie.groupes.push((ordre, groupe));
                rang
            }
            _ => match self.fratrie(parent).rang(ordre) {
                Ok(rang) => rang,
                Err(rang) => {
                    if genre == Genre::Un {
                        self.fratrie_mut(parent)
                            .groupes
                            .insert(rang, (ordre, Groupe::Un(id)));
                        if index_alias {
                            self.indexer_alias(parent, ordre, cles.as_slice(), id);
                        }
                        return;
                    }
                    let groupe = match genre {
                        Genre::Un => Groupe::Un(id),
                        Genre::Systeme => Groupe::Systeme(BTreeMap::new()),
                        Genre::Utilisateur => Groupe::Utilisateur(Box::new(ListeUtilisateur {
                            tete: AUCUN,
                            queue: AUCUN,
                            index: HashMap::new(),
                        })),
                    };
                    self.fratrie_mut(parent)
                        .groupes
                        .insert(rang, (ordre, groupe));
                    rang
                }
            },
        };
        let (tete, queue) = match self.fratrie(parent).groupes.get(rang) {
            Some((_, Groupe::Utilisateur(liste))) => (liste.tete, liste.queue),
            Some((_, Groupe::Systeme(_))) => {
                if let Some((_, Groupe::Systeme(table))) =
                    self.fratrie_mut(parent).groupes.get_mut(rang)
                {
                    table.insert(cles.clone(), id);
                }
                if index_alias {
                    self.indexer_alias(parent, ordre, cles.as_slice(), id);
                }
                return;
            }
            _ => {
                if let Some((_, groupe)) = self.fratrie_mut(parent).groupes.get_mut(rang) {
                    *groupe = Groupe::Un(id);
                }
                if index_alias {
                    self.indexer_alias(parent, ordre, cles.as_slice(), id);
                }
                return;
            }
        };
        let (prec, suiv) = match place {
            Place::Premier => (AUCUN, tete),
            Place::Tri | Place::Dernier => (queue, AUCUN),
            Place::Avant(r) => (self.noeud(r).prec, r),
            Place::Apres(r) => (r, self.noeud(r).suiv),
        };
        let noeud = self.noeud_mut(id);
        noeud.prec = prec;
        noeud.suiv = suiv;
        if prec != AUCUN {
            self.noeud_mut(prec).suiv = id;
        }
        if suiv != AUCUN {
            self.noeud_mut(suiv).prec = id;
        }
        if let Some((_, Groupe::Utilisateur(liste))) =
            self.fratrie_mut(parent).groupes.get_mut(rang)
        {
            if prec == AUCUN {
                liste.tete = id;
            }
            if suiv == AUCUN {
                liste.queue = id;
            }
            liste.index.insert(cles.clone(), id);
        }
        if index_alias {
            self.indexer_alias(parent, ordre, cles.as_slice(), id);
        }
    }

    /// Sort le nœud de la fratrie de son parent (sans le libérer) : il peut être rangé ailleurs.
    fn detacher(&mut self, parent: Id, ordre: u64, _cles_requete: &[Valeur], id: Id) {
        let cles = self.cles_de(id);
        let cle_alias = cles.iter().map(Valeur::canonique).collect::<Vec<_>>();
        if let Some(index) = self.fratrie_mut(parent).alias_union.as_mut() {
            index.remove(&(ordre, cle_alias));
        }
        let Ok(rang) = self.fratrie(parent).rang(ordre) else {
            return;
        };
        let (prec, suiv) = (self.noeud(id).prec, self.noeud(id).suiv);
        let vide = match self.fratrie_mut(parent).groupes.get_mut(rang) {
            Some((_, Groupe::Un(_))) => true,
            Some((_, Groupe::Systeme(table))) => {
                table.remove(CleEntree::depuis_slice(&cles).as_slice());
                table.is_empty()
            }
            Some((_, Groupe::Utilisateur(liste))) => {
                liste
                    .index
                    .remove(CleEntree::depuis_slice(&cles).as_slice());
                if prec == AUCUN {
                    liste.tete = suiv;
                }
                if suiv == AUCUN {
                    liste.queue = prec;
                }
                liste.index.is_empty()
            }
            None => false,
        };
        if prec != AUCUN {
            self.noeud_mut(prec).suiv = suiv;
        }
        if suiv != AUCUN {
            self.noeud_mut(suiv).prec = prec;
        }
        let noeud = self.noeud_mut(id);
        noeud.prec = AUCUN;
        noeud.suiv = AUCUN;
        if vide {
            self.fratrie_mut(parent).groupes.remove(rang);
        }
    }

    /// Crée le nœud (et, pour une entrée de liste, ses feuilles clés) dans la fratrie du parent.
    fn creer_noeud(
        &mut self,
        parent: Id,
        noeud: NoeudSchema<'_>,
        cles: &[Valeur],
        valeur: Option<Valeur>,
        defaut: bool,
        place: Place,
    ) -> Id {
        let ordre = ordre_de(noeud);
        let id = self.allouer(Noeud {
            schema: noeud.id(),
            parent,
            ordre,
            defaut,
            valeur,
            prec: AUCUN,
            suiv: AUCUN,
            enfants: Fratrie::avec_capacite(if noeud.genre() == GenreNoeud::Liste {
                cles.len()
            } else {
                0
            }),
        });
        self.inserer(
            parent,
            ordre,
            genre_de(noeud),
            cles,
            id,
            (place, union_cles_peuvent_avoir_un_alias(noeud, cles)),
        );
        if noeud.genre() == GenreNoeud::Liste {
            for (rang_cle, (cle, valeur)) in noeud.cles().into_iter().zip(cles).enumerate() {
                let ordre_cle = rang_cle as u64;
                let id_cle = self.allouer(Noeud {
                    schema: cle.id(),
                    parent: id,
                    ordre: ordre_cle,
                    defaut: false,
                    valeur: Some(valeur.clone()),
                    prec: AUCUN,
                    suiv: AUCUN,
                    enfants: Fratrie::default(),
                });
                self.noeud_mut(id)
                    .enfants
                    .groupes
                    .push((ordre_cle, Groupe::Un(id_cle)));
            }
        }
        id
    }

    /// Libère le nœud et tout son sous-arbre (sans le détacher de son parent).
    fn liberer(&mut self, id: Id) {
        let mut pile = vec![id];
        while let Some(courant) = pile.pop() {
            pile.extend(self.enfants_ids(courant));
            let noeud = self.noeud_mut(courant);
            noeud.enfants = Fratrie::default();
            noeud.valeur = None;
            self.libres.push(courant);
            self.vivants = self.vivants.saturating_sub(1);
        }
    }

    /// Détache le nœud de son parent puis le libère.
    fn retirer(&mut self, parent: Id, ordre: u64, cles_requete: &[Valeur], id: Id) {
        self.detacher(parent, ordre, cles_requete, id);
        self.liberer(id);
    }

    /// Supprime toutes les instances du nœud de schéma sous le parent.
    fn supprimer_groupe(&mut self, parent: Id, noeud: NoeudSchema<'_>) {
        let ordre = ordre_de(noeud);
        let Ok(rang) = self.fratrie(parent).rang(ordre_de(noeud)) else {
            return;
        };
        let (_, groupe) = self.fratrie_mut(parent).groupes.remove(rang);
        if let Some(index) = self.fratrie_mut(parent).alias_union.as_mut() {
            index.retain(|(groupe_ordre, _), _| *groupe_ordre != ordre);
        }
        let retires: Vec<Id> = match groupe {
            Groupe::Un(id) => vec![id],
            Groupe::Systeme(table) => table.values().copied().collect(),
            Groupe::Utilisateur(liste) => {
                let mut ids = Vec::new();
                let mut courant = liste.tete;
                while courant != AUCUN {
                    ids.push(courant);
                    courant = self.noeud(courant).suiv;
                }
                ids
            }
        };
        for id in retires {
            self.liberer(id);
        }
    }

    /// I3 : supprime les nœuds des autres cas des choix qui contiennent `noeud`.
    fn ecarter_autres_cas(&mut self, parent: Id, noeud: NoeudSchema<'_>) {
        for autre in noeuds_des_autres_cas(noeud) {
            self.supprimer_groupe(parent, autre);
        }
    }

    fn autres_cas_presents(&self, parent: Id, noeud: NoeudSchema<'_>) -> bool {
        noeuds_des_autres_cas(noeud)
            .into_iter()
            .any(|autre| self.fratrie(parent).groupe(ordre_de(autre)).is_some())
    }

    /// Crée, s'ils manquent, tous les nœuds des pas (conteneurs et entrées de liste) et rend le
    /// dernier (`AUCUN` pour aucun pas).
    fn assurer(&mut self, pas: &[PasResolu<'_>]) -> Id {
        let mut parent = AUCUN;
        for pas in pas {
            parent = match self.chercher(parent, pas.noeud, &pas.cles) {
                Some(id) => id,
                None => {
                    self.ecarter_autres_cas(parent, pas.noeud);
                    self.creer_noeud(parent, pas.noeud, &pas.cles, None, false, Place::Tri)
                }
            };
        }
        parent
    }

    fn ecrire_feuille(
        &mut self,
        schema: &ContexteYang,
        pas: &[PasResolu<'_>],
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        verifier_feuille(pas)?;
        let (dernier, ancetres) = pas.split_last().ok_or_else(racine_non_noeud)?;
        valeur
            .conforme_a(dernier.noeud)
            .map_err(|e| avec_chemin(e, chemin_de(pas)))?;
        if matches!(valeur, Valeur::InstanceIdentifier(_)) {
            verifier_instance(schema, &valeur, &chemin_de(pas))?;
        }
        if dernier.noeud.genre() == GenreNoeud::ListeFeuilles
            && dernier.cles.first() != Some(&valeur)
        {
            return Err(ErreurDonnees::PredicatInvalide {
                chemin: chemin_de(pas),
                raison: "la valeur du prédicat [.='…'] diffère de la valeur écrite".to_owned(),
            });
        }
        if let Some(rang) = rang_de_cle(dernier.noeud)
            && !ancetres
                .last()
                .and_then(|parent| parent.cles.get(rang))
                .is_some_and(|existante| egales_pour_noeud(dernier.noeud, existante, &valeur))
        {
            return Err(ErreurDonnees::CleImmuable {
                chemin: chemin_de(pas),
            });
        }
        let parent = self.assurer(ancetres);
        match self.chercher(parent, dernier.noeud, &dernier.cles) {
            Some(id) => {
                let existant = self.noeud_mut(id);
                existant.defaut = false;
                if dernier.noeud.genre() == GenreNoeud::Feuille && !dernier.noeud.est_cle() {
                    existant.valeur = Some(valeur);
                }
            }
            None => {
                self.ecarter_autres_cas(parent, dernier.noeud);
                self.creer_noeud(
                    parent,
                    dernier.noeud,
                    &dernier.cles,
                    Some(valeur),
                    false,
                    Place::Tri,
                );
            }
        }
        Ok(())
    }

    fn creer_chemin(&mut self, pas: &[PasResolu<'_>]) -> Result<bool, ErreurDonnees> {
        let (dernier, ancetres) = pas.split_last().ok_or_else(racine_non_noeud)?;
        let incompatible = |raison: &str| ErreurDonnees::GenreIncompatible {
            chemin: chemin_de(pas),
            raison: raison.to_owned(),
        };
        let valeur = match dernier.noeud.genre() {
            GenreNoeud::Conteneur { presence: true } | GenreNoeud::Liste => None,
            GenreNoeud::Conteneur { presence: false } => {
                return Err(incompatible(
                    "un conteneur sans presence n'existe que par ses enfants",
                ));
            }
            GenreNoeud::ListeFeuilles => dernier.cles.first().cloned(),
            GenreNoeud::Feuille => match Valeur::depuis_lexical(dernier.noeud, "") {
                Ok(Valeur::Vide) => Some(Valeur::Vide),
                _ => {
                    return Err(incompatible(
                        "seule une feuille de type empty se crée sans valeur",
                    ));
                }
            },
            _ => return Err(incompatible("ce nœud ne se crée pas sans valeur")),
        };
        let parent = self.assurer(ancetres);
        if let Some(id) = self.chercher(parent, dernier.noeud, &dernier.cles) {
            let existant = self.noeud_mut(id);
            return Ok(std::mem::replace(&mut existant.defaut, false));
        }
        self.ecarter_autres_cas(parent, dernier.noeud);
        self.creer_noeud(
            parent,
            dernier.noeud,
            &dernier.cles,
            valeur,
            false,
            Place::Tri,
        );
        Ok(true)
    }

    fn supprimer_chemin(&mut self, pas: &[PasResolu<'_>]) -> Result<bool, ErreurDonnees> {
        let dernier = pas.last().ok_or_else(racine_non_noeud)?;
        if dernier.noeud.est_cle() {
            return Err(ErreurDonnees::CleImmuable {
                chemin: chemin_de(pas),
            });
        }
        let ids = self.chemin_existant(pas);
        if ids.len() != pas.len() {
            return Ok(false);
        }
        let parents: Vec<Id> = std::iter::once(AUCUN).chain(ids.iter().copied()).collect();
        for (rang, ((&id, pas), &parent)) in ids.iter().zip(pas).zip(&parents).enumerate().rev() {
            let ancetre_a_elaguer =
                matches!(pas.noeud.genre(), GenreNoeud::Conteneur { presence: false })
                    && self.noeud(id).enfants.est_vide();
            if rang + 1 != ids.len() && !ancetre_a_elaguer {
                break;
            }
            self.retirer(parent, ordre_de(pas.noeud), &pas.cles, id);
        }
        Ok(true)
    }

    fn placer_chemin(
        &mut self,
        pas: &[PasResolu<'_>],
        position: Position,
    ) -> Result<(), ErreurDonnees> {
        let (dernier, ancetres) = pas.split_last().ok_or_else(racine_non_noeud)?;
        let chemin = chemin_de(pas);
        let noeud = dernier.noeud;
        if !est_liste(noeud) || !noeud.ordonne_par_utilisateur() {
            return Err(ErreurDonnees::GenreIncompatible {
                chemin,
                raison: "seule une liste ou une liste de feuilles ordered-by user se place"
                    .to_owned(),
            });
        }
        let reference = match &position {
            Position::Premier | Position::Dernier => None,
            Position::Avant(p) | Position::Apres(p) => Some(cles_de_reference(noeud, p, &chemin)?),
        };
        let existants = self.chemin_existant(ancetres);
        let mut id_reference = None;
        if let Some(cles) = &reference {
            if *cles == dernier.cles {
                let attribut = if noeud.genre() == GenreNoeud::Liste {
                    "key"
                } else {
                    "value"
                };
                return Err(ErreurDonnees::AttributInvalide {
                    chemin,
                    attribut: attribut.to_owned(),
                    valeur: texte_de_reference(noeud, cles),
                });
            }
            let parent = if existants.len() == ancetres.len() {
                Some(existants.last().copied().unwrap_or(AUCUN))
            } else {
                None
            };
            id_reference = parent.and_then(|parent| self.chercher(parent, noeud, cles));
            if id_reference.is_none() {
                return Err(ErreurDonnees::InstanceManquante {
                    chemin,
                    reference: texte_de_reference(noeud, cles),
                });
            }
        }
        let place = match (&position, id_reference) {
            (Position::Premier, _) => Place::Premier,
            (Position::Avant(_), Some(r)) => Place::Avant(r),
            (Position::Apres(_), Some(r)) => Place::Apres(r),
            _ => Place::Dernier,
        };
        let parent = self.assurer(ancetres);
        let ordre = ordre_de(noeud);
        match self.chercher(parent, noeud, &dernier.cles) {
            Some(id) => {
                self.detacher(parent, ordre, &dernier.cles, id);
                let cles_stockees = self.cles_de(id);
                self.inserer(
                    parent,
                    ordre,
                    Genre::Utilisateur,
                    &cles_stockees,
                    id,
                    (
                        place,
                        union_cles_peuvent_avoir_un_alias(noeud, &cles_stockees),
                    ),
                );
                self.noeud_mut(id).defaut = false;
            }
            None => {
                self.ecarter_autres_cas(parent, noeud);
                let valeur = (noeud.genre() == GenreNoeud::ListeFeuilles)
                    .then(|| dernier.cles.first().cloned())
                    .flatten();
                self.creer_noeud(parent, noeud, &dernier.cles, valeur, false, place);
            }
        }
        Ok(())
    }

    fn definir_defaut_chemin(
        &mut self,
        schema: &ContexteYang,
        pas: &[PasResolu<'_>],
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        verifier_feuille(pas)?;
        let (dernier, ancetres) = pas.split_last().ok_or_else(racine_non_noeud)?;
        let chemin = chemin_de(pas);
        let noeud = dernier.noeud;
        valeur
            .conforme_a(noeud)
            .map_err(|e| avec_chemin(e, chemin.clone()))?;
        verifier_instance(schema, &valeur, &chemin)?;
        let est_un_defaut = noeud
            .defauts()
            .iter()
            .filter_map(|texte| Valeur::depuis_lexical(noeud, texte).ok())
            .any(|defaut| defaut == valeur);
        if !est_un_defaut {
            return Err(ErreurDonnees::ValeurInvalide {
                chemin,
                valeur: valeur.canonique(),
                raison: "cette valeur n'est pas une valeur par défaut de la feuille".to_owned(),
                etiquette_app: None,
            });
        }
        if noeud.genre() == GenreNoeud::ListeFeuilles && dernier.cles.first() != Some(&valeur) {
            return Err(ErreurDonnees::PredicatInvalide {
                chemin,
                raison: "la valeur du prédicat [.='…'] diffère de la valeur écrite".to_owned(),
            });
        }
        let existants = self.chemin_existant(pas);
        if existants.len() == pas.len() {
            let marque = existants.last().is_some_and(|&id| self.noeud(id).defaut);
            return if marque {
                Ok(())
            } else {
                Err(ErreurDonnees::DonneesExistantes { chemin })
            };
        }
        // Le premier nœud absent est le seul dont la création peut rencontrer un autre cas (I3) :
        // on refuse plutôt que d'effacer des données explicites.
        let parent_existant = existants.last().copied().unwrap_or(AUCUN);
        let premier_absent = pas.get(existants.len()).map(|p| p.noeud);
        if premier_absent.is_some_and(|n| self.autres_cas_presents(parent_existant, n)) {
            return Err(ErreurDonnees::CasMultiples {
                chemin: chemin_de(&pas[..existants.len()]),
            });
        }
        let parent = self.assurer(ancetres);
        self.creer_noeud(parent, noeud, &dernier.cles, Some(valeur), true, Place::Tri);
        Ok(())
    }

    /// Remplace (ou crée) le nœud désigné par `dernier` (précédé de `ancetres`) par le sous-arbre
    /// de `source` dont la racine est `racine`. Une entrée existante garde sa place.
    fn greffer_chemin(
        &mut self,
        ancetres: &[PasResolu<'_>],
        dernier: &PasResolu<'_>,
        source: &Arene,
        racine: Id,
    ) {
        let parent = self.assurer(ancetres);
        if dernier.noeud.est_cle() {
            return;
        }
        let ordre = ordre_de(dernier.noeud);
        let place = match self.chercher(parent, dernier.noeud, &dernier.cles) {
            Some(id) => {
                let suivant = self.noeud(id).suiv;
                self.retirer(parent, ordre, &dernier.cles, id);
                if suivant == AUCUN {
                    Place::Tri
                } else {
                    Place::Avant(suivant)
                }
            }
            None => {
                self.ecarter_autres_cas(parent, dernier.noeud);
                Place::Tri
            }
        };
        self.importer(
            source,
            racine,
            parent,
            (
                ordre,
                genre_de(dernier.noeud),
                &dernier.cles,
                union_cles_peuvent_avoir_un_alias(dernier.noeud, &dernier.cles),
            ),
            place,
            Selection::Tout,
        );
    }

    /// Copie dans cette arène le nœud `id` de `source` et ses descendants retenus par `selection`.
    /// `rangement` : ordre du groupe, genre et valeurs d'identification de ce nœud.
    fn importer(
        &mut self,
        source: &Arene,
        id: Id,
        parent: Id,
        rangement: (u64, Genre, &[Valeur], bool),
        place: Place,
        selection: Selection<'_>,
    ) -> Id {
        let modele = source.noeud(id);
        let nouveau = self.allouer(Noeud {
            schema: modele.schema,
            parent,
            ordre: modele.ordre,
            defaut: modele.defaut,
            valeur: modele.valeur.clone(),
            prec: AUCUN,
            suiv: AUCUN,
            enfants: Fratrie::default(),
        });
        let (ordre, genre, cles, index_alias) = rangement;
        self.inserer(parent, ordre, genre, cles, nouveau, (place, index_alias));
        self.importer_enfants(source, id, nouveau, selection);
        nouveau
    }

    /// Copie les enfants de `source_parent` (`AUCUN` : les nœuds de premier niveau) retenus par
    /// `selection` sous `parent`, dans le même ordre.
    fn importer_enfants(
        &mut self,
        source: &Arene,
        source_parent: Id,
        parent: Id,
        selection: Selection<'_>,
    ) {
        for (ordre, groupe) in &source.fratrie(source_parent).groupes {
            let (genre, membres): (Genre, Vec<Id>) = match groupe {
                Groupe::Un(id) => (Genre::Un, vec![*id]),
                Groupe::Systeme(table) => (Genre::Systeme, table.values().copied().collect()),
                Groupe::Utilisateur(liste) => {
                    let mut ids = Vec::new();
                    let mut courant = liste.tete;
                    while courant != AUCUN {
                        ids.push(courant);
                        courant = source.noeud(courant).suiv;
                    }
                    (Genre::Utilisateur, ids)
                }
            };
            for enfant in membres {
                if let Some(retenue) = decider(source, selection, enfant) {
                    let cles = if genre == Genre::Un {
                        Vec::new()
                    } else {
                        source.cles_de(enfant)
                    };
                    let cle_alias = cles.iter().map(Valeur::canonique).collect::<Vec<_>>();
                    let index_alias = source
                        .fratrie(source_parent)
                        .alias_union
                        .as_ref()
                        .is_some_and(|index| index.contains_key(&(*ordre, cle_alias)));
                    self.importer(
                        source,
                        enfant,
                        parent,
                        (*ordre, genre, &cles, index_alias),
                        Place::Tri,
                        retenue,
                    );
                }
            }
        }
    }
}

/// Vérification à la compilation : l'arbre et ses vues sont partageables entre fils.
const fn exige_send_sync<T: Send + Sync>() {}
const _: () = exige_send_sync::<ArbreDonnees>();
const _: () = exige_send_sync::<SousArbre>();
const _: () = exige_send_sync::<VueNoeud<'static>>();

// ---------------------------------------------------------------------------------------------
// Construction en bloc (accélération du décodage d'instantanés et de sous-arbres)
// ---------------------------------------------------------------------------------------------

const LONGUEUR_MAX_CHEMIN_DONNEES: usize = 4_096;
const TAILLE_MAX_VALEUR_YANG: usize = 1_048_576;

#[derive(Clone, Copy)]
struct EnfantSchema<'a> {
    module: &'a str,
    nom: &'a str,
    noeud: NoeudSchema<'a>,
}

enum TypeRapide {
    ChaineLibre,
    Uint8Libre,
    Uint16Libre,
    Uint32Libre,
    Uint64Libre,
    Int8Libre,
    Int16Libre,
    Int32Libre,
    Int64Libre,
    Booleen,
    Vide,
    Enumeration(Box<[String]>),
    Autre,
}

struct InfoSchema<'a> {
    noeud: NoeudSchema<'a>,
    schema_id: IdNoeudSchema,
    module: &'a str,
    nom: &'a str,
    genre: GenreNoeud,
    ordre: u64,
    genre_groupe: Genre,
    est_cle: bool,
    nb_enfants: usize,
    enfants: Box<[EnfantSchema<'a>]>,
    cles_idx: Box<[usize]>,
    cles_schema: Box<[IdNoeudSchema]>,
    autres_cas: Box<[NoeudSchema<'a>]>,
    type_rapide: TypeRapide,
}

fn union_cles_peuvent_avoir_un_alias(noeud: NoeudSchema<'_>, cles: &[Valeur]) -> bool {
    fn texte_peut_changer_de_branche(
        type_feuille: &nos_yang::schema::TypeFeuille<'_>,
        texte: &str,
    ) -> bool {
        match type_feuille.genre() {
            GenreType::Union => type_feuille
                .membres_union()
                .iter()
                .any(|membre| texte_peut_changer_de_branche(membre, texte)),
            GenreType::Int8
            | GenreType::Int16
            | GenreType::Int32
            | GenreType::Int64
            | GenreType::Uint8
            | GenreType::Uint16
            | GenreType::Uint32
            | GenreType::Uint64 => texte.parse::<i128>().is_ok() || texte.parse::<u128>().is_ok(),
            GenreType::Decimal64 { .. } => texte.parse::<f64>().is_ok(),
            GenreType::Booleen => matches!(texte, "true" | "false"),
            GenreType::Enumeration => type_feuille
                .enumerations()
                .iter()
                .any(|(nom, _)| nom == texte),
            GenreType::Bits => {
                texte.is_empty()
                    || texte
                        .split(' ')
                        .all(|nom| type_feuille.bits().iter().any(|(bit, _)| bit == nom))
            }
            GenreType::Binaire
            | GenreType::Identityref
            | GenreType::InstanceIdentifier
            | GenreType::Leafref => true,
            GenreType::Chaine | GenreType::Vide => false,
        }
    }

    let schemas = match noeud.genre() {
        GenreNoeud::Liste => noeud.cles(),
        GenreNoeud::ListeFeuilles => vec![noeud],
        _ => return false,
    };
    schemas.iter().zip(cles).any(|(schema_cle, valeur)| {
        let Some(type_feuille) = schema_cle.type_feuille() else {
            return false;
        };
        if type_feuille.genre() != GenreType::Union {
            return false;
        }
        match valeur {
            Valeur::Chaine(texte) => type_feuille
                .membres_union()
                .iter()
                .any(|membre| texte_peut_changer_de_branche(membre, texte)),
            _ => true,
        }
    })
}

fn determiner_type_rapide(noeud: NoeudSchema<'_>) -> TypeRapide {
    let Some(t) = noeud.type_feuille() else {
        return TypeRapide::Autre;
    };
    match t.genre() {
        GenreType::Chaine if t.longueurs().is_empty() && t.motifs().is_empty() => {
            TypeRapide::ChaineLibre
        }
        GenreType::Uint8 if t.plages().is_empty() => TypeRapide::Uint8Libre,
        GenreType::Uint16 if t.plages().is_empty() => TypeRapide::Uint16Libre,
        GenreType::Uint32 if t.plages().is_empty() => TypeRapide::Uint32Libre,
        GenreType::Uint64 if t.plages().is_empty() => TypeRapide::Uint64Libre,
        GenreType::Int8 if t.plages().is_empty() => TypeRapide::Int8Libre,
        GenreType::Int16 if t.plages().is_empty() => TypeRapide::Int16Libre,
        GenreType::Int32 if t.plages().is_empty() => TypeRapide::Int32Libre,
        GenreType::Int64 if t.plages().is_empty() => TypeRapide::Int64Libre,
        GenreType::Booleen => TypeRapide::Booleen,
        GenreType::Vide => TypeRapide::Vide,
        GenreType::Enumeration => {
            let noms: Vec<String> = t.enumerations().into_iter().map(|(nom, _)| nom).collect();
            TypeRapide::Enumeration(noms.into_boxed_slice())
        }
        _ => TypeRapide::Autre,
    }
}

fn texte_xml_valide_rapide(texte: &str) -> bool {
    if texte.len() > TAILLE_MAX_VALEUR_YANG {
        return false;
    }
    if texte.is_ascii() {
        texte
            .bytes()
            .all(|b| b >= 0x20 || matches!(b, b'\t' | b'\n' | b'\r'))
    } else {
        texte.chars().all(|c| {
            matches!(
                c,
                '\u{9}'
                    | '\u{A}'
                    | '\u{D}'
                    | '\u{20}'..='\u{D7FF}'
                    | '\u{E000}'..='\u{FFFD}'
                    | '\u{10000}'..='\u{10FFFF}'
            )
        })
    }
}

fn est_decimal_canonique(texte: &str, signe: bool) -> bool {
    let octets = texte.as_bytes();
    if octets.is_empty() {
        return false;
    }
    if octets == b"0" {
        return true;
    }
    let reste = if signe && octets[0] == b'-' {
        &octets[1..]
    } else {
        octets
    };
    match reste.split_first() {
        Some((&premier, suite)) => {
            (b'1'..=b'9').contains(&premier) && suite.iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

impl InfoSchema<'_> {
    fn lire_valeur(&self, texte: &str) -> Option<Valeur> {
        match &self.type_rapide {
            TypeRapide::ChaineLibre => {
                if texte_xml_valide_rapide(texte) {
                    Some(Valeur::Chaine(texte.to_owned()))
                } else {
                    None
                }
            }
            TypeRapide::Uint8Libre => {
                if est_decimal_canonique(texte, false) {
                    texte.parse::<u8>().ok().map(Valeur::Uint8)
                } else {
                    None
                }
            }
            TypeRapide::Uint16Libre => {
                if est_decimal_canonique(texte, false) {
                    texte.parse::<u16>().ok().map(Valeur::Uint16)
                } else {
                    None
                }
            }
            TypeRapide::Uint32Libre => {
                if est_decimal_canonique(texte, false) {
                    texte.parse::<u32>().ok().map(Valeur::Uint32)
                } else {
                    None
                }
            }
            TypeRapide::Uint64Libre => {
                if est_decimal_canonique(texte, false) {
                    texte.parse::<u64>().ok().map(Valeur::Uint64)
                } else {
                    None
                }
            }
            TypeRapide::Int8Libre => {
                if est_decimal_canonique(texte, true) {
                    texte.parse::<i8>().ok().map(Valeur::Int8)
                } else {
                    None
                }
            }
            TypeRapide::Int16Libre => {
                if est_decimal_canonique(texte, true) {
                    texte.parse::<i16>().ok().map(Valeur::Int16)
                } else {
                    None
                }
            }
            TypeRapide::Int32Libre => {
                if est_decimal_canonique(texte, true) {
                    texte.parse::<i32>().ok().map(Valeur::Int32)
                } else {
                    None
                }
            }
            TypeRapide::Int64Libre => {
                if est_decimal_canonique(texte, true) {
                    texte.parse::<i64>().ok().map(Valeur::Int64)
                } else {
                    None
                }
            }
            TypeRapide::Booleen => match texte {
                "true" => Some(Valeur::Booleen(true)),
                "false" => Some(Valeur::Booleen(false)),
                _ => None,
            },
            TypeRapide::Vide => {
                if texte.is_empty() {
                    Some(Valeur::Vide)
                } else {
                    None
                }
            }
            TypeRapide::Enumeration(noms) => {
                if texte.len() <= TAILLE_MAX_VALEUR_YANG && noms.iter().any(|n| n == texte) {
                    Some(Valeur::Enumeration(texte.to_owned()))
                } else {
                    None
                }
            }
            TypeRapide::Autre => {
                let val = Valeur::depuis_lexical(self.noeud, texte).ok()?;
                if matches!(val, Valeur::InstanceIdentifier(_)) {
                    None
                } else {
                    val.conforme_a(self.noeud).ok()?;
                    Some(val)
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct NiveauActif {
    id_arene: Id,
    idx_info: usize,
    fin_chemin: usize,
}

#[derive(Clone)]
struct PasRapide {
    idx_info: usize,
    cles: CleEntree,
    fin_chemin: usize,
}

enum OperationFinale {
    EcrireFeuille(Valeur),
    CreerNoeud {
        valeur: Option<Valeur>,
        empiler_actif: bool,
    },
}

enum AncetresResolus<'p, 'i, 'a> {
    Aucun,
    Un(&'p mut PasRapide, &'i InfoSchema<'a>),
    Plusieurs(Vec<(&'p mut PasRapide, &'i InfoSchema<'a>)>),
}

/// Constructeur d'arbre optimisé pour l'insertion séquentielle de nœuds (parcours préfixe).
///
/// Réutilise le préfixe de chemin commun avec le nœud précédent ainsi que les métadonnées de
/// schéma mises en cache par `IdNoeudSchema`. Tout chemin ou valeur qui sort du cas nominal
/// (erreur, échappement de prédicat, `instance-identifier`, feuille clé) passe par le chemin
/// complet (`CheminDonnees::analyser` puis `definir_texte` / `creer`), préservant strictement
/// tous les invariants et toutes les erreurs de [`ArbreDonnees`].
#[doc(hidden)]
pub struct ConstructeurArbre<'a> {
    schema: &'a ContexteYang,
    arene: &'a mut Arene,
    infos: Vec<Option<InfoSchema<'a>>>,
    racines: Vec<EnfantSchema<'a>>,
    pile: Vec<NiveauActif>,
    chemin_actif: String,
    tampon_pas: Vec<PasRapide>,
}

impl<'a> ConstructeurArbre<'a> {
    fn nouveau(arbre: &'a mut ArbreDonnees) -> Self {
        ConstructeurArbre {
            schema: &arbre.schema,
            arene: &mut arbre.arene,
            infos: Vec::with_capacity(32),
            racines: Vec::with_capacity(8),
            pile: Vec::with_capacity(8),
            chemin_actif: String::with_capacity(128),
            tampon_pas: Vec::with_capacity(8),
        }
    }

    /// Insère un nœud désigné par `chemin_texte` avec sa valeur lexicale éventuelle `valeur_texte`
    /// (`Some(v)` pour `definir_texte`, `None` pour `creer`).
    ///
    /// ```no_run
    /// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// let mut c = a.constructeur();
    /// c.inserer("/ex-reseau:reseau/interface[nom='eth0']", None)?;
    /// c.inserer("/ex-reseau:reseau/interface[nom='eth0']/mtu", Some("1500"))?;
    /// # Ok(()) }
    /// ```
    pub fn inserer(
        &mut self,
        chemin_texte: &str,
        valeur_texte: Option<&str>,
    ) -> Result<(), ErreurDonnees> {
        if self
            .essayer_inserer_rapide(chemin_texte, valeur_texte)
            .is_some()
        {
            return Ok(());
        }
        self.inserer_repli(chemin_texte, valeur_texte)
    }

    fn inserer_repli(
        &mut self,
        chemin_texte: &str,
        valeur_texte: Option<&str>,
    ) -> Result<(), ErreurDonnees> {
        self.pile.clear();
        self.chemin_actif.clear();
        let chemin = CheminDonnees::analyser(chemin_texte)?;
        match valeur_texte {
            Some(texte) => definir_texte_interne(self.schema, self.arene, &chemin, texte),
            None => {
                let pas = resoudre_noeud(self.schema, &chemin)?;
                self.arene.creer_chemin(&pas).map(|_| ())
            }
        }
    }

    fn assurer_info(&mut self, noeud: NoeudSchema<'a>) -> usize {
        let idx = noeud.id().rang() as usize;
        if idx >= self.infos.len() {
            self.infos.resize_with(idx + 1, || None);
        }
        if self.infos.get(idx).and_then(Option::as_ref).is_some() {
            return idx;
        }
        let cles_noeuds: Box<[NoeudSchema<'a>]> = if noeud.genre() == GenreNoeud::Liste {
            noeud.cles().into_boxed_slice()
        } else {
            Box::new([])
        };
        let mut cles_idx = Vec::with_capacity(cles_noeuds.len());
        let mut cles_schema = Vec::with_capacity(cles_noeuds.len());
        for &cle in &cles_noeuds {
            cles_idx.push(self.assurer_info(cle));
            cles_schema.push(cle.id());
        }
        let enfants_vec = noeud.enfants_donnees();
        let nb_enfants = enfants_vec.len();
        let enfants = enfants_vec
            .into_iter()
            .map(|e| EnfantSchema {
                module: e.module(),
                nom: e.nom(),
                noeud: e,
            })
            .collect();
        let info = InfoSchema {
            noeud,
            schema_id: noeud.id(),
            module: noeud.module(),
            nom: noeud.nom(),
            genre: noeud.genre(),
            ordre: ordre_de(noeud),
            genre_groupe: genre_de(noeud),
            est_cle: noeud.est_cle(),
            nb_enfants,
            enfants,
            cles_idx: cles_idx.into_boxed_slice(),
            cles_schema: cles_schema.into_boxed_slice(),
            autres_cas: noeuds_des_autres_cas(noeud).into_boxed_slice(),
            type_rapide: determiner_type_rapide(noeud),
        };
        if idx >= self.infos.len() {
            self.infos.resize_with(idx + 1, || None);
        }
        if let Some(slot) = self.infos.get_mut(idx) {
            *slot = Some(info);
        }
        idx
    }

    fn chercher_enfant(
        &mut self,
        parent_idx: Option<usize>,
        module_opt: Option<&str>,
        nom: &str,
    ) -> Option<usize> {
        let enfant_noeud = match parent_idx {
            Some(p_idx) => {
                let p_info = self.infos.get(p_idx)?.as_ref()?;
                let module_cherche = module_opt.unwrap_or(p_info.module);
                p_info
                    .enfants
                    .iter()
                    .find(|e| e.nom == nom && e.module == module_cherche)?
                    .noeud
            }
            None => {
                let module_cherche = module_opt?;
                if let Some(trouve) = self
                    .racines
                    .iter()
                    .find(|r| r.nom == nom && r.module == module_cherche)
                {
                    trouve.noeud
                } else {
                    let noeud = self
                        .schema
                        .noeud(&format!("/{module_cherche}:{nom}"))
                        .ok()?;
                    if !noeud.genre().est_noeud_de_donnees() {
                        return None;
                    }
                    self.racines.push(EnfantSchema {
                        module: noeud.module(),
                        nom: noeud.nom(),
                        noeud,
                    });
                    noeud
                }
            }
        };
        Some(self.assurer_info(enfant_noeud))
    }

    fn lire_predicat_liste(
        &self,
        idx_enfant: usize,
        chemin_texte: &str,
        pos_crochet: usize,
    ) -> Option<(CleEntree, usize)> {
        let octets = chemin_texte.as_bytes();
        let info_enfant = self.infos.get(idx_enfant)?.as_ref()?;
        match &*info_enfant.cles_idx {
            [] => None,
            &[idx_cle] => {
                let info_cle = self.infos.get(idx_cle)?.as_ref()?;
                let nom_cle = info_cle.nom;
                let apres_crochet = pos_crochet + 1;
                let apres_nom = apres_crochet.checked_add(nom_cle.len())?;
                if apres_nom + 2 > octets.len()
                    || chemin_texte.get(apres_crochet..apres_nom)? != nom_cle
                    || octets.get(apres_nom..apres_nom + 2)? != b"='"
                {
                    return None;
                }
                let debut_val = apres_nom + 2;
                let long_val = octets.get(debut_val..)?.iter().position(|&b| b == b'\'')?;
                let fin_val = debut_val + long_val;
                let apres_pred = fin_val + 1;
                if octets.get(apres_pred) != Some(&b']') {
                    return None;
                }
                let fin_etape = apres_pred + 1;
                if fin_etape < octets.len() && octets.get(fin_etape) != Some(&b'/') {
                    return None;
                }
                let val_str = chemin_texte.get(debut_val..fin_val)?;
                let val_cle = info_cle.lire_valeur(val_str)?;
                Some((CleEntree::Une(val_cle), fin_etape))
            }
            cles_idx => {
                let mut pos = pos_crochet;
                let mut valeurs = Vec::with_capacity(cles_idx.len());
                for &idx_cle in cles_idx {
                    if octets.get(pos) != Some(&b'[') {
                        return None;
                    }
                    let info_cle = self.infos.get(idx_cle)?.as_ref()?;
                    let nom_cle = info_cle.nom;
                    let apres_crochet = pos + 1;
                    let apres_nom = apres_crochet.checked_add(nom_cle.len())?;
                    if apres_nom + 2 > octets.len()
                        || chemin_texte.get(apres_crochet..apres_nom)? != nom_cle
                        || octets.get(apres_nom..apres_nom + 2)? != b"='"
                    {
                        return None;
                    }
                    let debut_val = apres_nom + 2;
                    let long_val = octets.get(debut_val..)?.iter().position(|&b| b == b'\'')?;
                    let fin_val = debut_val + long_val;
                    let apres_pred = fin_val + 1;
                    if octets.get(apres_pred) != Some(&b']') {
                        return None;
                    }
                    let val_str = chemin_texte.get(debut_val..fin_val)?;
                    let val_cle = info_cle.lire_valeur(val_str)?;
                    valeurs.push(val_cle);
                    pos = apres_pred + 1;
                }
                if pos < octets.len() && octets.get(pos) != Some(&b'/') {
                    return None;
                }
                Some((CleEntree::Plusieurs(valeurs.into_boxed_slice()), pos))
            }
        }
    }

    fn lire_predicat_liste_feuilles(
        &self,
        idx_enfant: usize,
        chemin_texte: &str,
        pos_crochet: usize,
    ) -> Option<(CleEntree, usize)> {
        let octets = chemin_texte.as_bytes();
        if octets.get(pos_crochet..pos_crochet + 4)? != b"[.='" {
            return None;
        }
        let debut_val = pos_crochet + 4;
        let long_val = octets.get(debut_val..)?.iter().position(|&b| b == b'\'')?;
        let fin_val = debut_val + long_val;
        let apres_pred = fin_val + 1;
        if octets.get(apres_pred) != Some(&b']') {
            return None;
        }
        let fin_etape = apres_pred + 1;
        if fin_etape < octets.len() && octets.get(fin_etape) != Some(&b'/') {
            return None;
        }
        let val_str = chemin_texte.get(debut_val..fin_val)?;
        let info_enfant = self.infos.get(idx_enfant)?.as_ref()?;
        let val = info_enfant.lire_valeur(val_str)?;
        Some((CleEntree::Une(val), fin_etape))
    }

    fn essayer_inserer_rapide(
        &mut self,
        chemin_texte: &str,
        valeur_texte: Option<&str>,
    ) -> Option<()> {
        let octets = chemin_texte.as_bytes();
        if octets.len() <= 1
            || octets.len() > LONGUEUR_MAX_CHEMIN_DONNEES
            || octets.first() != Some(&b'/')
        {
            return None;
        }

        let mut nb_communs = self.pile.len();
        while nb_communs > 0 {
            let sommet = self.pile.get(nb_communs - 1)?;
            let fin = sommet.fin_chemin;
            if octets.len() > fin
                && octets.get(fin) == Some(&b'/')
                && octets.get(..fin) == self.chemin_actif.as_bytes().get(..fin)
            {
                break;
            }
            nb_communs -= 1;
        }
        let sommet_commun = if nb_communs > 0 {
            Some(*self.pile.get(nb_communs - 1)?)
        } else {
            None
        };
        let pos_depart = sommet_commun.map_or(0, |n| n.fin_chemin);
        if pos_depart > self.chemin_actif.len() {
            return None;
        }

        self.tampon_pas.clear();
        let mut pos = pos_depart;
        let mut parent_info = sommet_commun.map(|n| n.idx_info);

        while pos < octets.len() {
            if octets.get(pos) != Some(&b'/') {
                return None;
            }
            let debut_etape = pos + 1;
            if debut_etape >= octets.len() {
                return None;
            }
            let mut i = debut_etape;
            let mut pos_deux_points = None;
            while let Some(&b) = octets.get(i) {
                if b == b'/' || b == b'[' {
                    break;
                }
                if b == b':' {
                    if pos_deux_points.is_some() {
                        return None;
                    }
                    pos_deux_points = Some(i);
                }
                i += 1;
            }
            let fin_ident = i;
            let (module_opt, nom) = match pos_deux_points {
                Some(p) => {
                    let m = chemin_texte.get(debut_etape..p)?;
                    let n = chemin_texte.get(p + 1..fin_ident)?;
                    if m.is_empty() || n.is_empty() {
                        return None;
                    }
                    (Some(m), n)
                }
                None => {
                    let n = chemin_texte.get(debut_etape..fin_ident)?;
                    if n.is_empty() {
                        return None;
                    }
                    (None, n)
                }
            };

            let idx_enfant = self.chercher_enfant(parent_info, module_opt, nom)?;
            let genre_enfant = self.infos.get(idx_enfant)?.as_ref()?.genre;

            let (cles, fin_etape) = match octets.get(fin_ident) {
                None | Some(&b'/') => {
                    if matches!(genre_enfant, GenreNoeud::Liste | GenreNoeud::ListeFeuilles) {
                        return None;
                    }
                    (CleEntree::Aucune, fin_ident)
                }
                Some(&b'[') => match genre_enfant {
                    GenreNoeud::Liste => {
                        self.lire_predicat_liste(idx_enfant, chemin_texte, fin_ident)?
                    }
                    GenreNoeud::ListeFeuilles => {
                        self.lire_predicat_liste_feuilles(idx_enfant, chemin_texte, fin_ident)?
                    }
                    _ => return None,
                },
                Some(_) => return None,
            };

            if fin_etape < octets.len()
                && !matches!(
                    genre_enfant,
                    GenreNoeud::Conteneur { .. } | GenreNoeud::Liste
                )
            {
                return None;
            }

            self.tampon_pas.push(PasRapide {
                idx_info: idx_enfant,
                cles,
                fin_chemin: fin_etape,
            });
            parent_info = Some(idx_enfant);
            pos = fin_etape;
        }

        let infos = &self.infos;
        let (dernier_pas, ancetres_pas) = self.tampon_pas.split_last_mut()?;
        let info_dernier = infos.get(dernier_pas.idx_info)?.as_ref()?;
        if info_dernier.genre == GenreNoeud::Liste
            && dernier_pas.cles.as_slice().len() != info_dernier.cles_schema.len()
        {
            return None;
        }
        let op_finale = match valeur_texte {
            Some(texte) => {
                if !matches!(
                    info_dernier.genre,
                    GenreNoeud::Feuille | GenreNoeud::ListeFeuilles
                ) || info_dernier.est_cle
                {
                    return None;
                }
                let val = info_dernier.lire_valeur(texte)?;
                if info_dernier.genre == GenreNoeud::ListeFeuilles
                    && dernier_pas.cles.as_slice().first() != Some(&val)
                {
                    return None;
                }
                OperationFinale::EcrireFeuille(val)
            }
            None => match info_dernier.genre {
                GenreNoeud::Conteneur { presence: true } | GenreNoeud::Liste => {
                    OperationFinale::CreerNoeud {
                        valeur: None,
                        empiler_actif: true,
                    }
                }
                GenreNoeud::ListeFeuilles => OperationFinale::CreerNoeud {
                    valeur: Some(dernier_pas.cles.as_slice().first()?.clone()),
                    empiler_actif: false,
                },
                GenreNoeud::Feuille
                    if matches!(info_dernier.type_rapide, TypeRapide::Vide)
                        && !info_dernier.est_cle =>
                {
                    OperationFinale::CreerNoeud {
                        valeur: Some(Valeur::Vide),
                        empiler_actif: false,
                    }
                }
                _ => return None,
            },
        };

        let empiler_dernier = matches!(
            op_finale,
            OperationFinale::CreerNoeud {
                empiler_actif: true,
                ..
            }
        );
        let fin_actif = if empiler_dernier {
            dernier_pas.fin_chemin
        } else {
            ancetres_pas.last().map_or(pos_depart, |p| p.fin_chemin)
        };
        let suffixe_actif = chemin_texte.get(pos_depart..fin_actif)?;

        let ancetres_resolus = match ancetres_pas {
            [] => AncetresResolus::Aucun,
            [pas0] => {
                let info0 = infos.get(pas0.idx_info)?.as_ref()?;
                if info0.genre == GenreNoeud::Liste
                    && pas0.cles.as_slice().len() != info0.cles_schema.len()
                {
                    return None;
                }
                AncetresResolus::Un(pas0, info0)
            }
            plusieurs => {
                let mut vec = Vec::with_capacity(plusieurs.len());
                for pas in plusieurs {
                    let info = infos.get(pas.idx_info)?.as_ref()?;
                    if info.genre == GenreNoeud::Liste
                        && pas.cles.as_slice().len() != info.cles_schema.len()
                    {
                        return None;
                    }
                    vec.push((pas, info));
                }
                AncetresResolus::Plusieurs(vec)
            }
        };

        // Toutes les vérifications et lectures pouvant échouer ont réussi :
        // aucune opération ci-dessous n'est faillible, la mutation de l'arène est atomique.
        self.pile.truncate(nb_communs);
        self.chemin_actif.truncate(pos_depart);
        self.chemin_actif.push_str(suffixe_actif);

        let mut parent_id = sommet_commun.map_or(AUCUN, |n| n.id_arene);
        match ancetres_resolus {
            AncetresResolus::Aucun => {}
            AncetresResolus::Un(pas, info_pas) => {
                let cles = std::mem::take(&mut pas.cles);
                let id = self.arene.assurer_pas_rapide(parent_id, info_pas, cles);
                self.pile.push(NiveauActif {
                    id_arene: id,
                    idx_info: pas.idx_info,
                    fin_chemin: pas.fin_chemin,
                });
                parent_id = id;
            }
            AncetresResolus::Plusieurs(liste) => {
                for (pas, info_pas) in liste {
                    let cles = std::mem::take(&mut pas.cles);
                    let id = self.arene.assurer_pas_rapide(parent_id, info_pas, cles);
                    self.pile.push(NiveauActif {
                        id_arene: id,
                        idx_info: pas.idx_info,
                        fin_chemin: pas.fin_chemin,
                    });
                    parent_id = id;
                }
            }
        }

        let cles_dernier = std::mem::take(&mut dernier_pas.cles);
        match op_finale {
            OperationFinale::EcrireFeuille(valeur) => {
                self.arene
                    .ecrire_feuille_pas_rapide(parent_id, info_dernier, cles_dernier, valeur);
            }
            OperationFinale::CreerNoeud {
                valeur,
                empiler_actif,
            } => {
                let id = self.arene.creer_noeud_pas_rapide(
                    parent_id,
                    info_dernier,
                    cles_dernier,
                    valeur,
                );
                if empiler_actif {
                    self.pile.push(NiveauActif {
                        id_arene: id,
                        idx_info: dernier_pas.idx_info,
                        fin_chemin: dernier_pas.fin_chemin,
                    });
                }
            }
        }
        self.tampon_pas.clear();
        Some(())
    }
}

impl Arene {
    fn chercher_par_ordre(
        &self,
        parent: Id,
        noeud: NoeudSchema<'_>,
        cles: &[Valeur],
    ) -> Option<Id> {
        let ordre = ordre_de(noeud);
        let groupes = &self.fratrie(parent).groupes;
        let groupe = match groupes.last() {
            Some((dernier_ordre, _)) if ordre > *dernier_ordre => return None,
            Some((dernier_ordre, g)) if ordre == *dernier_ordre => g,
            _ => {
                let rang = groupes.binary_search_by_key(&ordre, |(o, _)| *o).ok()?;
                &groupes.get(rang)?.1
            }
        };
        match groupe {
            Groupe::Un(id) => Some(*id),
            Groupe::Systeme(table) => {
                if let Some((derniere_cle, _)) = table.last_key_value()
                    && cles > derniere_cle.as_slice()
                {
                    return None;
                }
                table.get(cles).copied().or_else(|| {
                    union_cles_peuvent_avoir_un_alias(noeud, cles)
                        .then(|| self.chercher_alias(parent, noeud, cles))
                        .flatten()
                })
            }
            Groupe::Utilisateur(liste) => liste.index.get(cles).copied().or_else(|| {
                union_cles_peuvent_avoir_un_alias(noeud, cles)
                    .then(|| self.chercher_alias(parent, noeud, cles))
                    .flatten()
            }),
        }
    }

    fn allouer_et_inserer_rapide(
        &mut self,
        parent: Id,
        info: &InfoSchema<'_>,
        cles: CleEntree,
        valeur: Option<Valeur>,
    ) -> Id {
        let id = self.allouer(Noeud {
            schema: info.schema_id,
            parent,
            ordre: info.ordre,
            defaut: false,
            valeur,
            prec: AUCUN,
            suiv: AUCUN,
            enfants: Fratrie::avec_capacite(info.nb_enfants),
        });
        if info.genre == GenreNoeud::Liste {
            for (rang_cle, (&schema_cle, val_cle)) in
                info.cles_schema.iter().zip(cles.as_slice()).enumerate()
            {
                let ordre_cle = rang_cle as u64;
                let id_cle = self.allouer(Noeud {
                    schema: schema_cle,
                    parent: id,
                    ordre: ordre_cle,
                    defaut: false,
                    valeur: Some(val_cle.clone()),
                    prec: AUCUN,
                    suiv: AUCUN,
                    enfants: Fratrie::default(),
                });
                self.noeud_mut(id)
                    .enfants
                    .groupes
                    .push((ordre_cle, Groupe::Un(id_cle)));
            }
        }
        let index_alias = union_cles_peuvent_avoir_un_alias(info.noeud, cles.as_slice());
        self.inserer_cle(
            parent,
            info.ordre,
            info.genre_groupe,
            cles,
            id,
            (Place::Tri, index_alias),
        );
        id
    }

    fn assurer_pas_rapide(&mut self, parent: Id, info: &InfoSchema<'_>, cles: CleEntree) -> Id {
        if let Some(id) = self.chercher_par_ordre(parent, info.noeud, cles.as_slice()) {
            return id;
        }
        for &autre in &info.autres_cas {
            self.supprimer_groupe(parent, autre);
        }
        self.allouer_et_inserer_rapide(parent, info, cles, None)
    }

    fn creer_noeud_pas_rapide(
        &mut self,
        parent: Id,
        info: &InfoSchema<'_>,
        cles: CleEntree,
        valeur: Option<Valeur>,
    ) -> Id {
        if let Some(id) = self.chercher_par_ordre(parent, info.noeud, cles.as_slice()) {
            self.noeud_mut(id).defaut = false;
            return id;
        }
        for &autre in &info.autres_cas {
            self.supprimer_groupe(parent, autre);
        }
        self.allouer_et_inserer_rapide(parent, info, cles, valeur)
    }

    fn ecrire_feuille_pas_rapide(
        &mut self,
        parent: Id,
        info: &InfoSchema<'_>,
        cles: CleEntree,
        valeur: Valeur,
    ) {
        if let Some(id) = self.chercher_par_ordre(parent, info.noeud, cles.as_slice()) {
            let existant = self.noeud_mut(id);
            existant.defaut = false;
            if info.genre == GenreNoeud::Feuille {
                existant.valeur = Some(valeur);
            }
            return;
        }
        for &autre in &info.autres_cas {
            self.supprimer_groupe(parent, autre);
        }
        self.allouer_et_inserer_rapide(parent, info, cles, Some(valeur));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::valeur::essais::contexte;

    const R: &str = "/t-unite:racine";

    fn arbre() -> ArbreDonnees {
        ArbreDonnees::nouveau(contexte())
    }

    fn ch(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin valide")
    }

    fn i(nom: &str) -> String {
        format!("{R}/interface[nom='{nom}']")
    }

    fn regle(n: u32) -> String {
        format!("{R}/regle[seq='{n}']")
    }

    fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
        a.definir_texte(&ch(chemin), texte).expect(chemin);
    }

    fn cree(a: &mut ArbreDonnees, chemin: &str) -> bool {
        a.creer(&ch(chemin)).expect(chemin)
    }

    fn existe(a: &ArbreDonnees, chemin: &str) -> bool {
        a.obtenir(&ch(chemin)).is_some()
    }

    fn marque(a: &ArbreDonnees, chemin: &str) -> Option<bool> {
        a.obtenir(&ch(chemin)).map(|v| v.est_defaut())
    }

    /// Valeurs d'identification (texte) des enfants de `parent` nommés `nom`, dans l'ordre.
    fn entrees(a: &ArbreDonnees, parent: &str, nom: &str) -> Vec<String> {
        a.obtenir(&ch(parent))
            .expect("parent")
            .enfants()
            .iter()
            .filter(|e| e.nom() == nom)
            .map(|e| match e.etape().predicat {
                Predicat::Cles(c) => c.into_iter().map(|(_, v)| v).collect::<Vec<_>>().join("|"),
                Predicat::Valeur(v) => v,
                Predicat::Aucun => String::new(),
            })
            .collect()
    }

    fn coherent(a: &ArbreDonnees) {
        assert_eq!(a.taille(), a.parcourir().count());
        assert_eq!(a.est_vide(), a.taille() == 0);
    }

    #[test]
    fn retirer_et_detacher_alias_retirent_la_cle_stockee_dans_les_deux_ordres() {
        let contexte = contexte();
        let cle_stockee = [Valeur::Uint8(42)];
        let requete = [Valeur::Chaine("42".to_owned())];
        let schema_systeme = contexte
            .noeud("/t-unite:autre/union_systeme")
            .expect("liste système");
        let mut systeme = Arene::default();
        let id = systeme.creer_noeud(AUCUN, schema_systeme, &cle_stockee, None, false, Place::Tri);
        systeme.retirer(AUCUN, ordre_de(schema_systeme), &requete, id);
        assert!(systeme.enfants_ids(AUCUN).is_empty());

        let schema_user = contexte
            .noeud("/t-unite:autre/union_utilisateur")
            .expect("liste user");
        let mut utilisateur = Arene::default();
        let id_cible =
            utilisateur.creer_noeud(AUCUN, schema_user, &cle_stockee, None, false, Place::Tri);
        let id_autre = utilisateur.creer_noeud(
            AUCUN,
            schema_user,
            &[Valeur::Uint8(7)],
            None,
            false,
            Place::Tri,
        );
        utilisateur.detacher(AUCUN, ordre_de(schema_user), &requete, id_cible);
        utilisateur.inserer(
            AUCUN,
            ordre_de(schema_user),
            Genre::Utilisateur,
            &cle_stockee,
            id_cible,
            (Place::Premier, true),
        );
        assert_eq!(utilisateur.enfants_ids(AUCUN), vec![id_cible, id_autre]);
        assert_eq!(
            match utilisateur.fratrie(AUCUN).groupe(ordre_de(schema_user)) {
                Some(Groupe::Utilisateur(liste)) => liste.index.len(),
                _ => 0,
            },
            2
        );
        utilisateur.retirer(AUCUN, ordre_de(schema_user), &requete, id_cible);
        assert_eq!(utilisateur.enfants_ids(AUCUN), vec![id_autre]);
    }

    // exigence: RFC7950-7.6.1-MUST-4
    #[test]
    fn definir_defaut_marque_le_noeud_et_pas_les_parents() {
        let mut a = arbre();
        let mtu = format!("{}/mtu", i("a"));
        a.definir_defaut(&ch(&mtu), Valeur::Uint16(1500))
            .expect("défaut");
        assert_eq!(marque(&a, &mtu), Some(true));
        assert_eq!(marque(&a, &i("a")), Some(false));
        assert_eq!(marque(&a, R), Some(false));
        assert_eq!(marque(&a, &format!("{}/nom", i("a"))), Some(false));
        assert_eq!(a.taille(), 4);
        // Déjà marqué : sans effet.
        a.definir_defaut(&ch(&mtu), Valeur::Uint16(1500))
            .expect("répété");
        assert_eq!(a.taille(), 4);
        // Valeur qui n'est pas le défaut, valeur invalide : refusées, arbre inchangé.
        let avant = a.clone();
        for v in [Valeur::Uint16(1400), Valeur::Chaine("x".to_owned())] {
            assert!(matches!(
                a.definir_defaut(&ch(&format!("{}/mtu", i("b"))), v),
                Err(ErreurDonnees::ValeurInvalide { .. })
            ));
            assert_eq!(a, avant);
            assert_eq!(a.taille(), 4);
        }
        // Une écriture publique retire la marque.
        txt(&mut a, &mtu, "1500");
        assert_eq!(marque(&a, &mtu), Some(false));
        // Explicite : DonneesExistantes.
        assert!(matches!(
            a.definir_defaut(&ch(&mtu), Valeur::Uint16(1500)),
            Err(ErreurDonnees::DonneesExistantes { chemin }) if chemin == ch(&mtu)
        ));
        // Genre incompatible et racine.
        assert!(matches!(
            a.definir_defaut(&ch(R), Valeur::Uint16(1)),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert!(matches!(
            a.definir_defaut(&CheminDonnees::racine(), Valeur::Uint16(1)),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
    }

    // exigence: RFC7950-7.7.2-MUST-1
    #[test]
    fn defauts_de_liste_de_feuilles() {
        let mut a = arbre();
        let e1 = format!("{}/etiquettes[.='e1']", i("a"));
        a.definir_defaut(&ch(&e1), Valeur::Chaine("e1".to_owned()))
            .expect("e1");
        assert_eq!(marque(&a, &e1), Some(true));
        // Valeur et prédicat différents ; valeur qui n'est pas un défaut.
        assert!(matches!(
            a.definir_defaut(&ch(&e1), Valeur::Chaine("e2".to_owned())),
            Err(ErreurDonnees::PredicatInvalide { .. })
        ));
        let e3 = format!("{}/etiquettes[.='e3']", i("a"));
        assert!(matches!(
            a.definir_defaut(&ch(&e3), Valeur::Chaine("e3".to_owned())),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        assert_eq!(entrees(&a, &i("a"), "etiquettes"), vec!["e1".to_owned()]);
        // `creer` sur un nœud marqué rend true et retire la marque ; ensuite false.
        assert!(cree(&mut a, &e1));
        assert_eq!(marque(&a, &e1), Some(false));
        assert!(!cree(&mut a, &e1));
        // Écrire un défaut marqué avec `definir_feuille` retire la marque.
        let e2 = format!("{}/etiquettes[.='e2']", i("a"));
        a.definir_defaut(&ch(&e2), Valeur::Chaine("e2".to_owned()))
            .expect("e2");
        a.definir_feuille(&ch(&e2), Valeur::Chaine("e2".to_owned()))
            .expect("écriture");
        assert_eq!(marque(&a, &e2), Some(false));
    }

    // exigence: RFC7950-8.1-MUST-8
    #[test]
    fn defaut_refuse_si_un_autre_cas_est_present() {
        let mut a = arbre();
        cree(&mut a, &format!("{}/vlans[.='5']", i("a")));
        let avant = a.clone();
        let vlan = format!("{}/vlan", i("a"));
        match a.definir_defaut(&ch(&vlan), Valeur::Uint16(1)) {
            Err(ErreurDonnees::CasMultiples { chemin }) => assert_eq!(chemin, ch(&i("a"))),
            autre => panic!("CasMultiples attendue, obtenu {autre:?}"),
        }
        assert_eq!(a, avant);
        // Sans conflit, un défaut du cas par défaut se crée.
        let mut b = arbre();
        b.definir_defaut(&ch(&vlan), Valeur::Uint16(1))
            .expect("vlan");
        assert_eq!(marque(&b, &vlan), Some(true));
        // Les marques sont conservées par sous_arbre, greffer et extraire.
        let s = b.sous_arbre(&ch(&i("a"))).expect("sous-arbre");
        assert_eq!(
            s.vue()
                .enfant(&Etape::simple(None, "vlan"))
                .map(|v| v.est_defaut()),
            Some(true)
        );
        let mut c = arbre();
        c.greffer(&ch(&i("a")), s).expect("greffe");
        assert_eq!(marque(&c, &vlan), Some(true));
        assert_eq!(marque(&b.extraire(&[ch(&vlan)]), &vlan), Some(true));
        // Écrire un nœud de l'autre cas efface le défaut marqué (I3).
        cree(&mut c, &format!("{}/vlans[.='9']", i("a")));
        assert!(!existe(&c, &vlan));
    }

    // exigence: RFC6243-2.3.3-MUST-2
    #[test]
    fn retirer_marque() {
        let mut a = arbre();
        let mtu = format!("{}/mtu", i("a"));
        a.definir_defaut(&ch(&mtu), Valeur::Uint16(1500))
            .expect("défaut");
        assert!(a.retirer_marque(&ch(&mtu)));
        assert_eq!(marque(&a, &mtu), Some(false));
        assert!(!a.retirer_marque(&ch(&mtu)));
        assert!(!a.retirer_marque(&ch(&i("a"))));
        assert!(!a.retirer_marque(&ch(&format!("{}/mtu", i("zz")))));
        assert!(!a.retirer_marque(&ch(&format!("{R}/absent"))));
        assert!(!a.retirer_marque(&CheminDonnees::racine()));
        // Une feuille marquée se supprime comme une autre.
        a.definir_defaut(&ch(&format!("{}/mtu", i("b"))), Valeur::Uint16(1500))
            .expect("b");
        assert_eq!(a.supprimer(&ch(&format!("{}/mtu", i("b")))), Ok(true));
        coherent(&a);
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn placer_erreurs_de_reference() {
        let mut a = arbre();
        for n in [1, 2] {
            cree(&mut a, &regle(n));
        }
        let avant = a.clone();
        let cible = ch(&regle(3));
        let mauvaises = [
            Predicat::Aucun,
            Predicat::Valeur("1".to_owned()),
            Predicat::Cles(vec![]),
            Predicat::Cles(vec![("x".to_owned(), "1".to_owned())]),
            Predicat::Cles(vec![("seq".to_owned(), "abc".to_owned())]),
            Predicat::Cles(vec![
                ("seq".to_owned(), "1".to_owned()),
                ("seq".to_owned(), "2".to_owned()),
            ]),
        ];
        for p in mauvaises {
            for pos in [Position::Avant(p.clone()), Position::Apres(p.clone())] {
                match a.placer(&cible, pos) {
                    Err(ErreurDonnees::AttributInvalide {
                        chemin, attribut, ..
                    }) => {
                        assert_eq!(chemin, cible);
                        assert_eq!(attribut, "key");
                    }
                    autre => panic!("AttributInvalide attendue pour {p:?}, obtenu {autre:?}"),
                }
                assert_eq!(a, avant);
            }
        }
        // Liste de feuilles : attribut « value ».
        let g = ch(&format!("{}/groupes[.='x']", i("a")));
        for p in [Predicat::Aucun, cle_seq(1)] {
            assert!(matches!(
                a.placer(&g, Position::Avant(p)),
                Err(ErreurDonnees::AttributInvalide { attribut, .. }) if attribut == "value"
            ));
        }
        // Référence absente alors que le parent n'existe pas : InstanceManquante.
        let mut b = arbre();
        assert!(matches!(
            b.placer(&ch(&regle(3)), Position::Apres(cle_seq(1))),
            Err(ErreurDonnees::InstanceManquante { .. })
        ));
        assert!(b.est_vide());
        // Référence à soi-même pour une liste de feuilles.
        cree(&mut b, &format!("{}/groupes[.='x']", i("a")));
        assert!(matches!(
            b.placer(&g, Position::Avant(Predicat::Valeur("x".to_owned()))),
            Err(ErreurDonnees::AttributInvalide { attribut, .. }) if attribut == "value"
        ));
        // Genres incompatibles.
        assert!(matches!(
            b.placer(&ch(R), Position::Premier),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert!(matches!(
            b.placer(&CheminDonnees::racine(), Position::Premier),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
    }

    fn cle_seq(n: u32) -> Predicat {
        Predicat::Cles(vec![("seq".to_owned(), n.to_string())])
    }

    // exigence: RFC7950-7.8.6-MUST-1
    #[test]
    fn placer_cree_les_parents_et_deplace_vers_toutes_les_positions() {
        let mut a = arbre();
        a.placer(&ch(&regle(1)), Position::Premier).expect("1");
        assert_eq!(a.taille(), 3);
        for (n, pos) in [
            (2, Position::Dernier),
            (3, Position::Dernier),
            (4, Position::Dernier),
        ] {
            a.placer(&ch(&regle(n)), pos).expect("ajout");
        }
        let lire = |a: &ArbreDonnees| entrees(a, R, "regle");
        assert_eq!(lire(&a), ["1", "2", "3", "4"]);
        // Avant / Après, vers l'avant et vers l'arrière, et à sa place actuelle.
        a.placer(&ch(&regle(4)), Position::Avant(cle_seq(2)))
            .expect("4 avant 2");
        assert_eq!(lire(&a), ["1", "4", "2", "3"]);
        a.placer(&ch(&regle(1)), Position::Apres(cle_seq(3)))
            .expect("1 après 3");
        assert_eq!(lire(&a), ["4", "2", "3", "1"]);
        a.placer(&ch(&regle(2)), Position::Apres(cle_seq(4)))
            .expect("2 après 4");
        assert_eq!(lire(&a), ["4", "2", "3", "1"]);
        a.placer(&ch(&regle(3)), Position::Avant(cle_seq(1)))
            .expect("3 avant 1");
        assert_eq!(lire(&a), ["4", "2", "3", "1"]);
        a.placer(&ch(&regle(3)), Position::Premier)
            .expect("3 premier");
        assert_eq!(lire(&a), ["3", "4", "2", "1"]);
        a.placer(&ch(&regle(3)), Position::Dernier)
            .expect("3 dernier");
        assert_eq!(lire(&a), ["4", "2", "1", "3"]);
        // Les entrées déplacées restent trouvables par l'index.
        for n in 1..=4 {
            assert!(existe(&a, &regle(n)));
        }
        // Liste ordered-by user d'un autre conteneur, voisine d'une liste système.
        let mut b = arbre();
        b.placer(&ch("/t-unite:autre/ordonnee[id='7']"), Position::Dernier)
            .expect("autre");
        b.placer(&ch("/t-unite:autre/ordonnee[id='3']"), Position::Premier)
            .expect("autre");
        assert_eq!(entrees(&b, "/t-unite:autre", "ordonnee"), ["3", "7"]);
        // Placer une entrée marquée la rend explicite.
        let mut c = arbre();
        let e = format!("{}/etiquettes[.='e1']", i("a"));
        c.definir_defaut(&ch(&e), Valeur::Chaine("e1".to_owned()))
            .expect("défaut");
        assert_eq!(marque(&c, &e), Some(true));
        coherent(&a);
        coherent(&b);
    }

    // exigence: RFC7950-8.1-MUST-7
    #[test]
    fn supprimer_dans_les_listes_et_reutilisation_des_places() {
        let mut a = arbre();
        for n in 0..50u32 {
            cree(&mut a, &regle((n * 7) % 50));
        }
        let ordre: Vec<String> = entrees(&a, R, "regle");
        assert_eq!(ordre.len(), 50);
        for n in (0..50).step_by(2) {
            assert_eq!(a.supprimer(&ch(&regle(n))), Ok(true));
        }
        assert_eq!(a.supprimer(&ch(&regle(0))), Ok(false));
        let restant: Vec<String> = ordre
            .iter()
            .filter(|v| v.parse::<u32>().map(|n| n % 2 == 1).unwrap_or(false))
            .cloned()
            .collect();
        assert_eq!(entrees(&a, R, "regle"), restant);
        for n in 0..50 {
            assert_eq!(existe(&a, &regle(n)), n % 2 == 1);
        }
        coherent(&a);
        // Les places libérées sont réutilisées sans changer l'arbre observable.
        let places = a.arene.noeuds.len();
        for n in (0..50).step_by(2) {
            cree(&mut a, &regle(n));
        }
        assert_eq!(a.arene.noeuds.len(), places);
        assert_eq!(entrees(&a, R, "regle").len(), 50);
        // Liste système : suppression au milieu, au début, à la fin.
        let mut b = arbre();
        for n in ["d", "b", "a", "c", "e"] {
            cree(&mut b, &i(n));
        }
        for n in ["c", "a", "e"] {
            assert_eq!(b.supprimer(&ch(&i(n))), Ok(true));
        }
        assert_eq!(entrees(&b, R, "interface"), ["b", "d"]);
        assert_eq!(b.supprimer(&ch(&i("c"))), Ok(false));
        // Liste de feuilles ordered-by user, puis suppression de la dernière entrée : le conteneur
        // sans presence disparaît seulement quand il est vide.
        let mut c = arbre();
        for v in ["x", "y", "z"] {
            cree(&mut c, &format!("/t-unite:autre/chaines[.='{v}']"));
        }
        assert_eq!(c.supprimer(&ch("/t-unite:autre/chaines[.='y']")), Ok(true));
        assert_eq!(entrees(&c, "/t-unite:autre", "chaines"), ["x", "z"]);
        assert!(!existe(&c, "/t-unite:autre/chaines[.='y']"));
        assert_eq!(c.supprimer(&ch("/t-unite:autre/chaines[.='x']")), Ok(true));
        assert!(existe(&c, "/t-unite:autre"));
        assert_eq!(c.supprimer(&ch("/t-unite:autre/chaines[.='z']")), Ok(true));
        assert!(c.est_vide());
        // Chemin invalide et racine.
        assert!(c.supprimer(&ch(&format!("{R}/absent"))).is_err());
        assert!(matches!(
            c.supprimer(&CheminDonnees::racine()),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
    }

    // exigence: RFC7950-8.1-MUST-7
    #[test]
    fn elagage_des_conteneurs_vides_s_arrete_au_premier_non_vide() {
        let mut a = arbre();
        txt(&mut a, &format!("{}/compteurs/entrees", i("a")), "3");
        txt(&mut a, &format!("{}/description", i("a")), "d");
        assert_eq!(
            a.supprimer(&ch(&format!("{}/compteurs/entrees", i("a")))),
            Ok(true)
        );
        assert!(!existe(&a, &format!("{}/compteurs", i("a"))));
        assert!(existe(&a, &format!("{}/description", i("a"))));
        // Plusieurs niveaux : le conteneur racine disparaît avec la dernière entrée.
        let mut b = arbre();
        txt(&mut b, &format!("{R}/nom-hote"), "h");
        txt(&mut b, "/t-unite:autre/texte", "t");
        assert_eq!(b.supprimer(&ch("/t-unite:autre/texte")), Ok(true));
        assert!(!existe(&b, "/t-unite:autre"));
        assert!(existe(&b, R));
        // Un conteneur avec presence vide reste.
        let mut c = arbre();
        cree(&mut c, &format!("{}/surveillance", i("a")));
        txt(&mut c, &format!("{}/surveillance/seuil", i("a")), "1");
        c.supprimer(&ch(&format!("{}/surveillance/seuil", i("a"))))
            .expect("seuil");
        assert!(existe(&c, &format!("{}/surveillance", i("a"))));
        coherent(&c);
    }

    // exigence: RFC7950-8.1-MUST-8
    #[test]
    fn choix_de_premier_niveau_et_ids_dans_le_cas_tronc() {
        let mut a = arbre();
        txt(&mut a, "/t-unite:h1", "x");
        assert!(existe(&a, "/t-unite:h1"));
        txt(&mut a, "/t-unite:h2", "y");
        assert!(!existe(&a, "/t-unite:h1"));
        assert_eq!(a.taille(), 1);
        // Le cas `tronc` a deux nœuds : vlan les efface tous les deux.
        txt(&mut a, &format!("{}/ids", i("a")), "3");
        cree(&mut a, &format!("{}/vlans[.='4']", i("a")));
        cree(&mut a, &format!("{}/vlans[.='5']", i("a")));
        assert_eq!(a.taille(), 1 + 6);
        txt(&mut a, &format!("{}/vlan", i("a")), "9");
        assert_eq!(a.taille(), 1 + 4);
        coherent(&a);
        // placer et greffer appliquent aussi I3.
        let mut b = arbre();
        txt(&mut b, &format!("{}/vlan", i("a")), "9");
        let mut source = arbre();
        cree(&mut source, &format!("{}/vlans[.='1']", i("a")));
        let s = source
            .sous_arbre(&ch(&format!("{}/vlans[.='1']", i("a"))))
            .expect("feuille");
        b.greffer(&ch(&format!("{}/vlans[.='1']", i("a"))), s)
            .expect("greffe");
        assert!(!existe(&b, &format!("{}/vlan", i("a"))));
        assert!(existe(&b, &format!("{}/vlans[.='1']", i("a"))));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn greffer_sous_arbres_particuliers() {
        let mut source = arbre();
        txt(
            &mut source,
            &format!("{}/v", "/t-unite:autre/ordonnee[id='2']"),
            "deux",
        );
        txt(&mut source, "/t-unite:autre/ordonnee[id='1']/v", "un");
        let mut cible = arbre();
        cible
            .placer(&ch("/t-unite:autre/ordonnee[id='9']"), Position::Dernier)
            .expect("9");
        cible
            .placer(&ch("/t-unite:autre/ordonnee[id='2']"), Position::Dernier)
            .expect("2");
        cible
            .placer(&ch("/t-unite:autre/ordonnee[id='8']"), Position::Dernier)
            .expect("8");
        let s = source
            .sous_arbre(&ch("/t-unite:autre/ordonnee[id='2']"))
            .expect("sous-arbre");
        // `vue()` : chemin d'origine, base et nom.
        assert_eq!(s.vue().chemin(), ch("/t-unite:autre/ordonnee[id='2']"));
        assert_eq!(s.chemin(), ch("/t-unite:autre/ordonnee[id='2']"));
        let enfants = s.vue().enfants();
        assert_eq!(enfants[1].chemin(), ch("/t-unite:autre/ordonnee[id='2']/v"));
        assert_eq!(s.taille(), 3);
        assert_eq!(s.empreinte_schema(), source.empreinte_schema());
        // Remplacement : l'entrée garde sa place dans la liste utilisateur.
        cible
            .greffer(&ch("/t-unite:autre/ordonnee[id='2']"), s.clone())
            .expect("remplacement");
        assert_eq!(
            entrees(&cible, "/t-unite:autre", "ordonnee"),
            ["9", "2", "8"]
        );
        assert!(existe(&cible, "/t-unite:autre/ordonnee[id='2']/v"));
        // Nouvelle entrée : en dernier.
        let mut vide = arbre();
        vide.placer(&ch("/t-unite:autre/ordonnee[id='5']"), Position::Dernier)
            .expect("5");
        vide.greffer(&ch("/t-unite:autre/ordonnee[id='2']"), s.clone())
            .expect("ajout");
        assert_eq!(entrees(&vide, "/t-unite:autre", "ordonnee"), ["5", "2"]);
        assert!(existe(&vide, "/t-unite:autre/ordonnee[id='2']"));
        coherent(&vide);
        // Égalité des sous-arbres : même contenu, contenu différent, schémas différents.
        let autre = source
            .sous_arbre(&ch("/t-unite:autre/ordonnee[id='1']"))
            .expect("autre");
        assert_ne!(s, autre);
        assert_eq!(s, s.clone());
        // Greffer la racine est refusé ; chemin invalide aussi.
        assert!(matches!(
            vide.greffer(&CheminDonnees::racine(), s.clone()),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert!(
            vide.greffer(&ch("/t-unite:autre/absent"), s.clone())
                .is_err()
        );
        // Clé : greffer la feuille clé avec la même valeur est sans effet, sinon CleImmuable.
        let cle = source
            .sous_arbre(&ch("/t-unite:autre/ordonnee[id='2']/id"))
            .expect("clé");
        let avant = vide.clone();
        vide.greffer(&ch("/t-unite:autre/ordonnee[id='2']/id"), cle)
            .expect("même clé");
        assert_eq!(vide, avant);
        let autre_cle = source
            .sous_arbre(&ch("/t-unite:autre/ordonnee[id='1']/id"))
            .expect("autre clé");
        assert!(matches!(
            vide.greffer(&ch("/t-unite:autre/ordonnee[id='2']/id"), autre_cle),
            Err(ErreurDonnees::PredicatInvalide { .. }) | Err(ErreurDonnees::CleImmuable { .. })
        ));
        assert_eq!(vide, avant);
        // Liste de feuilles ordered-by user : la greffe d'une entrée existante garde la place.
        let mut l = arbre();
        for v in ["a", "b", "c"] {
            cree(&mut l, &format!("/t-unite:autre/chaines[.='{v}']"));
        }
        let e = l
            .sous_arbre(&ch("/t-unite:autre/chaines[.='b']"))
            .expect("b");
        l.greffer(&ch("/t-unite:autre/chaines[.='b']"), e)
            .expect("regreffe");
        assert_eq!(entrees(&l, "/t-unite:autre", "chaines"), ["a", "b", "c"]);
        assert!(existe(&l, "/t-unite:autre/chaines[.='b']"));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn extraire_conserve_l_ordre_utilisateur_et_les_ancetres() {
        let mut a = arbre();
        for n in [5, 3, 9, 1] {
            txt(&mut a, &format!("{}/action", regle(n)), "accepter");
        }
        for v in ["z", "m", "a"] {
            cree(&mut a, &format!("{}/groupes[.='{v}']", i("a")));
        }
        txt(&mut a, &format!("{}/description", i("a")), "d");
        let petit = a.extraire(&[
            ch(&regle(1)),
            ch(&regle(5)),
            ch(&format!("{}/groupes[.='a']", i("a"))),
            ch(&format!("{}/groupes[.='z']", i("a"))),
        ]);
        assert_eq!(entrees(&petit, R, "regle"), ["5", "1"]);
        assert_eq!(entrees(&petit, &i("a"), "groupes"), ["z", "a"]);
        assert!(!existe(&petit, &format!("{}/description", i("a"))));
        // Les entrées retenues restent trouvables ; les autres sont absentes.
        assert!(existe(&petit, &regle(5)) && existe(&petit, &regle(1)));
        assert!(!existe(&petit, &regle(3)) && !existe(&petit, &regle(9)));
        coherent(&petit);
        // Un chemin vers une feuille clé : l'entrée garde sa clé seulement.
        let cles = a.extraire(&[ch(&format!("{}/nom", i("a")))]);
        assert_eq!(cles.taille(), 3);
        // Un ancêtre et un descendant : l'ancêtre l'emporte.
        let tout = a.extraire(&[ch(&format!("{}/description", i("a"))), ch(&i("a"))]);
        assert_eq!(tout.sous_arbre(&ch(&i("a"))), a.sous_arbre(&ch(&i("a"))));
        // Chemins invalides et racine : ignorés.
        assert!(
            a.extraire(&[CheminDonnees::racine(), ch("/x:y")])
                .est_vide()
        );
    }

    // exigence: RFC7950-7.8.5-MUST-1
    #[test]
    fn egalite_et_vues() {
        let mut a = arbre();
        txt(&mut a, &format!("{}/mtu", i("a")), "1400");
        let b = a.clone();
        assert_eq!(a, b);
        // Même nombre de nœuds, contenus différents.
        let mut c = arbre();
        txt(&mut c, &format!("{}/mtu", i("a")), "1401");
        assert_ne!(a, c);
        let mut d = arbre();
        txt(&mut d, &format!("{}/description", i("a")), "1400");
        assert_eq!(a.taille(), d.taille());
        assert_ne!(a, d);
        // Un arbre vide n'est égal qu'à un arbre vide.
        assert_eq!(arbre(), arbre());
        // Le clone est indépendant.
        let mut e = a.clone();
        txt(&mut e, &format!("{}/mtu", i("a")), "1500");
        assert_eq!(
            a.obtenir(&ch(&format!("{}/mtu", i("a"))))
                .and_then(|v| v.valeur().cloned()),
            Some(Valeur::Uint16(1400))
        );
        // Vue : enfant avec un pas invalide ; chemin d'une vue profonde ; enfants d'une feuille.
        let r = a.obtenir(&ch(R)).expect("racine");
        assert!(r.enfant(&Etape::simple(None, "inconnu")).is_none());
        assert!(r.enfant(&Etape::simple(None, "interface")).is_none());
        let entree = r.enfant(&Etape::nouvelle(
            None,
            "interface",
            Predicat::Cles(vec![("nom".to_owned(), "a".to_owned())]),
        ));
        assert_eq!(entree.map(|v| v.chemin()), Some(ch(&i("a"))));
        assert_eq!(r.schema().nom(), "racine");
        assert_eq!(r.module(), "t-unite");
        assert_eq!(a.racines().len(), 1);
        assert_eq!(a.parcourir().count(), 4);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn erreurs_de_resolution_des_ecritures() {
        let mut a = arbre();
        let avant = a.clone();
        assert!(matches!(
            a.definir_texte(&ch(&format!("{R}/absent")), "1"),
            Err(ErreurDonnees::CheminInconnu { .. })
        ));
        assert!(matches!(
            a.definir_texte(&CheminDonnees::racine(), "1"),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert!(matches!(
            a.definir_feuille(&CheminDonnees::racine(), Valeur::Vide),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert!(matches!(
            a.creer(&CheminDonnees::racine()),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        // creer : conteneur avec presence, anydata, feuille empty, liste de feuilles.
        assert!(matches!(
            a.creer(&ch(&format!("{R}/donnees"))),
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
        assert_eq!(a, avant);
        assert!(cree(&mut a, "/t-unite:autre/vide"));
        assert!(!cree(&mut a, "/t-unite:autre/vide"));
        assert_eq!(
            a.obtenir(&ch("/t-unite:autre/vide"))
                .and_then(|v| v.valeur().cloned()),
            Some(Valeur::Vide)
        );
        // Écriture d'une clé inexistante : l'entrée est créée avec sa clé.
        let mut b = arbre();
        b.definir_feuille(
            &ch(&format!("{}/nom", i("k"))),
            Valeur::Chaine("k".to_owned()),
        )
        .expect("clé");
        assert_eq!(b.taille(), 3);
        // Valeur invalide pour une clé d'un autre type.
        assert!(matches!(
            b.definir_texte(&ch(&format!("{}/nom", i("k"))), "autre"),
            Err(ErreurDonnees::CleImmuable { .. })
        ));
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn ordre_systeme_multi_cles_et_numerique() {
        let mut a = arbre();
        for (ad, vrf) in [(10, "a"), (9, "b"), (9, "a"), (100, "a")] {
            cree(&mut a, &format!("{R}/voisin[adresse='{ad}'][vrf='{vrf}']"));
        }
        assert_eq!(entrees(&a, R, "voisin"), ["9|a", "9|b", "10|a", "100|a"]);
        // Recherche exacte dans la liste triée, entrée absente entre deux présentes.
        assert!(existe(&a, &format!("{R}/voisin[adresse='9'][vrf='b']")));
        assert!(!existe(&a, &format!("{R}/voisin[adresse='9'][vrf='c']")));
        assert!(!existe(&a, &format!("{R}/voisin[adresse='11'][vrf='a']")));
        // Plusieurs listes de feuilles voisines dans un même parent.
        for v in [3, 1, 2] {
            cree(&mut a, &format!("{R}/libres[.='{v}']"));
        }
        assert_eq!(entrees(&a, R, "libres"), ["1", "2", "3"]);
        assert!(existe(&a, &format!("{R}/libres[.='2']")));
        assert!(!existe(&a, &format!("{R}/libres[.='4']")));
        // Ordre I5 entre groupes : nom-hote, interface, voisin, regle, libres.
        txt(&mut a, &format!("{R}/nom-hote"), "h");
        cree(&mut a, &i("a"));
        cree(&mut a, &regle(1));
        let noms: Vec<String> = a
            .obtenir(&ch(R))
            .expect("racine")
            .enfants()
            .iter()
            .map(|e| e.nom().to_owned())
            .collect();
        let mut vus: Vec<&str> = Vec::new();
        for n in &noms {
            if vus.last() != Some(&n.as_str()) {
                vus.push(n);
            }
        }
        assert_eq!(vus, ["nom-hote", "interface", "voisin", "regle", "libres"]);
        coherent(&a);
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn memoire_de_50000_feuilles() {
        fn residente() -> Option<u64> {
            let texte = std::fs::read_to_string("/proc/self/statm").ok()?;
            let pages: u64 = texte.split_whitespace().nth(1)?.parse().ok()?;
            Some(pages * 4096)
        }
        let avant = residente();
        let mut a = arbre();
        for n in 0..50_000u32 {
            cree(&mut a, &regle(n));
        }
        // 50 000 entrées : une par ligne de configuration, chacune avec sa clé.
        assert_eq!(a.taille(), 1 + 2 * 50_000);
        let apres = residente();
        if let (Some(avant), Some(apres)) = (avant, apres) {
            let octets = apres.saturating_sub(avant);
            println!("50 000 entrées de liste ordered-by user : {octets} octets résidents");
            assert!(octets < 200 * 1024 * 1024, "{octets} octets");
        }
        assert!(existe(&a, &regle(49_999)));
        assert_eq!(a.supprimer(&ch(&regle(25_000))), Ok(true));
        assert!(!existe(&a, &regle(25_000)));
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn instance_identifier_normalise_par_l_arbre() {
        let mut a = arbre();
        let cible = format!("{R}/ref");
        let canonique = |a: &ArbreDonnees| {
            a.obtenir(&ch(&cible))
                .and_then(|v| v.valeur().map(Valeur::canonique))
        };
        // Chemin vers un autre nœud de premier niveau : clés dans le désordre, valeur non canonique.
        txt(&mut a, &cible, "/t-unite:autre/paire[b='2'][a='+1']");
        assert_eq!(
            canonique(&a).as_deref(),
            Some("/t-unite:autre/paire[a='1'][b='2']")
        );
        let avant = a.clone();
        // Clé manquante : refusée par la résolution.
        assert!(matches!(
            a.definir_texte(&ch(&cible), "/t-unite:autre/paire[a='1']"),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        // Valeur déjà construite mais non normalisée : refusée par definir_feuille et definir_defaut.
        let non_normalisee = Valeur::InstanceIdentifier(CheminDonnees::depuis_etapes(vec![
            Etape::simple(Some("t-unite"), "autre"),
            Etape::nouvelle(
                Some("t-unite"),
                "paire",
                Predicat::Cles(vec![
                    ("b".to_owned(), "2".to_owned()),
                    ("a".to_owned(), "1".to_owned()),
                ]),
            ),
        ]));
        assert!(matches!(
            a.definir_feuille(&ch(&cible), non_normalisee.clone()),
            Err(ErreurDonnees::ValeurInvalide { raison, .. }) if raison.contains("normalisé")
        ));
        assert!(matches!(
            a.definir_defaut(&ch(&cible), non_normalisee),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        // Clé manquante dans une valeur construite à la main.
        let incomplete = Valeur::InstanceIdentifier(ch("/t-unite:autre/paire[a='1']"));
        assert!(matches!(
            a.definir_feuille(&ch(&cible), incomplete),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));
        assert_eq!(a, avant);
        // Une valeur normalisée est acceptée.
        let bonne = Valeur::InstanceIdentifier(ch("/t-unite:autre/paire[a='3'][b='4']"));
        a.definir_feuille(&ch(&cible), bonne).expect("normalisée");
        assert_eq!(
            canonique(&a).as_deref(),
            Some("/t-unite:autre/paire[a='3'][b='4']")
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn grandes_listes_en_desordre_et_en_tete() {
        let debut = std::time::Instant::now();
        let mut a = arbre();
        // 50 000 valeurs distinctes de 0 à 50 020, dans un ordre quelconque (7919 est premier avec 50 021).
        for n in 0..50_000u32 {
            cree(&mut a, &format!("{R}/libres[.='{}']", (n * 7919) % 50_021));
        }
        let valeurs: Vec<u16> = a
            .obtenir(&ch(R))
            .expect("racine")
            .enfants()
            .iter()
            .filter_map(|e| match e.valeur() {
                Some(Valeur::Uint16(v)) => Some(*v),
                _ => None,
            })
            .collect();
        assert_eq!(valeurs.len(), 50_000);
        assert!(valeurs.windows(2).all(|w| w[0] < w[1]));
        // 50 000 entrées placées en tête d'une liste ordered-by user.
        let mut b = arbre();
        for n in 0..50_000u32 {
            b.placer(&ch(&regle(n)), Position::Premier).expect("tête");
        }
        let ordre = entrees(&b, R, "regle");
        assert_eq!(ordre.len(), 50_000);
        assert_eq!(ordre.first().map(String::as_str), Some("49999"));
        assert_eq!(ordre.last().map(String::as_str), Some("0"));
        assert_eq!(b.taille(), 1 + 2 * 50_000);
        // Suppressions au milieu des deux listes.
        for n in (0..50_000u32).step_by(3) {
            assert_eq!(b.supprimer(&ch(&regle(n))), Ok(true));
            assert_eq!(
                a.supprimer(&ch(&format!("{R}/libres[.='{}']", (n * 7919) % 50_021))),
                Ok(true)
            );
        }
        assert_eq!(a.taille(), 1 + 50_000 - 16_667);
        assert_eq!(entrees(&b, R, "regle").len(), 50_000 - 16_667);
        assert!(
            debut.elapsed() < std::time::Duration::from_secs(20),
            "trop lent : {:?}",
            debut.elapsed()
        );
    }

    // exigence: BRIEF-TECH-6
    #[test]
    fn constructeur_arbre_reproduit_arbre_et_verifie_erreurs() {
        let mut attendu = arbre();
        txt(&mut attendu, &format!("{}/mtu", i("eth0")), "1500");
        cree(&mut attendu, &format!("{}/etiquettes[.='e1']", i("eth0")));
        cree(&mut attendu, &format!("{}/etiquettes[.='e2']", i("eth0")));
        cree(&mut attendu, "/t-unite:autre/paire[a='1'][b='2']");
        txt(&mut attendu, &format!("{}/vlan", i("eth0")), "42");

        let mut construit = arbre();
        construit.reserver(32);
        {
            let mut c = construit.constructeur();
            c.inserer(&i("eth0"), None).expect("interface eth0");
            c.inserer(&format!("{}/mtu", i("eth0")), Some("1500"))
                .expect("mtu");
            c.inserer(&format!("{}/etiquettes[.='e1']", i("eth0")), None)
                .expect("etiquette e1");
            c.inserer(&format!("{}/etiquettes[.='e2']", i("eth0")), Some("e2"))
                .expect("etiquette e2");
            c.inserer("/t-unite:autre/paire[a='1'][b='2']", None)
                .expect("paire multi-clés");
            // Changement de cas de choix via le constructeur (I3) :
            c.inserer(&format!("{}/vlans[.='9']", i("eth0")), None)
                .expect("cas vlans");
            c.inserer(&format!("{}/vlan", i("eth0")), Some("42"))
                .expect("cas vlan remplace vlans");
        }
        coherent(&construit);
        assert_eq!(construit, attendu);
        assert!(!existe(&construit, &format!("{}/vlans[.='9']", i("eth0"))));

        // Vérification de l'atomicité et du rejet des chemins/valeurs invalides :
        let sauvegarde = construit.clone();
        {
            let mut c = construit.constructeur();
            assert!(matches!(
                c.inserer("/t-unite:racine/inconnu", Some("x")),
                Err(ErreurDonnees::CheminInconnu { .. })
            ));
            assert!(matches!(
                c.inserer(&format!("{}/mtu", i("eth0")), Some("99999")),
                Err(ErreurDonnees::ValeurInvalide { .. })
            ));
            assert!(matches!(
                c.inserer(&format!("{}/nom", i("eth0")), Some("eth1")),
                Err(ErreurDonnees::CleImmuable { .. })
            ));
            assert!(matches!(
                c.inserer("/", None),
                Err(ErreurDonnees::GenreIncompatible { .. })
            ));
        }
        assert_eq!(construit, sauvegarde);
    }

    fn contexte_equivalence() -> Arc<ContexteYang> {
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};
        let yang_extra = r#"
module t-equiv {
  yang-version 1.1;
  namespace "urn:nos:test:equiv";
  prefix te;
  container bloc {
    leaf u {
      type union {
        type string { length "1"; }
        type uint8;
      }
    }
    leaf entier-u8 { type uint8; }
    leaf entier-i8 { type int8; }
    leaf texte { type string; }
    list element {
      key "code";
      leaf code {
        type uint16 { range "10..100"; }
      }
      leaf label { type string; }
    }
    choice mode {
      case cas-a {
        container ca {
          presence "ca";
          leaf x { type uint8; }
        }
      }
      case cas-b {
        container cb {
          presence "cb";
          leaf y { type uint8; }
        }
      }
    }
  }
}
"#;
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(crate::valeur::essais::MODULE, FormatSource::Yang)
            .expect("module t-unite")
            .ajouter_module_texte(yang_extra, FormatSource::Yang)
            .expect("module t-equiv");
        Arc::new(b.compiler().expect("compilation contexte_equivalence"))
    }

    fn appliquer_chemin_normal(
        arbre: &mut ArbreDonnees,
        chemin_texte: &str,
        valeur_texte: Option<&str>,
    ) -> Result<(), ErreurDonnees> {
        let chemin = CheminDonnees::analyser(chemin_texte)?;
        match valeur_texte {
            Some(texte) => arbre.definir_texte(&chemin, texte),
            None => arbre.creer(&chemin).map(|_| ()),
        }
    }

    // exigence: RFC7950-8.1-MUST-6
    #[test]
    fn definir_texte_et_constructeur_refusent_union_forme_canonique_instable() {
        let ctx = contexte_equivalence();
        let noeud_u = ctx.noeud("/t-equiv:bloc/u").expect("feuille union u");
        // "+5" est accepté par depuis_lexical (membre uint8, canonisé en "5"), mais sa forme
        // canonique "5" est capturée par le 1er membre (string), donc conforme_a la rejette (I1/I14).
        let v_lex = Valeur::depuis_lexical(noeud_u, "+5").expect("depuis_lexical accepte +5");
        assert_eq!(v_lex, Valeur::Uint8(5));
        assert!(matches!(
            v_lex.conforme_a(noeud_u),
            Err(ErreurDonnees::ValeurInvalide { .. })
        ));

        for invalide in ["+5", "007"] {
            let mut a_norm = ArbreDonnees::nouveau(Arc::clone(&ctx));
            let mut a_rap = ArbreDonnees::nouveau(Arc::clone(&ctx));
            let err_norm = appliquer_chemin_normal(&mut a_norm, "/t-equiv:bloc/u", Some(invalide))
                .expect_err("definir_texte doit refuser la valeur d'union instable");
            let err_rap = a_rap
                .constructeur()
                .inserer("/t-equiv:bloc/u", Some(invalide))
                .expect_err("constructeur doit refuser la valeur d'union instable");
            assert_eq!(err_rap, err_norm);
            assert!(matches!(err_norm, ErreurDonnees::ValeurInvalide { .. }));
            assert!(a_norm.est_vide());
            assert_eq!(a_rap, a_norm);
        }

        // Une valeur stable ("5" retenue par le 1er membre string) est acceptée des deux côtés.
        let mut a_norm = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let mut a_rap = ArbreDonnees::nouveau(Arc::clone(&ctx));
        appliquer_chemin_normal(&mut a_norm, "/t-equiv:bloc/u", Some("5")).expect("normal 5");
        a_rap
            .constructeur()
            .inserer("/t-equiv:bloc/u", Some("5"))
            .expect("rapide 5");
        assert_eq!(a_rap, a_norm);
        assert_eq!(
            a_rap
                .obtenir(&ch("/t-equiv:bloc/u"))
                .and_then(|v| v.valeur()),
            Some(&Valeur::Chaine("5".to_owned()))
        );
    }

    // exigence: RFC7950-8.1-MUST-6
    #[test]
    fn equivalence_chemin_rapide_et_chemin_normal() {
        let ctx = contexte_equivalence();
        let cas: Vec<(&str, Option<&str>)> = vec![
            // 1. Entiers : +5, 007, -0 (signé accepté, non signé refusé), hors plage
            ("/t-equiv:bloc/entier-u8", Some("+5")),
            ("/t-equiv:bloc/entier-u8", Some("007")),
            ("/t-equiv:bloc/entier-u8", Some("-0")),
            ("/t-equiv:bloc/entier-i8", Some("+5")),
            ("/t-equiv:bloc/entier-i8", Some("007")),
            ("/t-equiv:bloc/entier-i8", Some("-0")),
            ("/t-equiv:bloc/entier-u8", Some("256")),
            ("/t-equiv:bloc/entier-i8", Some("-129")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("+1500")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("00700")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("-0")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("67")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("9217")),
            // 2. Chaîne avec caractère interdit (\u{1})
            ("/t-equiv:bloc/texte", Some("a\u{1}b")),
            (
                "/t-unite:racine/interface[nom='eth0']/description",
                Some("\u{1}"),
            ),
            // 3. Union du point 1
            ("/t-equiv:bloc/u", Some("+5")),
            ("/t-equiv:bloc/u", Some("007")),
            ("/t-equiv:bloc/u", Some("42")),
            ("/t-equiv:bloc/u", Some("invalide")),
            // 4. Clé avec apostrophe (valide entre guillemets et invalide entre apostrophes)
            ("/t-unite:racine/interface[nom=\"eth'0\"]", None),
            (
                "/t-unite:racine/interface[nom=\"eth'0\"]/description",
                Some("apostrophe"),
            ),
            (
                "/t-unite:racine/interface[nom='eth'0']/description",
                Some("x"),
            ),
            // 5. Clés multiples dans le désordre (et valeurs non canoniques)
            (
                "/t-unite:racine/voisin[vrf='bleu'][adresse='10']/poids",
                Some("5"),
            ),
            ("/t-unite:autre/paire[b='2'][a='1']", None),
            ("/t-unite:autre/paire[b='004'][a='+3']", None),
            // 6. Clé de type non rapide (uint16 avec range "10..100")
            (
                "/t-equiv:bloc/element[code='42']/label",
                Some("quarante-deux"),
            ),
            ("/t-equiv:bloc/element[code='+50']/label", Some("cinquante")),
            (
                "/t-equiv:bloc/element[code='5']/label",
                Some("hors-plage-bas"),
            ),
            (
                "/t-equiv:bloc/element[code='200']/label",
                Some("hors-plage-haut"),
            ),
            // 7. Doublons (réinsertion d'entrées, écrasement de feuille, clé dupliquée dans prédicat)
            ("/t-unite:racine/interface[nom='eth0']", None),
            ("/t-unite:racine/interface[nom='eth0']", None),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("1500")),
            ("/t-unite:racine/interface[nom='eth0']/mtu", Some("9000")),
            (
                "/t-unite:racine/interface[nom='eth0']/groupes[.='g1']",
                None,
            ),
            (
                "/t-unite:racine/interface[nom='eth0']/groupes[.='g2']",
                None,
            ),
            (
                "/t-unite:racine/interface[nom='eth0']/groupes[.='g1']",
                None,
            ),
            ("/t-unite:racine/interface[nom='eth0'][nom='eth0']", None),
            ("/t-unite:autre/paire[a='1'][a='1'][b='2']", None),
            // 8. Chemin inconnu
            ("/inconnu:racine", None),
            ("/t-unite:inconnu", None),
            ("/t-unite:racine/inconnu", Some("x")),
            ("/t-unite:racine/interface[nom='eth0']/inconnu", Some("x")),
            // 9. Liste de feuilles dont la valeur diffère du prédicat (et cas égal)
            (
                "/t-unite:racine/interface[nom='eth0']/etiquettes[.='e1']",
                Some("e2"),
            ),
            (
                "/t-unite:racine/interface[nom='eth0']/etiquettes[.='e1']",
                Some("e1"),
            ),
            ("/t-unite:racine/libres[.='10']", Some("20")),
            ("/t-unite:racine/libres[.='10']", Some("+10")),
            // 10. instance-identifier (canonique, à normaliser, et invalides)
            (
                "/t-unite:racine/ref",
                Some("/t-unite:autre/paire[a='1'][b='2']"),
            ),
            (
                "/t-unite:racine/ref",
                Some("/t-unite:autre/paire[b='002'][a='+1']"),
            ),
            ("/t-unite:racine/ref", Some("/t-unite:autre/paire[a='1']")),
            ("/t-unite:racine/ref", Some("/t-unite:autre/inconnu")),
        ];

        // A. Vérification pas à pas en séquence continue (avec réutilisation du préfixe actif)
        let mut seq_norm = ArbreDonnees::nouveau(Arc::clone(&ctx));
        let mut seq_rap = ArbreDonnees::nouveau(Arc::clone(&ctx));
        {
            let mut constructeur = seq_rap.constructeur();
            for &(chemin_txt, val_opt) in &cas {
                let res_norm = appliquer_chemin_normal(&mut seq_norm, chemin_txt, val_opt);
                let res_rap = constructeur.inserer(chemin_txt, val_opt);
                assert_eq!(
                    res_rap, res_norm,
                    "écart en séquence sur ({chemin_txt:?}, {val_opt:?})"
                );
            }
        }
        coherent(&seq_norm);
        coherent(&seq_rap);
        assert_eq!(seq_rap, seq_norm);

        // B. Vérification isolée de chaque opération (état d'arbre et erreur après chaque cas),
        //    avec préchauffage appliqué dans le même ordre des deux côtés.
        for &(chemin_txt, val_opt) in &cas {
            let mut iso_norm = seq_norm.clone();
            let mut iso_rap = seq_rap.clone();
            let _ = appliquer_chemin_normal(
                &mut iso_norm,
                "/t-unite:racine/interface[nom='eth0']",
                None,
            );
            let res_norm = appliquer_chemin_normal(&mut iso_norm, chemin_txt, val_opt);
            let res_rap = {
                let mut c = iso_rap.constructeur();
                let _ = c.inserer("/t-unite:racine/interface[nom='eth0']", None);
                c.inserer(chemin_txt, val_opt)
            };
            assert_eq!(
                res_rap, res_norm,
                "écart isolé sur ({chemin_txt:?}, {val_opt:?})"
            );
            coherent(&iso_rap);
            assert_eq!(
                iso_rap, iso_norm,
                "arbre différent après ({chemin_txt:?}, {val_opt:?})"
            );
        }
    }

    // exigence: RFC7950-8.1-MUST-6
    #[test]
    fn essayer_inserer_rapide_et_inserer_sans_mutation_partielle() {
        let ctx = contexte_equivalence();
        let mut a = ArbreDonnees::nouveau(Arc::clone(&ctx));
        {
            let mut c = a.constructeur();
            c.inserer("/t-equiv:bloc/ca/x", Some("10"))
                .expect("initialisation cas-a");
            c.inserer("/t-unite:racine/interface[nom='eth0']/mtu", Some("1500"))
                .expect("initialisation eth0");

            let chemin_actif_avant = c.chemin_actif.clone();
            let len_pile_avant = c.pile.len();
            let vivants_avant = c.arene.vivants;

            // 1. Échec sur un chemin multi-pas qui basculerait de cas de choix (`ca` -> `cb`)
            //    ou créerait une nouvelle entrée de liste (`eth99`) : `essayer_inserer_rapide`
            //    doit renvoyer `None` sans modifier ni l'arène, ni `pile`, ni `chemin_actif`.
            for (chemin_echec, val_echec) in [
                ("/t-equiv:bloc/cb/y", Some("999")),
                ("/t-equiv:bloc/cb/y", Some("+7")),
                ("/t-equiv:bloc/cb/inconnu", Some("1")),
                ("/t-unite:racine/interface[nom='eth99']/mtu", Some("99999")),
                ("/t-unite:racine/interface[nom=\"eth99\"]/mtu", Some("1500")),
                ("/t-unite:racine/interface[nom='eth99']/nom", Some("eth99")),
            ] {
                assert_eq!(
                    c.essayer_inserer_rapide(chemin_echec, val_echec),
                    None,
                    "essayer_inserer_rapide devait refuser ({chemin_echec}, {val_echec:?})"
                );
                assert_eq!(c.arene.vivants, vivants_avant);
                assert_eq!(c.pile.len(), len_pile_avant);
                assert_eq!(c.chemin_actif, chemin_actif_avant);
            }
        }
        coherent(&a);
        assert!(existe(&a, "/t-equiv:bloc/ca/x"));
        assert!(!existe(&a, "/t-equiv:bloc/cb"));
        assert!(!existe(&a, "/t-unite:racine/interface[nom='eth99']"));

        // 2. Via `inserer`, une erreur sur la feuille finale ne doit ni supprimer l'ancien cas
        //    de choix `ca`, ni créer le conteneur `cb` ou l'entrée `eth99`.
        let sauvegarde = a.clone();
        {
            let mut c = a.constructeur();
            c.inserer("/t-equiv:bloc/ca/x", Some("10"))
                .expect("préchauffage sur ca");
            assert!(matches!(
                c.inserer("/t-equiv:bloc/cb/y", Some("999")),
                Err(ErreurDonnees::ValeurInvalide { .. })
            ));
            assert!(matches!(
                c.inserer("/t-unite:racine/interface[nom='eth99']/mtu", Some("99999")),
                Err(ErreurDonnees::ValeurInvalide { .. })
            ));
        }
        coherent(&a);
        assert_eq!(a, sauvegarde);
    }
}
