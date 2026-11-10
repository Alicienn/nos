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

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema, IdNoeudSchema};
use nos_yang::schema::{GenreNoeud, NoeudSchema};

use crate::chemin::{
    CheminDonnees, Etape, PasResolu, Predicat, avec_chemin, resoudre_depuis_contexte, resoudre_pas,
    texte_predicat,
};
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
            .noeud(self.id)
            .enfants
            .ids
            .iter()
            .filter_map(|&enfant| VueNoeud::nouvelle(self.arene, self.ctx, self.base, enfant))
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
    pile: Vec<(Id, usize)>,
    chemin: Vec<Etape>,
}

impl<'a> Iterator for ParcoursArbre<'a> {
    type Item = (CheminDonnees, VueNoeud<'a>);

    /// Nœud suivant ; chaque nœud est rendu avant ses enfants.
    fn next(&mut self) -> Option<Self::Item> {
        let arene = self.arene;
        loop {
            let (parent, rang) = *self.pile.last()?;
            match arene.fratrie(parent).ids.get(rang) {
                Some(&enfant) => {
                    if let Some(sommet) = self.pile.last_mut() {
                        sommet.1 += 1;
                    }
                    let vue = VueNoeud::nouvelle(arene, self.ctx, &[], enfant)?;
                    self.chemin.push(vue.etape());
                    self.pile.push((enfant, 0));
                    return Some((CheminDonnees::depuis_etapes(self.chemin.clone()), vue));
                }
                None => {
                    self.pile.pop();
                    if parent != AUCUN {
                        self.chemin.pop();
                    }
                }
            }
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
        self.arene.racine.ids.first().copied()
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
            .racine
            .ids
            .iter()
            .filter_map(|&id| VueNoeud::nouvelle(&self.arene, &self.schema, &[], id))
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
        ParcoursArbre {
            arene: &self.arene,
            ctx: &self.schema,
            pile: vec![(AUCUN, 0)],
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
        chemin: &CheminDonnees,
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.ecrire_feuille(&pas, valeur)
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
        chemin: &CheminDonnees,
        texte: &str,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        verifier_feuille(&pas)?;
        let noeud = pas.last().map(|p| p.noeud).ok_or_else(racine_non_noeud)?;
        let valeur =
            Valeur::depuis_lexical(noeud, texte).map_err(|e| avec_chemin(e, chemin_de(&pas)))?;
        self.arene.ecrire_feuille(&pas, valeur)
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
        arene.importer(&self.arene, *ids.last()?, AUCUN, 0, None, Selection::Tout);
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
        chemin: &CheminDonnees,
        sous_arbre: SousArbre,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        let chemin = chemin_de(&pas);
        if sous_arbre.schema.empreinte() != self.schema.empreinte() {
            return Err(ErreurDonnees::SchemaDifferent {
                attendu: self.schema.empreinte(),
                trouve: sous_arbre.schema.empreinte(),
            });
        }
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
            if sous_arbre.arene.noeud(racine).valeur.as_ref() != attendue {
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
        arene.importer_enfants(
            &self.arene,
            &self.arene.racine,
            AUCUN,
            Selection::Filtre(&filtre),
        );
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
        chemin: &CheminDonnees,
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_noeud(&self.schema, chemin)?;
        self.arene.definir_defaut_chemin(&pas, valeur)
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
            && fratries_egales(
                &self.arene,
                &self.arene.racine,
                &autre.arene,
                &autre.arene.racine,
            )
    }
}

impl Eq for ArbreDonnees {}

// ---------------------------------------------------------------------------------------------
// Représentation interne
//
// Les nœuds vivent dans une arène (`Vec<Noeud>`) adressée par index ; chaque nœud garde la liste
// ordonnée (I5) de ses enfants dans une `Fratrie`. Les enfants d'un nœud sont triés par
// `ordre` (clés d'abord, dans l'ordre de `key`, puis le rang du nœud de schéma, qui suit
// `enfants_donnees`) ; à l'intérieur d'un même nœud de schéma, les entrées d'une liste `ordered-by
// system` sont triées par valeurs de clés, celles d'une liste `ordered-by user` suivent l'ordre de
// l'utilisateur. Les entrées `ordered-by user` sont de plus indexées par une table de hachage de la
// fratrie, qui donne la recherche en temps constant.
//
// Complexités : recherche d'un enfant O(log largeur) (système) ou O(1) (utilisateur) ; insertion et
// suppression O(largeur) pour le décalage du vecteur (un `memmove` d'index) ; `taille` O(1)
// (compteur) ; `clone` et `==` O(n). Un nœud supprimé libère son emplacement, réutilisé ensuite.
// ---------------------------------------------------------------------------------------------

/// Index d'un nœud dans l'arène.
type Id = usize;

/// Parent des nœuds de premier niveau.
const AUCUN: Id = usize::MAX;

/// Les `ordre` inférieurs sont les clés d'une liste (leur valeur est le rang dans `key`).
const LIMITE_CLES: u64 = 1 << 32;

/// Clé de la table des entrées `ordered-by user` : rang du nœud de schéma et valeurs d'identification.
type CleIndex = (u32, Vec<Valeur>);

/// Table des entrées `ordered-by user` d'une fratrie (rangée dans un `Box` pour garder `Noeud` petit).
#[derive(Debug, Clone, Default)]
struct Index(HashMap<CleIndex, Id>);

/// Enfants d'un nœud (ou nœuds de premier niveau), dans l'ordre I5.
#[derive(Debug, Clone, Default)]
struct Fratrie {
    ids: Vec<Id>,
    index: Option<Box<Index>>,
}

#[derive(Debug, Clone)]
struct Noeud {
    schema: IdNoeudSchema,
    parent: Id,
    ordre: u64,
    defaut: bool,
    valeur: Option<Valeur>,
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
/// Les identifiants viennent tous du contexte de l'arbre, donc ce cas n'arrive pas ; la signature
/// infaillible de `SousArbre::vue` ne laisse pas d'autre issue.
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

fn cle_index(noeud: NoeudSchema<'_>, cles: &[Valeur]) -> Option<CleIndex> {
    noeud
        .ordonne_par_utilisateur()
        .then(|| (noeud.id().rang(), cles.to_vec()))
}

fn est_liste(noeud: NoeudSchema<'_>) -> bool {
    matches!(noeud.genre(), GenreNoeud::Liste | GenreNoeud::ListeFeuilles)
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

fn fratries_egales(a: &Arene, fa: &Fratrie, b: &Arene, fb: &Fratrie) -> bool {
    fa.ids.len() == fb.ids.len()
        && fa
            .ids
            .iter()
            .zip(&fb.ids)
            .all(|(&x, &y)| noeuds_egaux(a, x, b, y))
}

fn noeuds_egaux(a: &Arene, x: Id, b: &Arene, y: Id) -> bool {
    let (nx, ny) = (a.noeud(x), b.noeud(y));
    nx.schema == ny.schema
        && nx.valeur == ny.valeur
        && fratries_egales(a, &nx.enfants, b, &ny.enfants)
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

    /// Valeurs des clés d'une entrée de liste (ses premiers enfants), dans l'ordre de `key`.
    fn valeurs_des_cles(&self, entree: Id) -> impl Iterator<Item = &Valeur> {
        self.noeud(entree)
            .enfants
            .ids
            .iter()
            .map(|&id| self.noeud(id))
            .take_while(|enfant| enfant.ordre < LIMITE_CLES)
            .filter_map(|enfant| enfant.valeur.as_ref())
    }

    /// Bornes `[début, fin)` du groupe des enfants d'`ordre` donné dans la fratrie du parent.
    fn groupe(&self, parent: Id, ordre: u64) -> (usize, usize) {
        let ids = &self.fratrie(parent).ids;
        let debut = ids.partition_point(|&id| self.noeud(id).ordre < ordre);
        let longueur = ids[debut..].partition_point(|&id| self.noeud(id).ordre == ordre);
        (debut, debut + longueur)
    }

    /// Compare les valeurs d'identification de l'entrée `entree` à `cles`.
    fn comparer(&self, entree: Id, cles: &[Valeur], liste_de_feuilles: bool) -> Ordering {
        let noeud = self.noeud(entree);
        let ids = &noeud.enfants.ids;
        cles.iter()
            .enumerate()
            .map(|(i, cible)| {
                let propre = if liste_de_feuilles {
                    noeud.valeur.as_ref()
                } else {
                    ids.get(i).and_then(|&id| self.noeud(id).valeur.as_ref())
                };
                propre.map_or(Ordering::Less, |valeur| valeur.cmp(cible))
            })
            .find(|ordre| ordre.is_ne())
            .unwrap_or(Ordering::Equal)
    }

    /// L'enfant du parent qui correspond au nœud de schéma et aux valeurs d'identification.
    fn chercher(&self, parent: Id, noeud: NoeudSchema<'_>, cles: &[Valeur]) -> Option<Id> {
        let (debut, fin) = self.groupe(parent, ordre_de(noeud));
        let fratrie = self.fratrie(parent);
        if !est_liste(noeud) {
            return fratrie.ids[debut..fin].first().copied();
        }
        if noeud.ordonne_par_utilisateur() {
            return fratrie
                .index
                .as_ref()?
                .0
                .get(&(noeud.id().rang(), cles.to_vec()))
                .copied();
        }
        let feuilles = noeud.genre() == GenreNoeud::ListeFeuilles;
        let groupe = &fratrie.ids[debut..fin];
        let rang = groupe
            .binary_search_by(|&id| self.comparer(id, cles, feuilles))
            .ok()?;
        groupe.get(rang).copied()
    }

    /// Position, dans la fratrie du parent, de l'enfant `id` déjà trouvé par `chercher`.
    fn position(
        &self,
        parent: Id,
        noeud: NoeudSchema<'_>,
        cles: &[Valeur],
        id: Id,
    ) -> Option<usize> {
        let (debut, fin) = self.groupe(parent, ordre_de(noeud));
        let groupe = &self.fratrie(parent).ids[debut..fin];
        if est_liste(noeud) && !noeud.ordonne_par_utilisateur() {
            let feuilles = noeud.genre() == GenreNoeud::ListeFeuilles;
            let rang = groupe
                .binary_search_by(|&autre| self.comparer(autre, cles, feuilles))
                .ok()?;
            Some(debut + rang)
        } else {
            groupe
                .iter()
                .position(|&autre| autre == id)
                .map(|rang| debut + rang)
        }
    }

    /// Position d'insertion d'un nouvel enfant : triée pour une liste `ordered-by system`, en fin de
    /// groupe pour une liste `ordered-by user`.
    fn emplacement(&self, parent: Id, noeud: NoeudSchema<'_>, cles: &[Valeur]) -> usize {
        let (debut, fin) = self.groupe(parent, ordre_de(noeud));
        if est_liste(noeud) && !noeud.ordonne_par_utilisateur() {
            let feuilles = noeud.genre() == GenreNoeud::ListeFeuilles;
            let groupe = &self.fratrie(parent).ids[debut..fin];
            debut
                + groupe.partition_point(|&id| self.comparer(id, cles, feuilles) == Ordering::Less)
        } else if est_liste(noeud) {
            fin
        } else {
            debut
        }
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

    fn inserer(&mut self, parent: Id, position: usize, id: Id, cle: Option<CleIndex>) {
        let fratrie = self.fratrie_mut(parent);
        fratrie.ids.insert(position, id);
        if let Some(cle) = cle {
            fratrie
                .index
                .get_or_insert_with(Box::default)
                .0
                .insert(cle, id);
        }
    }

    /// Crée le nœud (et, pour une entrée de liste, ses feuilles clés) à `position` dans la fratrie
    /// du parent.
    fn creer_noeud(
        &mut self,
        parent: Id,
        noeud: NoeudSchema<'_>,
        cles: &[Valeur],
        valeur: Option<Valeur>,
        defaut: bool,
        position: usize,
    ) -> Id {
        let id = self.allouer(Noeud {
            schema: noeud.id(),
            parent,
            ordre: ordre_de(noeud),
            defaut,
            valeur,
            enfants: Fratrie::default(),
        });
        self.inserer(parent, position, id, cle_index(noeud, cles));
        if noeud.genre() == GenreNoeud::Liste {
            for (rang, (cle, valeur)) in noeud.cles().into_iter().zip(cles).enumerate() {
                self.creer_noeud(id, cle, &[], Some(valeur.clone()), false, rang);
            }
        }
        id
    }

    /// Libère le nœud et tout son sous-arbre (sans le détacher de son parent).
    fn liberer(&mut self, id: Id) {
        let mut pile = vec![id];
        while let Some(courant) = pile.pop() {
            let noeud = self.noeud_mut(courant);
            pile.append(&mut noeud.enfants.ids);
            noeud.enfants.index = None;
            noeud.valeur = None;
            self.libres.push(courant);
            self.vivants = self.vivants.saturating_sub(1);
        }
    }

    /// Détache le nœud placé à `position` dans la fratrie du parent, puis le libère.
    fn retirer(&mut self, parent: Id, position: usize, id: Id, cle: Option<CleIndex>) {
        let fratrie = self.fratrie_mut(parent);
        fratrie.ids.remove(position);
        if let Some(cle) = cle
            && let Some(index) = fratrie.index.as_mut()
        {
            index.0.remove(&cle);
            if index.0.is_empty() {
                fratrie.index = None;
            }
        }
        self.liberer(id);
    }

    /// Supprime toutes les instances du nœud de schéma sous le parent.
    fn supprimer_groupe(&mut self, parent: Id, noeud: NoeudSchema<'_>) {
        let (debut, fin) = self.groupe(parent, ordre_de(noeud));
        if debut == fin {
            return;
        }
        let rang = noeud.id().rang();
        let fratrie = self.fratrie_mut(parent);
        let retires: Vec<Id> = fratrie.ids.drain(debut..fin).collect();
        if let Some(index) = fratrie.index.as_mut() {
            index.0.retain(|(r, _), _| *r != rang);
            if index.0.is_empty() {
                fratrie.index = None;
            }
        }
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
        noeuds_des_autres_cas(noeud).into_iter().any(|autre| {
            let (debut, fin) = self.groupe(parent, ordre_de(autre));
            debut < fin
        })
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
                    let position = self.emplacement(parent, pas.noeud, &pas.cles);
                    self.creer_noeud(parent, pas.noeud, &pas.cles, None, false, position)
                }
            };
        }
        parent
    }

    fn ecrire_feuille(
        &mut self,
        pas: &[PasResolu<'_>],
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        verifier_feuille(pas)?;
        let (dernier, ancetres) = pas.split_last().ok_or_else(racine_non_noeud)?;
        let chemin = chemin_de(pas);
        valeur
            .conforme_a(dernier.noeud)
            .map_err(|e| avec_chemin(e, chemin.clone()))?;
        if dernier.noeud.genre() == GenreNoeud::ListeFeuilles
            && dernier.cles.first() != Some(&valeur)
        {
            return Err(ErreurDonnees::PredicatInvalide {
                chemin,
                raison: "la valeur du prédicat [.='…'] diffère de la valeur écrite".to_owned(),
            });
        }
        if let Some(rang) = rang_de_cle(dernier.noeud)
            && ancetres.last().and_then(|parent| parent.cles.get(rang)) != Some(&valeur)
        {
            return Err(ErreurDonnees::CleImmuable { chemin });
        }
        let parent = self.assurer(ancetres);
        match self.chercher(parent, dernier.noeud, &dernier.cles) {
            Some(id) => {
                let existant = self.noeud_mut(id);
                existant.defaut = false;
                if dernier.noeud.genre() == GenreNoeud::Feuille {
                    existant.valeur = Some(valeur);
                }
            }
            None => {
                self.ecarter_autres_cas(parent, dernier.noeud);
                let position = self.emplacement(parent, dernier.noeud, &dernier.cles);
                self.creer_noeud(
                    parent,
                    dernier.noeud,
                    &dernier.cles,
                    Some(valeur),
                    false,
                    position,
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
        let position = self.emplacement(parent, dernier.noeud, &dernier.cles);
        self.creer_noeud(
            parent,
            dernier.noeud,
            &dernier.cles,
            valeur,
            false,
            position,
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
                    && self.noeud(id).enfants.ids.is_empty();
            if rang + 1 != ids.len() && !ancetre_a_elaguer {
                break;
            }
            let Some(position) = self.position(parent, pas.noeud, &pas.cles, id) else {
                break;
            };
            self.retirer(parent, position, id, cle_index(pas.noeud, &pas.cles));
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
        let parent = self.assurer(ancetres);
        match self.chercher(parent, noeud, &dernier.cles) {
            Some(id) => {
                if let Some(actuelle) = self.position(parent, noeud, &dernier.cles, id) {
                    self.fratrie_mut(parent).ids.remove(actuelle);
                }
                let cible = self.cible(parent, noeud, &position, id_reference);
                self.fratrie_mut(parent).ids.insert(cible, id);
                self.noeud_mut(id).defaut = false;
            }
            None => {
                self.ecarter_autres_cas(parent, noeud);
                let cible = self.cible(parent, noeud, &position, id_reference);
                let valeur = (noeud.genre() == GenreNoeud::ListeFeuilles)
                    .then(|| dernier.cles.first().cloned())
                    .flatten();
                self.creer_noeud(parent, noeud, &dernier.cles, valeur, false, cible);
            }
        }
        Ok(())
    }

    /// Position d'insertion demandée dans la fratrie du parent.
    fn cible(
        &self,
        parent: Id,
        noeud: NoeudSchema<'_>,
        position: &Position,
        reference: Option<Id>,
    ) -> usize {
        let (debut, fin) = self.groupe(parent, ordre_de(noeud));
        let ids = &self.fratrie(parent).ids;
        let rang_reference = reference.and_then(|r| ids.iter().position(|&id| id == r));
        match position {
            Position::Premier => debut,
            Position::Dernier => fin,
            Position::Avant(_) => rang_reference.unwrap_or(fin),
            Position::Apres(_) => rang_reference.map_or(fin, |rang| rang + 1),
        }
    }

    fn definir_defaut_chemin(
        &mut self,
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
        let position = self.emplacement(parent, noeud, &dernier.cles);
        self.creer_noeud(parent, noeud, &dernier.cles, Some(valeur), true, position);
        Ok(())
    }

    /// Remplace (ou crée) le nœud désigné par `dernier` (précédé de `ancetres`) par le sous-arbre
    /// de `source` dont la racine est `racine`.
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
        let cle = cle_index(dernier.noeud, &dernier.cles);
        let position = match self.chercher(parent, dernier.noeud, &dernier.cles) {
            Some(id) => {
                let Some(position) = self.position(parent, dernier.noeud, &dernier.cles, id) else {
                    return;
                };
                self.retirer(parent, position, id, cle.clone());
                position
            }
            None => {
                self.ecarter_autres_cas(parent, dernier.noeud);
                self.emplacement(parent, dernier.noeud, &dernier.cles)
            }
        };
        self.importer(source, racine, parent, position, cle, Selection::Tout);
    }

    /// Copie dans cette arène le nœud `id` de `source` et ses descendants retenus par `selection`.
    fn importer(
        &mut self,
        source: &Arene,
        id: Id,
        parent: Id,
        position: usize,
        cle: Option<CleIndex>,
        selection: Selection<'_>,
    ) -> Id {
        let modele = source.noeud(id);
        let nouveau = self.allouer(Noeud {
            schema: modele.schema,
            parent,
            ordre: modele.ordre,
            defaut: modele.defaut,
            valeur: modele.valeur.clone(),
            enfants: Fratrie::default(),
        });
        self.inserer(parent, position, nouveau, cle);
        self.importer_enfants(source, &modele.enfants, nouveau, selection);
        nouveau
    }

    fn importer_enfants(
        &mut self,
        source: &Arene,
        fratrie: &Fratrie,
        parent: Id,
        selection: Selection<'_>,
    ) {
        let inverse: HashMap<Id, CleIndex> = fratrie
            .index
            .iter()
            .flat_map(|index| index.0.iter().map(|(cle, &id)| (id, cle.clone())))
            .collect();
        for &enfant in &fratrie.ids {
            if let Some(retenue) = decider(source, selection, enfant) {
                let position = self.fratrie(parent).ids.len();
                let cle = inverse.get(&enfant).cloned();
                self.importer(source, enfant, parent, position, cle, retenue);
            }
        }
    }
}

/// Vérification à la compilation : l'arbre et ses vues sont partageables entre fils.
const fn exige_send_sync<T: Send + Sync>() {}
const _: () = exige_send_sync::<ArbreDonnees>();
const _: () = exige_send_sync::<SousArbre>();
const _: () = exige_send_sync::<VueNoeud<'static>>();
