//! Édition de configuration au sens de `<edit-config>` (contrat de WP102).
//!
//! Une [`Edition`] est le contenu d'un `<config>` : un arbre de [`NoeudEdition`] portant des
//! opérations (RFC 6241 §7.2) et des attributs `insert` / `key` / `value` (RFC 7950 §7.7.9, §7.8.6).
//! C'est ce que le codec XML lit et écrit, ce que `Difference::en_edition` produit, et ce que
//! [`appliquer_edition`] applique à un [`ArbreDonnees`].
//!
//! # Forme canonique d'une édition
//!
//! Les types sont des **données simples à champs publics**. Pour que le codec, la différence et
//! l'application s'accordent, une édition est dite *canonique* si :
//!
//! - **E1** le `chemin` d'un nœud est son chemin absolu normalisé ; le chemin de chaque enfant est
//!   celui de son parent prolongé d'un pas ;
//! - **E2** un nœud de liste a pour premiers enfants ses feuilles clés, dans l'ordre de `key`, chacune
//!   avec `operation: None`, `insertion: None`, `valeur: Some(..)` et le même contenu que le prédicat
//!   du chemin ; les autres enfants suivent, dans l'ordre de l'édition ;
//! - **E3** `valeur` vaut `None` pour un conteneur et pour une liste ; pour une entrée de liste de
//!   feuilles, `Some(v)` avec `v` égale à la valeur du prédicat du chemin ; pour une feuille, `Some(v)`,
//!   sauf si l'opération portée par le nœud lui-même est `delete` ou `remove` : alors `None` est
//!   permis (`None` signifie « quelle que soit sa valeur ») ;
//! - **E4** les enfants d'un nœud ont des chemins deux à deux différents.
//!
//! `Edition::ajouter` et le décodeur XML produisent des éditions canoniques ; `appliquer_edition`
//! refuse les autres (`GenreIncompatible`, `PredicatInvalide`, `ElementDuplique`).
//!
//! # Règles de `appliquer_edition`
//!
//! Voir la documentation de la fonction.

use std::collections::HashSet;
use std::sync::Arc;

use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use nos_yang::schema::{GenreNoeud, NoeudSchema};

use crate::arbre::{ArbreDonnees, Position, SousArbre, VueNoeud};
use crate::chemin::{
    CheminDonnees, Etape, PasResolu, Predicat, avec_chemin, resoudre_depuis_contexte,
    texte_predicat,
};
use crate::erreurs::ErreurDonnees;
use crate::valeur::Valeur;

/// Opération portée par un nœud (`nc:operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::fusion::GenreOperation;
///
/// assert_eq!(GenreOperation::Fusion.nom_xml(), "merge");
/// assert_eq!(GenreOperation::depuis_xml("remove"), Some(GenreOperation::Retrait));
/// assert_eq!(GenreOperation::depuis_xml("none"), None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreOperation {
    /// `merge`.
    Fusion,
    /// `replace`.
    Remplacement,
    /// `create`.
    Creation,
    /// `delete`.
    Effacement,
    /// `remove`.
    Retrait,
}

impl GenreOperation {
    /// Valeur de l'attribut XML : `merge`, `replace`, `create`, `delete`, `remove`.
    ///
    /// ```
    /// use nos_data::fusion::GenreOperation;
    ///
    /// assert_eq!(GenreOperation::Effacement.nom_xml(), "delete");
    /// ```
    pub fn nom_xml(&self) -> &'static str {
        match self {
            GenreOperation::Fusion => "merge",
            GenreOperation::Remplacement => "replace",
            GenreOperation::Creation => "create",
            GenreOperation::Effacement => "delete",
            GenreOperation::Retrait => "remove",
        }
    }

    /// Lit la valeur de l'attribut XML (sensible à la casse) ; `None` si ce n'est pas l'une des cinq
    /// opérations (`none` n'est pas une opération de nœud).
    ///
    /// ```
    /// use nos_data::fusion::GenreOperation;
    ///
    /// assert_eq!(GenreOperation::depuis_xml("create"), Some(GenreOperation::Creation));
    /// assert_eq!(GenreOperation::depuis_xml("Merge"), None);
    /// ```
    pub fn depuis_xml(texte: &str) -> Option<GenreOperation> {
        match texte {
            "merge" => Some(GenreOperation::Fusion),
            "replace" => Some(GenreOperation::Remplacement),
            "create" => Some(GenreOperation::Creation),
            "delete" => Some(GenreOperation::Effacement),
            "remove" => Some(GenreOperation::Retrait),
            _ => None,
        }
    }
}

/// Opération par défaut d'un `<edit-config>` (`default-operation`, RFC 6241 §7.2).
///
/// ```
/// use nos_data::fusion::OperationParDefaut;
///
/// assert_eq!(OperationParDefaut::Aucune.nom_xml(), "none");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum OperationParDefaut {
    /// `merge` (valeur par défaut du protocole).
    #[default]
    Fusion,
    /// `replace`.
    Remplacement,
    /// `none`.
    Aucune,
}

impl OperationParDefaut {
    /// Valeur du paramètre XML : `merge`, `replace`, `none`.
    ///
    /// ```
    /// use nos_data::fusion::OperationParDefaut;
    ///
    /// assert_eq!(OperationParDefaut::default().nom_xml(), "merge");
    /// ```
    pub fn nom_xml(&self) -> &'static str {
        match self {
            OperationParDefaut::Fusion => "merge",
            OperationParDefaut::Remplacement => "replace",
            OperationParDefaut::Aucune => "none",
        }
    }
}

/// Opération utilisée pour les suppressions envoyées à un équipement.
///
/// `Delete` (défaut) : un écart de l'équipement (nœud déjà absent) fait échouer l'envoi au lieu
/// d'être masqué. `Remove` : tolère l'absence.
///
/// ```
/// use nos_data::fusion::{GenreOperation, Suppression};
///
/// assert_eq!(Suppression::default(), Suppression::Delete);
/// assert_eq!(GenreOperation::from(Suppression::Remove), GenreOperation::Retrait);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Suppression {
    /// `delete`.
    #[default]
    Delete,
    /// `remove`.
    Remove,
}

impl From<Suppression> for GenreOperation {
    /// `Delete` donne `Effacement`, `Remove` donne `Retrait`.
    fn from(s: Suppression) -> GenreOperation {
        match s {
            Suppression::Delete => GenreOperation::Effacement,
            Suppression::Remove => GenreOperation::Retrait,
        }
    }
}

/// Attributs `yang:insert` et `yang:key` / `yang:value` d'un nœud.
///
/// `Position::Premier` s'écrit `insert="first"`, `Dernier` `insert="last"`, `Avant` `before`, `Apres`
/// `after` ; `Avant` et `Apres` portent `yang:key` (liste : `Predicat::Cles`) ou `yang:value` (liste
/// de feuilles : `Predicat::Valeur`).
///
/// ```
/// use nos_data::arbre::Position;
/// use nos_data::fusion::Insertion;
///
/// let i = Insertion { position: Position::Dernier };
/// assert_eq!(i.position, Position::Dernier);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Insertion {
    /// Où placer l'entrée.
    pub position: Position,
}

/// Un nœud d'une édition (voir la forme canonique dans la documentation du module).
///
/// ```
/// use nos_data::chemin::{CheminDonnees, Etape};
/// use nos_data::fusion::{GenreOperation, NoeudEdition};
/// use nos_data::valeur::Valeur;
///
/// let n = NoeudEdition {
///     chemin: CheminDonnees::racine().joindre(Etape::simple(Some("ex-reseau"), "reseau")),
///     valeur: None,
///     operation: Some(GenreOperation::Remplacement),
///     insertion: None,
///     enfants: Vec::new(),
/// };
/// assert!(n.enfants.is_empty());
/// let _ = Valeur::Vide;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoeudEdition {
    /// Chemin absolu normalisé du nœud (E1).
    pub chemin: CheminDonnees,
    /// Valeur d'une feuille ou d'une entrée de liste de feuilles (E3).
    pub valeur: Option<Valeur>,
    /// Opération portée par ce nœud (`nc:operation`) ; `None` : hérite de l'ancêtre le plus proche
    /// qui en porte une, sinon de l'opération par défaut.
    pub operation: Option<GenreOperation>,
    /// `yang:insert` et `yang:key` / `yang:value`, pour une entrée d'une liste ou d'une liste de
    /// feuilles `ordered-by user` seulement.
    pub insertion: Option<Insertion>,
    /// Enfants, dans l'ordre des éléments XML (il compte pour les listes `ordered-by user`).
    pub enfants: Vec<NoeudEdition>,
}

/// Édition : le contenu d'un `<config>`.
///
/// Deux éditions sont égales si leurs `racines` sont égales (le schéma n'entre pas dans la
/// comparaison).
///
/// ```no_run
/// use nos_data::fusion::Edition;
/// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
/// let e = Edition::nouvelle(ctx);
/// assert!(e.est_vide());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Edition {
    /// Schéma contre lequel l'édition a été construite.
    pub schema: Arc<ContexteYang>,
    /// Nœuds de premier niveau, dans l'ordre des éléments XML.
    pub racines: Vec<NoeudEdition>,
}

impl PartialEq for Edition {
    /// Compare les champs `racines`.
    fn eq(&self, autre: &Edition) -> bool {
        self.racines == autre.racines
    }
}

impl Eq for Edition {}

impl Edition {
    /// Édition vide.
    ///
    /// ```no_run
    /// # fn exemple(ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
    /// let e = nos_data::fusion::Edition::nouvelle(ctx);
    /// assert!(e.racines.is_empty());
    /// # }
    /// ```
    pub fn nouvelle(schema: Arc<ContexteYang>) -> Edition {
        Edition {
            schema,
            racines: Vec::new(),
        }
    }

    /// `true` s'il n'y a aucune racine.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::fusion::Edition) { assert_eq!(e.est_vide(), e.racines.is_empty()); }
    /// ```
    pub fn est_vide(&self) -> bool {
        self.racines.is_empty()
    }

    /// Empreinte du schéma de l'édition.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_data::fusion::Edition) { let _x = e.empreinte_schema(); }
    /// ```
    pub fn empreinte_schema(&self) -> EmpreinteSchema {
        self.schema.empreinte()
    }

    /// Ajoute le nœud désigné par `chemin` avec l'opération, la valeur et l'insertion données.
    ///
    /// `chemin` est résolu (`CheminDonnees::resoudre`) puis les nœuds intermédiaires manquants sont
    /// créés **sans opération** ; les nœuds ancêtres déjà présents sont réutilisés. Chaque nœud de
    /// liste créé reçoit ses feuilles clés en premiers enfants (E2). Le nouveau nœud est ajouté
    /// **en dernier** parmi les enfants de son parent (après les clés). Si le nœud est une entrée de
    /// liste, ses clés sont créées aussi (le nœud est alors canonique sans autre appel).
    ///
    /// Erreurs : résolution du chemin ; `ElementDuplique` si un nœud existe déjà à ce chemin ;
    /// `ValeurInvalide` (valeur non conforme au type) ; `GenreIncompatible` (valeur sur un
    /// conteneur ou une liste ; `valeur: None` sur une feuille avec une opération autre que
    /// `Effacement` / `Retrait` ; valeur différente du prédicat pour une entrée de liste de
    /// feuilles) ; `AttributInconnu { attribut: "insert" }` si le nœud n'est pas une entrée d'une
    /// liste ou liste de feuilles `ordered-by user` ; `AttributInvalide` pour une position dont le
    /// prédicat ne convient pas. Atomique.
    ///
    /// ```no_run
    /// # fn exemple(e: &mut nos_data::fusion::Edition) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    /// use nos_data::chemin::CheminDonnees;
    /// use nos_data::fusion::GenreOperation;
    /// use nos_data::valeur::Valeur;
    /// let c = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// e.ajouter(&c, Some(GenreOperation::Remplacement), Some(Valeur::Uint16(1500)), None)?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter(
        &mut self,
        chemin: &CheminDonnees,
        operation: Option<GenreOperation>,
        valeur: Option<Valeur>,
        insertion: Option<Insertion>,
    ) -> Result<(), ErreurDonnees> {
        let pas = resoudre_depuis_contexte(chemin.etapes(), &self.schema)?;
        let Some(dernier) = pas.last() else {
            return Err(ErreurDonnees::GenreIncompatible {
                chemin: CheminDonnees::racine(),
                raison: "la racine n'est pas un nœud".to_owned(),
            });
        };
        let chemin_normalise =
            CheminDonnees::depuis_etapes(pas.iter().map(|p| p.etape.clone()).collect());
        let noeud = dernier.noeud;

        match noeud.genre() {
            GenreNoeud::Conteneur { .. } | GenreNoeud::Liste => {
                if valeur.is_some() {
                    return Err(ErreurDonnees::GenreIncompatible {
                        chemin: chemin_normalise,
                        raison: "un conteneur ou une liste ne porte pas de valeur".to_owned(),
                    });
                }
            }
            GenreNoeud::Feuille => match &valeur {
                None => {
                    if !matches!(
                        operation,
                        Some(GenreOperation::Effacement | GenreOperation::Retrait)
                    ) {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: chemin_normalise,
                            raison: "valeur obligatoire pour une feuille".to_owned(),
                        });
                    }
                }
                Some(v) => {
                    v.conforme_a(noeud)
                        .map_err(|e| avec_chemin(e, chemin_normalise.clone()))?;
                    verifier_instance(&self.schema, v, &chemin_normalise)?;
                }
            },
            GenreNoeud::ListeFeuilles => match &valeur {
                None => {
                    return Err(ErreurDonnees::GenreIncompatible {
                        chemin: chemin_normalise,
                        raison: "valeur obligatoire pour une entrée de liste de feuilles"
                            .to_owned(),
                    });
                }
                Some(v) => {
                    v.conforme_a(noeud)
                        .map_err(|e| avec_chemin(e, chemin_normalise.clone()))?;
                    verifier_instance(&self.schema, v, &chemin_normalise)?;
                    if dernier.cles.first() != Some(v) {
                        return Err(ErreurDonnees::GenreIncompatible {
                            chemin: chemin_normalise,
                            raison: "la valeur diffère du prédicat de l'entrée".to_owned(),
                        });
                    }
                }
            },
            _ => {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: chemin_normalise,
                    raison: "genre de nœud non supporté".to_owned(),
                });
            }
        }

        if let Some(ins) = &insertion {
            if !matches!(noeud.genre(), GenreNoeud::Liste | GenreNoeud::ListeFeuilles)
                || !noeud.ordonne_par_utilisateur()
            {
                return Err(ErreurDonnees::AttributInconnu {
                    chemin: chemin_normalise,
                    attribut: "insert".to_owned(),
                });
            }
            valider_position(noeud, &ins.position, &chemin_normalise, &dernier.cles)?;
        }

        if trouver_noeud_edition(&self.racines, &chemin_normalise).is_some() {
            return Err(ErreurDonnees::ElementDuplique {
                chemin: chemin_normalise,
            });
        }

        inserer_dans_racines(&mut self.racines, &pas, operation, valeur, insertion);
        Ok(())
    }
}

/// Cherche récursivement un nœud de même chemin dans un sous-arbre d'édition.
fn trouver_noeud_edition<'a>(
    noeuds: &'a [NoeudEdition],
    chemin: &CheminDonnees,
) -> Option<&'a NoeudEdition> {
    for n in noeuds {
        if n.chemin == *chemin {
            return Some(n);
        }
        if chemin.etapes().starts_with(n.chemin.etapes())
            && let Some(trouve) = trouver_noeud_edition(&n.enfants, chemin)
        {
            return Some(trouve);
        }
    }
    None
}

/// Insère les pas manquants dans les racines de l'édition.
fn inserer_dans_racines(
    racines: &mut Vec<NoeudEdition>,
    pas: &[PasResolu<'_>],
    operation: Option<GenreOperation>,
    valeur: Option<Valeur>,
    insertion: Option<Insertion>,
) {
    let mut liste_courante = racines;
    let mut etapes_accumulees = Vec::with_capacity(pas.len());

    for (i, p) in pas.iter().enumerate() {
        etapes_accumulees.push(p.etape.clone());
        let chemin_actuel = CheminDonnees::depuis_etapes(etapes_accumulees.clone());
        let est_dernier = i + 1 == pas.len();

        let pos = liste_courante
            .iter()
            .position(|n| n.chemin == chemin_actuel);
        match pos {
            Some(idx) => {
                liste_courante = &mut liste_courante[idx].enfants;
            }
            None => {
                let op = if est_dernier { operation } else { None };
                let val = if est_dernier { valeur.clone() } else { None };
                let ins = if est_dernier { insertion.clone() } else { None };

                let mut enfants = Vec::new();
                if p.noeud.genre() == GenreNoeud::Liste {
                    for (cle_noeud, cle_valeur) in p.noeud.cles().into_iter().zip(&p.cles) {
                        let ch_cle = chemin_actuel
                            .joindre(Etape::simple(Some(cle_noeud.module()), cle_noeud.nom()));
                        enfants.push(NoeudEdition {
                            chemin: ch_cle,
                            valeur: Some(cle_valeur.clone()),
                            operation: None,
                            insertion: None,
                            enfants: Vec::new(),
                        });
                    }
                }

                let nouveau = NoeudEdition {
                    chemin: chemin_actuel,
                    valeur: val,
                    operation: op,
                    insertion: ins,
                    enfants,
                };
                liste_courante.push(nouveau);
                let dernier_idx = liste_courante.len() - 1;
                liste_courante = &mut liste_courante[dernier_idx].enfants;
            }
        }
    }
}

/// Valide une position pour l'attribut `insert` et extrait ses clés de référence.
fn cles_de_predicat(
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

/// Valide une position d'insertion pour une entrée de liste ou de liste de feuilles.
fn valider_position(
    noeud: NoeudSchema<'_>,
    position: &Position,
    chemin: &CheminDonnees,
    cles_actuelles: &[Valeur],
) -> Result<(), ErreurDonnees> {
    match position {
        Position::Premier | Position::Dernier => Ok(()),
        Position::Avant(p) | Position::Apres(p) => {
            let cles_ref = cles_de_predicat(noeud, p, chemin)?;
            if cles_ref == cles_actuelles {
                let attr = if noeud.genre() == GenreNoeud::Liste {
                    "key"
                } else {
                    "value"
                };
                return Err(ErreurDonnees::AttributInvalide {
                    chemin: chemin.clone(),
                    attribut: attr.to_owned(),
                    valeur: texte_predicat(p),
                });
            }
            Ok(())
        }
    }
}

/// Vérifie qu'une valeur `instance-identifier` est sous sa forme normalisée.
fn verifier_instance(
    schema: &ContexteYang,
    valeur: &Valeur,
    chemin_feuille: &CheminDonnees,
) -> Result<(), ErreurDonnees> {
    if let Valeur::InstanceIdentifier(c) = valeur {
        let (normalise, _) = c
            .resoudre(schema)
            .map_err(|e| ErreurDonnees::ValeurInvalide {
                chemin: chemin_feuille.clone(),
                valeur: valeur.canonique(),
                raison: format!("instance-identifier invalide : {e}"),
                etiquette_app: None,
            })?;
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

enum OperationInverse {
    Supprimer(CheminDonnees),
    RestaurerFeuille {
        chemin: CheminDonnees,
        valeur: Valeur,
        etait_defaut: bool,
    },
    RestaurerSousArbre {
        chemin: CheminDonnees,
        sous_arbre: SousArbre,
        position: Option<Position>,
    },
    Placer {
        chemin: CheminDonnees,
        position: Position,
    },
}

impl OperationInverse {
    fn annuler(self, arbre: &mut ArbreDonnees) {
        match self {
            OperationInverse::Supprimer(ch) => {
                let _ = arbre.supprimer(&ch);
            }
            OperationInverse::RestaurerFeuille {
                chemin,
                valeur,
                etait_defaut,
            } => {
                if etait_defaut {
                    let _ = arbre.definir_defaut(&chemin, valeur);
                } else {
                    let _ = arbre.definir_feuille(&chemin, valeur);
                }
            }
            OperationInverse::RestaurerSousArbre {
                chemin,
                sous_arbre,
                position,
            } => {
                let _ = arbre.greffer(&chemin, sous_arbre);
                if let Some(pos) = position {
                    let _ = arbre.placer(&chemin, pos);
                }
            }
            OperationInverse::Placer { chemin, position } => {
                let _ = arbre.placer(&chemin, position);
            }
        }
    }
}

fn premier_inexistant(arbre: &ArbreDonnees, chemin: &CheminDonnees) -> CheminDonnees {
    let etapes = chemin.etapes();
    for i in 1..=etapes.len() {
        let sous_chemin = CheminDonnees::depuis_etapes(etapes[..i].to_vec());
        if arbre.obtenir(&sous_chemin).is_none() {
            return sous_chemin;
        }
    }
    chemin.clone()
}

fn position_actuelle(arbre: &ArbreDonnees, chemin: &CheminDonnees) -> Option<Position> {
    let vue = arbre.obtenir(chemin)?;
    if !vue.schema().ordonne_par_utilisateur() {
        return None;
    }
    let parent_ch = chemin.parent();
    let enfants = match parent_ch {
        Some(ref p) => arbre.obtenir(p)?.enfants(),
        None => arbre.racines(),
    };
    let schema_cible = vue.schema();
    let meme_schema: Vec<_> = enfants
        .into_iter()
        .filter(|e| e.schema() == schema_cible)
        .collect();
    let idx = meme_schema.iter().position(|e| e.chemin() == *chemin)?;
    if idx + 1 < meme_schema.len() {
        Some(Position::Avant(
            meme_schema[idx + 1].etape().predicat.clone(),
        ))
    } else {
        Some(Position::Dernier)
    }
}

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

fn autres_cas_a_sauver(
    arbre: &ArbreDonnees,
    inexistant: &CheminDonnees,
) -> Vec<(CheminDonnees, SousArbre, Option<Position>)> {
    let Ok((_, noeud_schema)) = inexistant.resoudre(arbre.schema()) else {
        return Vec::new();
    };
    let autres = noeuds_des_autres_cas(noeud_schema);
    if autres.is_empty() {
        return Vec::new();
    }
    let mut sauves = Vec::new();
    let parent_ch = inexistant.parent();
    let enfants = match parent_ch {
        Some(ref p) => match arbre.obtenir(p) {
            Some(vue) => vue.enfants(),
            None => return Vec::new(),
        },
        None => arbre.racines(),
    };
    for enfant in enfants {
        if autres.contains(&enfant.schema()) {
            let child_ch = enfant.chemin();
            if let Some(sa) = arbre.sous_arbre(&child_ch) {
                let pos = position_actuelle(arbre, &child_ch);
                sauves.push((child_ch, sa, pos));
            }
        }
    }
    sauves
}

struct ArbreJournalise<'a> {
    arbre: &'a mut ArbreDonnees,
    journal: Vec<OperationInverse>,
}

impl<'a> ArbreJournalise<'a> {
    fn nouveau(arbre: &'a mut ArbreDonnees) -> Self {
        ArbreJournalise {
            arbre,
            journal: Vec::new(),
        }
    }

    fn obtenir(&self, chemin: &CheminDonnees) -> Option<VueNoeud<'_>> {
        self.arbre.obtenir(chemin)
    }

    fn definir_feuille(
        &mut self,
        chemin: &CheminDonnees,
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        if let Some(vue) = self.arbre.obtenir(chemin) {
            let ancienne_valeur = vue.valeur().cloned();
            let etait_defaut = vue.est_defaut();
            self.arbre.definir_feuille(chemin, valeur)?;
            if let Some(val) = ancienne_valeur {
                self.journal.push(OperationInverse::RestaurerFeuille {
                    chemin: chemin.clone(),
                    valeur: val,
                    etait_defaut,
                });
            }
        } else {
            let inexistant = premier_inexistant(self.arbre, chemin);
            let sauves = autres_cas_a_sauver(self.arbre, &inexistant);
            self.arbre.definir_feuille(chemin, valeur)?;
            for (ch, sa, pos) in sauves {
                self.journal.push(OperationInverse::RestaurerSousArbre {
                    chemin: ch,
                    sous_arbre: sa,
                    position: pos,
                });
            }
            self.journal.push(OperationInverse::Supprimer(inexistant));
        }
        Ok(())
    }

    fn creer(&mut self, chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        if self.arbre.obtenir(chemin).is_some() {
            return self.arbre.creer(chemin);
        }
        let inexistant = premier_inexistant(self.arbre, chemin);
        let sauves = autres_cas_a_sauver(self.arbre, &inexistant);
        let ok = self.arbre.creer(chemin)?;
        if ok {
            for (ch, sa, pos) in sauves {
                self.journal.push(OperationInverse::RestaurerSousArbre {
                    chemin: ch,
                    sous_arbre: sa,
                    position: pos,
                });
            }
            self.journal.push(OperationInverse::Supprimer(inexistant));
        }
        Ok(ok)
    }

    fn supprimer(&mut self, chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        if let Some(sa) = self.arbre.sous_arbre(chemin) {
            let pos = position_actuelle(self.arbre, chemin);
            let ok = self.arbre.supprimer(chemin)?;
            if ok {
                self.journal.push(OperationInverse::RestaurerSousArbre {
                    chemin: chemin.clone(),
                    sous_arbre: sa,
                    position: pos,
                });
            }
            Ok(ok)
        } else {
            self.arbre.supprimer(chemin)
        }
    }

    fn placer(&mut self, chemin: &CheminDonnees, pos: Position) -> Result<(), ErreurDonnees> {
        if self.arbre.obtenir(chemin).is_some() {
            let anc_pos = position_actuelle(self.arbre, chemin);
            self.arbre.placer(chemin, pos)?;
            if let Some(p) = anc_pos {
                self.journal.push(OperationInverse::Placer {
                    chemin: chemin.clone(),
                    position: p,
                });
            }
        } else {
            let inexistant = premier_inexistant(self.arbre, chemin);
            let sauves = autres_cas_a_sauver(self.arbre, &inexistant);
            self.arbre.placer(chemin, pos)?;
            for (ch, sa, pos) in sauves {
                self.journal.push(OperationInverse::RestaurerSousArbre {
                    chemin: ch,
                    sous_arbre: sa,
                    position: pos,
                });
            }
            self.journal.push(OperationInverse::Supprimer(inexistant));
        }
        Ok(())
    }

    fn abandonner(self) {
        for op in self.journal.into_iter().rev() {
            op.annuler(self.arbre);
        }
    }

    fn valider(self) {}
}

/// Applique récursivement un nœud de l'édition à l'arbre.
fn appliquer_noeud_edition(
    arbre: &mut ArbreJournalise<'_>,
    schema: &Arc<ContexteYang>,
    noeud: &NoeudEdition,
    op_parent: Option<GenreOperation>,
    defaut: OperationParDefaut,
) -> Result<(), ErreurDonnees> {
    let (norm, noeud_schema) = noeud.chemin.resoudre(schema)?;
    if norm != noeud.chemin {
        return Err(ErreurDonnees::CheminInconnu {
            chemin: noeud.chemin.clone(),
        });
    }

    let mut vus = HashSet::new();
    for enfant in &noeud.enfants {
        if !vus.insert(&enfant.chemin) {
            return Err(ErreurDonnees::ElementDuplique {
                chemin: enfant.chemin.clone(),
            });
        }
        if enfant.chemin.parent().as_ref() != Some(&noeud.chemin) {
            return Err(ErreurDonnees::GenreIncompatible {
                chemin: enfant.chemin.clone(),
                raison: "le chemin de l'enfant ne prolonge pas celui du parent".to_owned(),
            });
        }
    }

    if noeud_schema.genre() == GenreNoeud::Liste {
        let cles = noeud_schema.cles();
        if noeud.enfants.len() < cles.len() {
            return Err(ErreurDonnees::ClesManquantes {
                chemin: noeud.chemin.clone(),
                cles: cles.iter().map(|k| k.nom().to_owned()).collect(),
            });
        }
        for (i, cle) in cles.iter().enumerate() {
            let enfant = &noeud.enfants[i];
            let attendu = noeud
                .chemin
                .joindre(Etape::simple(Some(cle.module()), cle.nom()));
            if enfant.chemin != attendu {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: enfant.chemin.clone(),
                    raison: "chemin de clé invalide".to_owned(),
                });
            }
            if enfant.operation.is_some() || enfant.insertion.is_some() {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: enfant.chemin.clone(),
                    raison: "une clé ne peut porter ni opération ni insertion".to_owned(),
                });
            }
            let Some(ref val) = enfant.valeur else {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: enfant.chemin.clone(),
                    raison: "valeur de clé obligatoire".to_owned(),
                });
            };
            let derniere =
                noeud
                    .chemin
                    .derniere_etape()
                    .ok_or_else(|| ErreurDonnees::GenreIncompatible {
                        chemin: noeud.chemin.clone(),
                        raison: "entrée sans étape".to_owned(),
                    })?;
            match &derniere.predicat {
                Predicat::Cles(couples) => {
                    let val_predicat = couples.iter().find(|(k, _)| k == cle.nom()).map(|(_, v)| v);
                    if val_predicat != Some(&val.canonique()) {
                        return Err(ErreurDonnees::PredicatInvalide {
                            chemin: enfant.chemin.clone(),
                            raison: "la valeur de clé diffère du prédicat".to_owned(),
                        });
                    }
                }
                _ => {
                    return Err(ErreurDonnees::PredicatInvalide {
                        chemin: noeud.chemin.clone(),
                        raison: "prédicat de liste invalide".to_owned(),
                    });
                }
            }
        }
    }

    match noeud_schema.genre() {
        GenreNoeud::Conteneur { .. } | GenreNoeud::Liste => {
            if noeud.valeur.is_some() {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: noeud.chemin.clone(),
                    raison: "valeur interdite sur conteneur ou liste".to_owned(),
                });
            }
        }
        GenreNoeud::Feuille => match &noeud.valeur {
            None => {
                let effacement_direct = matches!(
                    noeud.operation,
                    Some(GenreOperation::Effacement | GenreOperation::Retrait)
                );
                if !effacement_direct {
                    return Err(ErreurDonnees::GenreIncompatible {
                        chemin: noeud.chemin.clone(),
                        raison: "valeur obligatoire pour une feuille".to_owned(),
                    });
                }
            }
            Some(v) => {
                v.conforme_a(noeud_schema)
                    .map_err(|e| avec_chemin(e, noeud.chemin.clone()))?;
                verifier_instance(schema, v, &noeud.chemin)?;
            }
        },
        GenreNoeud::ListeFeuilles => {
            let Some(ref v) = noeud.valeur else {
                return Err(ErreurDonnees::GenreIncompatible {
                    chemin: noeud.chemin.clone(),
                    raison: "valeur obligatoire pour une entrée de liste de feuilles".to_owned(),
                });
            };
            v.conforme_a(noeud_schema)
                .map_err(|e| avec_chemin(e, noeud.chemin.clone()))?;
            verifier_instance(schema, v, &noeud.chemin)?;
            let derniere =
                noeud
                    .chemin
                    .derniere_etape()
                    .ok_or_else(|| ErreurDonnees::GenreIncompatible {
                        chemin: noeud.chemin.clone(),
                        raison: "entrée sans étape".to_owned(),
                    })?;
            match &derniere.predicat {
                Predicat::Valeur(s) => {
                    if *s != v.canonique() {
                        return Err(ErreurDonnees::PredicatInvalide {
                            chemin: noeud.chemin.clone(),
                            raison: "la valeur diffère du prédicat".to_owned(),
                        });
                    }
                }
                _ => {
                    return Err(ErreurDonnees::PredicatInvalide {
                        chemin: noeud.chemin.clone(),
                        raison: "prédicat de liste de feuilles invalide".to_owned(),
                    });
                }
            }
        }
        _ => {}
    }

    if let Some(ref ins) = noeud.insertion {
        if !matches!(
            noeud_schema.genre(),
            GenreNoeud::Liste | GenreNoeud::ListeFeuilles
        ) || !noeud_schema.ordonne_par_utilisateur()
        {
            return Err(ErreurDonnees::AttributInconnu {
                chemin: noeud.chemin.clone(),
                attribut: "insert".to_owned(),
            });
        }
        let pas_res = resoudre_depuis_contexte(noeud.chemin.etapes(), schema)?;
        let cles_actuelles = pas_res.last().map(|p| p.cles.as_slice()).unwrap_or(&[]);
        valider_position(noeud_schema, &ins.position, &noeud.chemin, cles_actuelles)?;
    }

    let op_effective = match noeud.operation {
        Some(op) => Some(op),
        None => match op_parent {
            Some(op) => Some(op),
            None => match defaut {
                OperationParDefaut::Fusion => Some(GenreOperation::Fusion),
                OperationParDefaut::Remplacement => Some(GenreOperation::Remplacement),
                OperationParDefaut::Aucune => None,
            },
        },
    };

    let existant = arbre.obtenir(&noeud.chemin);
    let est_present = match existant {
        Some(vue) => {
            if vue.est_defaut() {
                false
            } else if matches!(
                noeud_schema.genre(),
                GenreNoeud::Conteneur { presence: false }
            ) {
                !vue.enfants().is_empty()
            } else {
                true
            }
        }
        None => false,
    };

    match op_effective {
        None => {
            if !est_present {
                return Err(ErreurDonnees::DonneesManquantes {
                    chemin: noeud.chemin.clone(),
                });
            }
            let nb_cles = if noeud_schema.genre() == GenreNoeud::Liste {
                noeud_schema.cles().len()
            } else {
                0
            };
            for enfant in &noeud.enfants[nb_cles..] {
                appliquer_noeud_edition(arbre, schema, enfant, None, defaut)?;
            }
        }
        Some(GenreOperation::Effacement) => {
            if !est_present {
                return Err(ErreurDonnees::DonneesManquantes {
                    chemin: noeud.chemin.clone(),
                });
            }
            if noeud_schema.genre() == GenreNoeud::Feuille
                && let Some(ref attendue) = noeud.valeur
            {
                let val_actuelle = existant.and_then(|v| v.valeur());
                if val_actuelle != Some(attendue) {
                    return Err(ErreurDonnees::DonneesManquantes {
                        chemin: noeud.chemin.clone(),
                    });
                }
            }
            arbre.supprimer(&noeud.chemin)?;
        }
        Some(GenreOperation::Retrait) => {
            if est_present {
                let mut supprimer = true;
                if noeud_schema.genre() == GenreNoeud::Feuille
                    && let Some(ref attendue) = noeud.valeur
                {
                    let val_actuelle = existant.and_then(|v| v.valeur());
                    if val_actuelle != Some(attendue) {
                        supprimer = false;
                    }
                }
                if supprimer {
                    arbre.supprimer(&noeud.chemin)?;
                }
            }
        }
        Some(GenreOperation::Creation) => {
            if est_present {
                return Err(ErreurDonnees::DonneesExistantes {
                    chemin: noeud.chemin.clone(),
                });
            }

            match noeud_schema.genre() {
                GenreNoeud::Feuille => {
                    let val =
                        noeud
                            .valeur
                            .clone()
                            .ok_or_else(|| ErreurDonnees::GenreIncompatible {
                                chemin: noeud.chemin.clone(),
                                raison: "valeur manquante pour feuille".to_owned(),
                            })?;
                    arbre.definir_feuille(&noeud.chemin, val)?;
                }
                GenreNoeud::Conteneur { presence: true } => {
                    arbre.creer(&noeud.chemin)?;
                }
                GenreNoeud::Conteneur { presence: false } => {}
                GenreNoeud::Liste => {
                    if noeud_schema.ordonne_par_utilisateur() {
                        let pos = noeud
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Dernier);
                        arbre.placer(&noeud.chemin, pos)?;
                    } else {
                        arbre.creer(&noeud.chemin)?;
                    }
                }
                GenreNoeud::ListeFeuilles => {
                    if noeud_schema.ordonne_par_utilisateur() {
                        let pos = noeud
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Dernier);
                        arbre.placer(&noeud.chemin, pos)?;
                    } else {
                        arbre.creer(&noeud.chemin)?;
                    }
                }
                _ => {}
            }
            let nb_cles = if noeud_schema.genre() == GenreNoeud::Liste {
                noeud_schema.cles().len()
            } else {
                0
            };
            for enfant in &noeud.enfants[nb_cles..] {
                appliquer_noeud_edition(
                    arbre,
                    schema,
                    enfant,
                    Some(GenreOperation::Creation),
                    defaut,
                )?;
            }
        }
        Some(GenreOperation::Remplacement) => {
            if !est_present {
                match noeud_schema.genre() {
                    GenreNoeud::Feuille => {
                        let val = noeud.valeur.clone().ok_or_else(|| {
                            ErreurDonnees::GenreIncompatible {
                                chemin: noeud.chemin.clone(),
                                raison: "valeur manquante pour feuille".to_owned(),
                            }
                        })?;
                        arbre.definir_feuille(&noeud.chemin, val)?;
                    }
                    GenreNoeud::Conteneur { presence: true } => {
                        arbre.creer(&noeud.chemin)?;
                    }
                    GenreNoeud::Conteneur { presence: false } => {}
                    GenreNoeud::Liste => {
                        if noeud_schema.ordonne_par_utilisateur() {
                            let pos = noeud
                                .insertion
                                .as_ref()
                                .map(|i| i.position.clone())
                                .unwrap_or(Position::Dernier);
                            arbre.placer(&noeud.chemin, pos)?;
                        } else {
                            arbre.creer(&noeud.chemin)?;
                        }
                    }
                    GenreNoeud::ListeFeuilles => {
                        if noeud_schema.ordonne_par_utilisateur() {
                            let pos = noeud
                                .insertion
                                .as_ref()
                                .map(|i| i.position.clone())
                                .unwrap_or(Position::Dernier);
                            arbre.placer(&noeud.chemin, pos)?;
                        } else {
                            arbre.creer(&noeud.chemin)?;
                        }
                    }
                    _ => {}
                }
                let nb_cles = if noeud_schema.genre() == GenreNoeud::Liste {
                    noeud_schema.cles().len()
                } else {
                    0
                };
                for enfant in &noeud.enfants[nb_cles..] {
                    appliquer_noeud_edition(
                        arbre,
                        schema,
                        enfant,
                        Some(GenreOperation::Creation),
                        defaut,
                    )?;
                }
            } else {
                match noeud_schema.genre() {
                    GenreNoeud::Feuille => {
                        let val = noeud.valeur.clone().ok_or_else(|| {
                            ErreurDonnees::GenreIncompatible {
                                chemin: noeud.chemin.clone(),
                                raison: "valeur manquante pour feuille".to_owned(),
                            }
                        })?;
                        arbre.definir_feuille(&noeud.chemin, val)?;
                    }
                    GenreNoeud::Liste => {
                        if noeud_schema.ordonne_par_utilisateur()
                            && let Some(ref ins) = noeud.insertion
                        {
                            arbre.placer(&noeud.chemin, ins.position.clone())?;
                        }
                        if let Some(vue) = arbre.obtenir(&noeud.chemin) {
                            let non_cles: Vec<CheminDonnees> = vue
                                .enfants()
                                .into_iter()
                                .filter(|e| !e.schema().est_cle())
                                .map(|e| e.chemin())
                                .collect();
                            for ch in non_cles {
                                arbre.supprimer(&ch)?;
                            }
                        }
                        let nb_cles = noeud_schema.cles().len();
                        for enfant in &noeud.enfants[nb_cles..] {
                            appliquer_noeud_edition(
                                arbre,
                                schema,
                                enfant,
                                Some(GenreOperation::Creation),
                                defaut,
                            )?;
                        }
                    }
                    GenreNoeud::Conteneur { presence } => {
                        if let Some(vue) = arbre.obtenir(&noeud.chemin) {
                            let enfants: Vec<CheminDonnees> =
                                vue.enfants().into_iter().map(|e| e.chemin()).collect();
                            for ch in enfants {
                                arbre.supprimer(&ch)?;
                            }
                        }
                        if presence {
                            arbre.creer(&noeud.chemin)?;
                        }
                        for enfant in &noeud.enfants {
                            appliquer_noeud_edition(
                                arbre,
                                schema,
                                enfant,
                                Some(GenreOperation::Creation),
                                defaut,
                            )?;
                        }
                    }
                    GenreNoeud::ListeFeuilles if noeud_schema.ordonne_par_utilisateur() => {
                        if let Some(ref ins) = noeud.insertion {
                            arbre.placer(&noeud.chemin, ins.position.clone())?;
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(GenreOperation::Fusion) => match noeud_schema.genre() {
            GenreNoeud::Feuille => {
                let val = noeud
                    .valeur
                    .clone()
                    .ok_or_else(|| ErreurDonnees::GenreIncompatible {
                        chemin: noeud.chemin.clone(),
                        raison: "valeur manquante pour feuille".to_owned(),
                    })?;
                arbre.definir_feuille(&noeud.chemin, val)?;
            }
            GenreNoeud::Conteneur { presence } => {
                if presence && !est_present {
                    arbre.creer(&noeud.chemin)?;
                }
                for enfant in &noeud.enfants {
                    appliquer_noeud_edition(
                        arbre,
                        schema,
                        enfant,
                        Some(GenreOperation::Fusion),
                        defaut,
                    )?;
                }
            }
            GenreNoeud::Liste => {
                if !est_present {
                    if noeud_schema.ordonne_par_utilisateur() {
                        let pos = noeud
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Dernier);
                        arbre.placer(&noeud.chemin, pos)?;
                    } else {
                        arbre.creer(&noeud.chemin)?;
                    }
                } else if noeud_schema.ordonne_par_utilisateur()
                    && let Some(ref ins) = noeud.insertion
                {
                    arbre.placer(&noeud.chemin, ins.position.clone())?;
                }
                let nb_cles = noeud_schema.cles().len();
                for enfant in &noeud.enfants[nb_cles..] {
                    appliquer_noeud_edition(
                        arbre,
                        schema,
                        enfant,
                        Some(GenreOperation::Fusion),
                        defaut,
                    )?;
                }
            }
            GenreNoeud::ListeFeuilles => {
                if !est_present {
                    if noeud_schema.ordonne_par_utilisateur() {
                        let pos = noeud
                            .insertion
                            .as_ref()
                            .map(|i| i.position.clone())
                            .unwrap_or(Position::Dernier);
                        arbre.placer(&noeud.chemin, pos)?;
                    } else {
                        arbre.creer(&noeud.chemin)?;
                    }
                } else if noeud_schema.ordonne_par_utilisateur()
                    && let Some(ref ins) = noeud.insertion
                {
                    arbre.placer(&noeud.chemin, ins.position.clone())?;
                }
            }
            _ => {}
        },
    }
    Ok(())
}

/// Applique une édition à `arbre` selon `<edit-config>` (RFC 6241 §7.2, RFC 7950 §7.5.8 à §7.9.5 et
/// §8.3.2, mode de base **explicite** de RFC 6243 §2.3).
///
/// # Règles
///
/// **Opération effective** d'un nœud : sa propre `operation`, sinon celle de l'ancêtre le plus
/// proche qui en porte une, sinon `defaut`. Les nœuds sont traités en profondeur, dans l'ordre de
/// l'édition (racines puis enfants) ; les entrées d'une liste `ordered-by user` sont donc traitées
/// une par une dans cet ordre. Les feuilles clés d'une entrée ne sont jamais traitées seules. Les
/// enfants d'un nœud d'opération effective `delete` ou `remove` ne sont pas examinés.
///
/// | Opération | Nœud absent | Nœud présent |
/// |---|---|---|
/// | `merge` | créé (feuille : valeur écrite) | feuille : valeur remplacée ; conteneur, entrée : enfants fusionnés |
/// | `replace` | créé | le sous-arbre est supprimé puis recréé avec le contenu de l'édition (voir ci-dessous pour les listes utilisateur et les conteneurs sans `presence`) |
/// | `create` | créé | `DonneesExistantes` |
/// | `delete` | `DonneesManquantes` | supprimé (avec son sous-arbre) |
/// | `remove` | rien | supprimé |
/// | `none` (par défaut seulement) | `DonneesManquantes` | rien n'est modifié ; on descend dans les enfants |
///
/// - **Nœud marqué `est_defaut`** : traité comme **absent** (RFC 6243 §2.3.3) : `create` réussit,
///   `delete` donne `DonneesManquantes`, `merge` / `replace` écrivent une valeur explicite (la marque
///   disparaît).
/// - **Feuille avec `valeur: Some(x)` et opération `delete` / `remove`** (comportement RFC 6241 le
///   plus strict) : la donnée visée est « la feuille avec la valeur `x` ». Si la feuille existe avec
///   une autre valeur : `delete` donne `DonneesManquantes`, `remove` ne fait rien (la feuille est
///   gardée, aucune erreur). Avec `valeur: None` ou une valeur égale : suppression normale. Une
///   entrée de liste de feuilles est toujours identifiée par sa valeur.
/// - **Conteneur sans `presence`** : existe si et seulement s'il a des enfants (I4). `create` : si le
///   conteneur a des enfants, `DonneesExistantes`, sinon créé (il n'existe alors que si l'édition lui
///   donne des enfants). `delete` : si le conteneur n'a aucun enfant, `DonneesManquantes`, sinon
///   supprimé avec son contenu. `remove` : supprimé s'il a des enfants, sinon rien. `merge` : fusion
///   des enfants. `replace` : le contenu actuel est supprimé, puis le contenu de l'édition est écrit
///   (si l'édition n'a pas d'enfants, le conteneur disparaît). Un conteneur sans `presence` qui reste
///   vide n'est jamais créé. **À vérifier au banc sur le SR OS** : beaucoup d'équipements voient ces
///   conteneurs comme toujours présents (`create` en `data-exists`, `delete` sans erreur) ; l'écart ne
///   concerne pas l'arbre de `nos-data`, qui suit I4.
/// - **Héritage vers les enfants** : sans opération propre, un enfant hérite de l'opération effective de
///   son parent, y compris `replace` (un enfant d'un `replace` agit donc comme `replace` sur un parent
///   déjà vidé, ce qui revient à créer) et `create` (un enfant d'un `create` déjà fait ne peut pas
///   exister : même résultat qu'une création).
/// - **Opération `none` par défaut** : un nœud sans opération effective explicite doit exister
///   (sinon `DonneesManquantes`) ; une feuille avec valeur n'est pas modifiée.
/// - **Choix** (RFC 7950 §7.9.5, I3) : créer ou écrire un nœud d'un cas supprime les nœuds des autres
///   cas du même choix. Aucune erreur n'est produite pour cette suppression implicite.
/// - **Listes `ordered-by user`** (RFC 7950 §7.7.9, §7.8.6) : avec `merge` / `replace`, une entrée
///   absente est créée à la position demandée, une entrée présente est déplacée si une insertion est
///   donnée, sinon elle reste en place ; avec `create` sans insertion, l'entrée est ajoutée en
///   dernier. **`replace` d'une entrée existante sans insertion : elle garde sa place** (son contenu
///   est remplacé) ; avec insertion, elle est remplacée puis déplacée. Insertion sur une liste ou liste
///   de feuilles `ordered-by system` :
///   `AttributInconnu { attribut: "insert" }`. Entrée de référence absente : `InstanceManquante`
///   (étiquettes `bad-attribute` / `missing-instance`). Prédicat de référence qui ne convient pas :
///   `AttributInvalide`. Référence à l'entrée elle-même : `AttributInvalide`.
/// - **`replace` d'une liste complète** n'existe pas dans le modèle (une édition ne désigne que des
///   entrées) ; pour remplacer toute une liste, l'appelant envoie `replace` sur le parent.
/// - Les valeurs sont vérifiées (`Valeur::conforme_a`) : `ValeurInvalide`.
///
/// # Validation de l'édition
///
/// Avant tout changement : `SchemaDifferent` si les empreintes diffèrent ; édition non canonique
/// (voir la documentation du module) : `GenreIncompatible` (valeur sur un conteneur, feuille sans
/// valeur pour `merge` / `replace` / `create`, chemin d'enfant incohérent), `PredicatInvalide` (clé
/// de l'édition différente du prédicat), `ElementDuplique` (deux enfants de même chemin) ;
/// `CheminInconnu` pour un chemin hors schéma ; `NoeudNonConfig` n'est **pas** contrôlé ici.
///
/// # Erreurs et atomicité
///
/// La première erreur rencontrée (parcours en profondeur, ordre de l'édition) est rendue, et
/// `arbre` est strictement inchangé (I11). Complexité : O(taille de l'édition × profondeur × log
/// largeur) ; aucune copie complète de l'arbre.
///
/// ```no_run
/// use nos_data::fusion::{appliquer_edition, OperationParDefaut};
/// # fn exemple(a: &mut nos_data::arbre::ArbreDonnees, e: &nos_data::fusion::Edition) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// appliquer_edition(a, e, OperationParDefaut::Fusion)?;
/// # Ok(()) }
/// ```
pub fn appliquer_edition(
    arbre: &mut ArbreDonnees,
    edition: &Edition,
    defaut: OperationParDefaut,
) -> Result<(), ErreurDonnees> {
    if arbre.empreinte_schema() != edition.empreinte_schema() {
        return Err(ErreurDonnees::SchemaDifferent {
            attendu: arbre.empreinte_schema(),
            trouve: edition.empreinte_schema(),
        });
    }
    if edition.est_vide() {
        return Ok(());
    }

    let schema = arbre.schema().clone();
    let mut journalise = ArbreJournalise::nouveau(arbre);
    let mut vus_racines = HashSet::new();

    for racine in &edition.racines {
        if !vus_racines.insert(&racine.chemin) {
            journalise.abandonner();
            return Err(ErreurDonnees::ElementDuplique {
                chemin: racine.chemin.clone(),
            });
        }
        if let Err(e) = appliquer_noeud_edition(&mut journalise, &schema, racine, None, defaut) {
            journalise.abandonner();
            return Err(e);
        }
    }

    journalise.valider();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    const YANG_TEST: &str = r#"
module t-heritage {
  yang-version 1.1; namespace "urn:test:heritage"; prefix th;
  container c1 {
    container c2 {
      container c3 {
        leaf feuille { type string; }
      }
    }
  }
  container racine {
    leaf f1 { type string; }
    leaf f2 { type uint32; }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf val { type string; }
    }
    choice test-choix {
      case cas-a {
        leaf a { type string; }
      }
      case cas-b {
        leaf b { type string; }
      }
    }
  }
}
"#;

    fn ctx_test() -> Arc<ContexteYang> {
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_TEST, FormatSource::Yang)
            .expect("yang valide")
            .compiler()
            .expect("compile");
        Arc::new(c)
    }

    #[test]
    fn heritage_trois_niveaux() {
        let c = ctx_test();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));
        let ch_f = CheminDonnees::analyser("/t-heritage:c1/c2/c3/feuille").expect("chemin");
        arbre
            .definir_texte(&ch_f, "initial")
            .expect("definir initiale");
        assert_eq!(arbre.taille(), 4);

        let mut ed = Edition::nouvelle(Arc::clone(&c));
        ed.ajouter(
            &CheminDonnees::analyser("/t-heritage:c1").expect("c1"),
            Some(GenreOperation::Remplacement),
            None,
            None,
        )
        .expect("ajouter c1");
        ed.ajouter(
            &ch_f,
            None,
            Some(Valeur::Chaine("nouveau".to_owned())),
            None,
        )
        .expect("ajouter feuille");

        appliquer_edition(&mut arbre, &ed, OperationParDefaut::Fusion).expect("appliquer");
        let vue_f = arbre.obtenir(&ch_f).expect("feuille presente");
        assert_eq!(vue_f.valeur(), Some(&Valeur::Chaine("nouveau".to_owned())));
        assert_eq!(arbre.taille(), 4);
    }

    #[test]
    fn test_genres_et_operations_xml() {
        assert_eq!(GenreOperation::Fusion.nom_xml(), "merge");
        assert_eq!(GenreOperation::Remplacement.nom_xml(), "replace");
        assert_eq!(GenreOperation::Creation.nom_xml(), "create");
        assert_eq!(GenreOperation::Effacement.nom_xml(), "delete");
        assert_eq!(GenreOperation::Retrait.nom_xml(), "remove");

        assert_eq!(
            GenreOperation::depuis_xml("merge"),
            Some(GenreOperation::Fusion)
        );
        assert_eq!(
            GenreOperation::depuis_xml("replace"),
            Some(GenreOperation::Remplacement)
        );
        assert_eq!(
            GenreOperation::depuis_xml("create"),
            Some(GenreOperation::Creation)
        );
        assert_eq!(
            GenreOperation::depuis_xml("delete"),
            Some(GenreOperation::Effacement)
        );
        assert_eq!(
            GenreOperation::depuis_xml("remove"),
            Some(GenreOperation::Retrait)
        );
        assert_eq!(GenreOperation::depuis_xml("inconnu"), None);

        assert_eq!(OperationParDefaut::Fusion.nom_xml(), "merge");
        assert_eq!(OperationParDefaut::Remplacement.nom_xml(), "replace");
        assert_eq!(OperationParDefaut::Aucune.nom_xml(), "none");
    }

    #[test]
    fn test_edition_methodes_base() {
        let c = ctx_test();
        let mut ed = Edition::nouvelle(Arc::clone(&c));
        assert!(ed.est_vide());
        assert_eq!(ed.empreinte_schema(), c.empreinte());
        assert!(ed.racines.is_empty());

        let ch = CheminDonnees::analyser("/t-heritage:racine/f1").expect("chemin");
        ed.ajouter(
            &ch,
            Some(GenreOperation::Creation),
            Some(Valeur::Chaine("v".to_owned())),
            None,
        )
        .expect("ajout");
        assert!(!ed.est_vide());
        assert_eq!(ed.racines.len(), 1);
    }

    #[test]
    fn test_edition_erreurs_validation() {
        let c = ctx_test();
        let mut ed = Edition::nouvelle(Arc::clone(&c));
        let ch_f1 = CheminDonnees::analyser("/t-heritage:racine/f1").expect("chemin");
        ed.ajouter(
            &ch_f1,
            Some(GenreOperation::Creation),
            Some(Valeur::Chaine("v".to_owned())),
            None,
        )
        .expect("ajout");

        // Element duplique
        let err = ed.ajouter(
            &ch_f1,
            Some(GenreOperation::Creation),
            Some(Valeur::Chaine("v2".to_owned())),
            None,
        );
        assert!(matches!(err, Err(ErreurDonnees::ElementDuplique { .. })));

        // Position sur feuille non liste
        let ch_f2 = CheminDonnees::analyser("/t-heritage:racine/f2").expect("chemin");
        let err_pos = ed.ajouter(
            &ch_f2,
            Some(GenreOperation::Creation),
            Some(Valeur::Uint32(1)),
            Some(Insertion {
                position: Position::Premier,
            }),
        );
        assert!(matches!(
            err_pos,
            Err(ErreurDonnees::AttributInconnu { .. })
        ));

        // Feuille creation sans valeur
        let mut ed2 = Edition::nouvelle(Arc::clone(&c));
        let err_val = ed2.ajouter(&ch_f2, Some(GenreOperation::Creation), None, None);
        assert!(matches!(
            err_val,
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));
    }

    #[test]
    fn test_appliquer_edition_erreurs_et_bords() {
        let c = ctx_test();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));

        // Schema different
        let c2 = ConstructeurContexte::nouveau().compiler().unwrap();
        let ed_autre = Edition::nouvelle(Arc::new(c2));
        assert!(matches!(
            appliquer_edition(&mut arbre, &ed_autre, OperationParDefaut::Fusion),
            Err(ErreurDonnees::SchemaDifferent { .. })
        ));

        // Delete sur noeud absent
        let ch_f1 = CheminDonnees::analyser("/t-heritage:racine/f1").unwrap();
        let mut ed_del = Edition::nouvelle(Arc::clone(&c));
        ed_del
            .ajouter(&ch_f1, Some(GenreOperation::Effacement), None, None)
            .unwrap();
        assert!(matches!(
            appliquer_edition(&mut arbre, &ed_del, OperationParDefaut::Fusion),
            Err(ErreurDonnees::DonneesManquantes { .. })
        ));

        // Create sur noeud existant
        arbre.definir_texte(&ch_f1, "existant").unwrap();
        let mut ed_create = Edition::nouvelle(Arc::clone(&c));
        ed_create
            .ajouter(
                &ch_f1,
                Some(GenreOperation::Creation),
                Some(Valeur::Chaine("nouveau".to_owned())),
                None,
            )
            .unwrap();
        assert!(matches!(
            appliquer_edition(&mut arbre, &ed_create, OperationParDefaut::Fusion),
            Err(ErreurDonnees::DonneesExistantes { .. })
        ));

        // Remove silencieux avec mauvaise valeur
        let mut ed_rem = Edition::nouvelle(Arc::clone(&c));
        ed_rem
            .ajouter(
                &ch_f1,
                Some(GenreOperation::Retrait),
                Some(Valeur::Chaine("autre".to_owned())),
                None,
            )
            .unwrap();
        assert!(appliquer_edition(&mut arbre, &ed_rem, OperationParDefaut::Fusion).is_ok());
        assert!(arbre.obtenir(&ch_f1).is_some()); // Pas supprimé

        // Operation Aucune sans operation
        let mut ed_none = Edition::nouvelle(Arc::clone(&c));
        let ch_f2 = CheminDonnees::analyser("/t-heritage:racine/f2").unwrap();
        arbre.definir_feuille(&ch_f2, Valeur::Uint32(10)).unwrap();
        ed_none
            .ajouter(&ch_f2, None, Some(Valeur::Uint32(42)), None)
            .unwrap();
        let res = appliquer_edition(&mut arbre, &ed_none, OperationParDefaut::Aucune);
        assert!(res.is_ok());
        assert_eq!(
            arbre.obtenir(&ch_f2).and_then(|v| v.valeur()),
            Some(&Valeur::Uint32(10))
        );
    }

    #[test]
    fn test_formes_non_canoniques() {
        let c = ctx_test();
        let mut ed = Edition::nouvelle(Arc::clone(&c));

        // 1. Conteneur avec valeur
        let ch_racine = CheminDonnees::analyser("/t-heritage:racine").unwrap();
        let err_cont = ed.ajouter(
            &ch_racine,
            Some(GenreOperation::Creation),
            Some(Valeur::Chaine("valeur".to_owned())),
            None,
        );
        assert!(matches!(
            err_cont,
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));

        // 2. Racine dupliquée dans edition.racines
        let ch_f1 = CheminDonnees::analyser("/t-heritage:racine/f1").unwrap();
        let mut ed_dup = Edition::nouvelle(Arc::clone(&c));
        ed_dup
            .ajouter(
                &ch_f1,
                Some(GenreOperation::Creation),
                Some(Valeur::Chaine("1".to_owned())),
                None,
            )
            .unwrap();
        let r0 = ed_dup.racines[0].clone();
        ed_dup.racines.push(r0);
        let mut a = ArbreDonnees::nouveau(Arc::clone(&c));
        let err_dup = appliquer_edition(&mut a, &ed_dup, OperationParDefaut::Fusion);
        assert!(matches!(
            err_dup,
            Err(ErreurDonnees::ElementDuplique { .. })
        ));

        // 3. Clé avec opération
        let ch_r = CheminDonnees::analyser("/t-heritage:racine/regle[seq='1']").unwrap();
        let mut ed_cle = Edition::nouvelle(Arc::clone(&c));
        ed_cle
            .ajouter(&ch_r, Some(GenreOperation::Creation), None, None)
            .unwrap();
        let noeud_liste = &mut ed_cle.racines[0].enfants[0];
        noeud_liste.enfants[0].operation = Some(GenreOperation::Effacement);
        let err_cle_op = appliquer_edition(&mut a, &ed_cle, OperationParDefaut::Fusion);
        assert!(matches!(
            err_cle_op,
            Err(ErreurDonnees::GenreIncompatible { .. })
        ));

        // 4. Clé manquante dans le nœud de liste
        let mut ed_cle_manquante = Edition::nouvelle(Arc::clone(&c));
        ed_cle_manquante
            .ajouter(&ch_r, Some(GenreOperation::Creation), None, None)
            .unwrap();
        let noeud_liste2 = &mut ed_cle_manquante.racines[0].enfants[0];
        noeud_liste2.enfants.clear();
        let err_cle_m = appliquer_edition(&mut a, &ed_cle_manquante, OperationParDefaut::Fusion);
        assert!(matches!(
            err_cle_m,
            Err(ErreurDonnees::ClesManquantes { .. })
        ));
    }

    #[test]
    fn test_atomicite_journal_annulation_echec_au_milieu() {
        let c = ctx_test();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));
        let ch_f1 = CheminDonnees::analyser("/t-heritage:racine/f1").unwrap();
        arbre.definir_texte(&ch_f1, "original").unwrap();
        let copie_avant = arbre.clone();

        // Édition avec:
        // 1. merge de racine/f1 vers "modifie"
        // 2. delete d'une règle inexistante (échoue avec DonneesManquantes)
        let mut ed = Edition::nouvelle(Arc::clone(&c));
        ed.ajouter(
            &ch_f1,
            Some(GenreOperation::Fusion),
            Some(Valeur::Chaine("modifie".to_owned())),
            None,
        )
        .unwrap();
        let ch_r = CheminDonnees::analyser("/t-heritage:racine/regle[seq='999']").unwrap();
        ed.ajouter(&ch_r, Some(GenreOperation::Effacement), None, None)
            .unwrap();

        let res = appliquer_edition(&mut arbre, &ed, OperationParDefaut::Fusion);
        assert!(matches!(res, Err(ErreurDonnees::DonneesManquantes { .. })));
        assert_eq!(arbre, copie_avant);
        assert_eq!(
            arbre.obtenir(&ch_f1).and_then(|v| v.valeur()),
            Some(&Valeur::Chaine("original".to_owned()))
        );
    }
}
