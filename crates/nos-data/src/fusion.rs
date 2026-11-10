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

use std::collections::{HashMap, HashSet};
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

// -------------------------------------------------------------------------------------------------
// Journal d'annulation (I11), partagé avec `diff::appliquer`.
//
// Chaque écriture passe par `ArbreJournalise`, qui note de quoi la défaire **avant** de la faire :
//
// - contenu : le sous-arbre réel d'un nœud supprimé ou remplacé (marques « défaut » comprises), la
//   valeur et la marque d'une feuille réécrite, le nœud le plus haut créé (à supprimer), les nœuds
//   des autres cas d'un choix qu'une création va effacer (I3) ;
// - ordre : pour chaque liste `ordered-by user` dont l'ordre peut changer (déplacement, suppression
//   d'une entrée, entrée d'un autre cas effacée), l'ordre complet des entrées est relevé **une seule
//   fois**, au premier contact. En cas d'échec, le contenu est d'abord rétabli (en ordre inverse),
//   puis chaque liste relevée est remise dans son ordre d'origine.
//
// Coût sans échec : O(profondeur × log largeur) par écriture, plus O(largeur) une fois par liste
// utilisateur touchée et une fois par parent dont un choix change de cas actif. Coût de
// l'annulation : O(taille du journal + largeur des listes relevées).
// -------------------------------------------------------------------------------------------------

/// Une écriture à défaire.
enum OperationInverse {
    /// Supprimer le nœud (le plus haut) qui a été créé.
    Supprimer(CheminDonnees),
    /// Réécrire la valeur explicite d'une feuille.
    RestaurerFeuille {
        chemin: CheminDonnees,
        valeur: Valeur,
    },
    /// Rendre au nœud sa marque « défaut » (et sa valeur) : supprimer puis `definir_defaut`.
    RestaurerDefaut {
        chemin: CheminDonnees,
        valeur: Valeur,
    },
    /// Regreffer le sous-arbre tel qu'il était (marques comprises).
    RestaurerSousArbre {
        chemin: CheminDonnees,
        sous_arbre: SousArbre,
    },
}

/// Ordre d'origine d'une liste `ordered-by user`.
struct OrdreListe {
    parent: CheminDonnees,
    module: String,
    nom: String,
    entrees: Vec<Predicat>,
}

/// Signale (en profil de test) une annulation qui n'a pas pu se faire ; l'annulation ne peut pas
/// rendre d'erreur (l'erreur rendue à l'appelant est celle qui a provoqué l'abandon).
fn verifier_annulation<T: std::fmt::Debug>(r: Result<T, ErreurDonnees>) {
    debug_assert!(r.is_ok(), "annulation impossible : {r:?}");
}

impl OperationInverse {
    fn annuler(self, arbre: &mut ArbreDonnees) {
        match self {
            OperationInverse::Supprimer(ch) => verifier_annulation(arbre.supprimer(&ch)),
            OperationInverse::RestaurerFeuille { chemin, valeur } => {
                verifier_annulation(arbre.definir_feuille(&chemin, valeur));
            }
            OperationInverse::RestaurerDefaut { chemin, valeur } => {
                verifier_annulation(arbre.supprimer(&chemin));
                verifier_annulation(arbre.definir_defaut(&chemin, valeur));
            }
            OperationInverse::RestaurerSousArbre { chemin, sous_arbre } => {
                verifier_annulation(arbre.greffer(&chemin, sous_arbre));
            }
        }
    }
}

/// Enfants du nœud `parent` (la racine de l'arbre comprise : ses enfants sont les nœuds de premier
/// niveau). Vide si `parent` n'existe pas.
pub(crate) fn enfants_de<'a>(arbre: &'a ArbreDonnees, parent: &CheminDonnees) -> Vec<VueNoeud<'a>> {
    if parent.est_racine() {
        arbre.racines()
    } else {
        arbre
            .obtenir(parent)
            .map(|v| v.enfants())
            .unwrap_or_default()
    }
}

/// Le premier préfixe de `chemin` qui n'existe pas (le nœud le plus haut qu'une écriture créera).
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

/// Les `(choix, cas)` qui contiennent `noeud`, du plus proche au plus lointain (choix imbriqués).
pub(crate) fn chaine_des_cas(noeud: NoeudSchema<'_>) -> Vec<(u32, u32)> {
    let mut chaine = Vec::new();
    let mut courant = noeud;
    while let Some(parent) = courant.parent() {
        if parent.genre() != GenreNoeud::Cas {
            break;
        }
        let Some(choix) = parent.parent() else {
            break;
        };
        chaine.push((choix.id().rang(), parent.id().rang()));
        courant = choix;
    }
    chaine
}

/// `true` si deux nœuds frères ne peuvent pas coexister : un même choix, deux cas différents.
pub(crate) fn cas_incompatibles(a: &[(u32, u32)], b: &[(u32, u32)]) -> bool {
    a.iter()
        .any(|(choix, cas)| b.iter().any(|(c2, k2)| c2 == choix && k2 != cas))
}

/// Arbre dont chaque écriture est journalisée (voir l'en-tête de section).
pub(crate) struct ArbreJournalise<'a> {
    arbre: &'a mut ArbreDonnees,
    journal: Vec<OperationInverse>,
    ordres: Vec<OrdreListe>,
    listes_relevees: HashSet<(CheminDonnees, String, String)>,
    /// Pour un parent : la chaîne de cas du dernier nœud créé sous lui dans un choix. Tant que les
    /// créations suivantes sous ce parent ont la même chaîne, aucun nœud d'un autre cas ne peut y
    /// être réapparu (il aurait fallu le créer, ce qui aurait changé la chaîne notée).
    cas_actif: HashMap<CheminDonnees, Vec<(u32, u32)>>,
}

impl<'a> ArbreJournalise<'a> {
    pub(crate) fn nouveau(arbre: &'a mut ArbreDonnees) -> Self {
        ArbreJournalise {
            arbre,
            journal: Vec::new(),
            ordres: Vec::new(),
            listes_relevees: HashSet::new(),
            cas_actif: HashMap::new(),
        }
    }

    pub(crate) fn obtenir(&self, chemin: &CheminDonnees) -> Option<VueNoeud<'_>> {
        self.arbre.obtenir(chemin)
    }

    /// Relève (une fois) l'ordre de la liste `ordered-by user` dont `vue` est une entrée.
    fn relever_liste(&mut self, chemin: &CheminDonnees) {
        let Some(vue) = self.arbre.obtenir(chemin) else {
            return;
        };
        let schema = vue.schema();
        if !matches!(
            schema.genre(),
            GenreNoeud::Liste | GenreNoeud::ListeFeuilles
        ) || !schema.ordonne_par_utilisateur()
        {
            return;
        }
        let parent = chemin.parent().unwrap_or_else(CheminDonnees::racine);
        let cle = (parent, schema.module().to_owned(), schema.nom().to_owned());
        if self.listes_relevees.contains(&cle) {
            return;
        }
        let entrees = enfants_de(self.arbre, &cle.0)
            .into_iter()
            .filter(|e| e.schema() == schema)
            .map(|e| e.etape().predicat)
            .collect();
        self.ordres.push(OrdreListe {
            parent: cle.0.clone(),
            module: cle.1.clone(),
            nom: cle.2.clone(),
            entrees,
        });
        self.listes_relevees.insert(cle);
    }

    /// Note ce qu'il faut pour défaire la marque « défaut » du nœud existant `chemin`, si elle est
    /// posée (toute écriture sur ce nœud la retire).
    fn noter_marque(&mut self, chemin: &CheminDonnees) {
        if let Some(vue) = self.arbre.obtenir(chemin)
            && vue.est_defaut()
            && let Some(valeur) = vue.valeur()
        {
            let valeur = valeur.clone();
            self.journal.push(OperationInverse::RestaurerDefaut {
                chemin: chemin.clone(),
                valeur,
            });
        }
    }

    /// Avant une écriture qui crée `chemin` (absent) : rend le nœud le plus haut qui sera créé et
    /// sauve les nœuds des autres cas qui seront effacés (I3).
    fn preparer_creation(
        &mut self,
        chemin: &CheminDonnees,
    ) -> (CheminDonnees, Vec<OperationInverse>) {
        let inexistant = premier_inexistant(self.arbre, chemin);
        let mut sauves = Vec::new();
        let Ok((_, noeud_schema)) = inexistant.resoudre(self.arbre.schema()) else {
            return (inexistant, sauves);
        };
        let chaine = chaine_des_cas(noeud_schema);
        if chaine.is_empty() {
            return (inexistant, sauves);
        }
        let parent = inexistant.parent().unwrap_or_else(CheminDonnees::racine);
        if self.cas_actif.get(&parent) == Some(&chaine) {
            return (inexistant, sauves);
        }
        let mut a_relever = Vec::new();
        for enfant in enfants_de(self.arbre, &parent) {
            if cas_incompatibles(&chaine, &chaine_des_cas(enfant.schema())) {
                let chemin_enfant = enfant.chemin();
                if let Some(sous_arbre) = self.arbre.sous_arbre(&chemin_enfant) {
                    a_relever.push(chemin_enfant.clone());
                    sauves.push(OperationInverse::RestaurerSousArbre {
                        chemin: chemin_enfant,
                        sous_arbre,
                    });
                }
            }
        }
        for c in &a_relever {
            self.relever_liste(c);
        }
        self.cas_actif.insert(parent, chaine);
        (inexistant, sauves)
    }

    /// Après une création réussie : note les nœuds sauvés puis la suppression du nœud créé (dans
    /// l'annulation, en ordre inverse : le nœud créé disparaît d'abord, puis les autres cas
    /// reviennent).
    fn noter_creation(&mut self, inexistant: CheminDonnees, sauves: Vec<OperationInverse>) {
        self.journal.extend(sauves);
        self.journal.push(OperationInverse::Supprimer(inexistant));
    }

    pub(crate) fn definir_feuille(
        &mut self,
        chemin: &CheminDonnees,
        valeur: Valeur,
    ) -> Result<(), ErreurDonnees> {
        if let Some(vue) = self.arbre.obtenir(chemin) {
            let ancienne = vue.valeur().cloned();
            let marquee = vue.est_defaut();
            self.arbre.definir_feuille(chemin, valeur)?;
            match ancienne {
                Some(valeur) if marquee => self.journal.push(OperationInverse::RestaurerDefaut {
                    chemin: chemin.clone(),
                    valeur,
                }),
                Some(valeur) => self.journal.push(OperationInverse::RestaurerFeuille {
                    chemin: chemin.clone(),
                    valeur,
                }),
                None => {}
            }
        } else {
            let (inexistant, sauves) = self.preparer_creation(chemin);
            self.arbre.definir_feuille(chemin, valeur)?;
            self.noter_creation(inexistant, sauves);
        }
        Ok(())
    }

    pub(crate) fn creer(&mut self, chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        if self.arbre.obtenir(chemin).is_some() {
            let avant = self.journal.len();
            self.noter_marque(chemin);
            let r = self.arbre.creer(chemin);
            if r.is_err() {
                self.journal.truncate(avant);
            }
            return r;
        }
        let (inexistant, sauves) = self.preparer_creation(chemin);
        let cree = self.arbre.creer(chemin)?;
        if cree {
            self.noter_creation(inexistant, sauves);
        }
        Ok(cree)
    }

    pub(crate) fn supprimer(&mut self, chemin: &CheminDonnees) -> Result<bool, ErreurDonnees> {
        let Some(sous_arbre) = self.arbre.sous_arbre(chemin) else {
            return self.arbre.supprimer(chemin);
        };
        self.relever_liste(chemin);
        let supprime = self.arbre.supprimer(chemin)?;
        if supprime {
            self.journal.push(OperationInverse::RestaurerSousArbre {
                chemin: chemin.clone(),
                sous_arbre,
            });
        }
        Ok(supprime)
    }

    pub(crate) fn placer(
        &mut self,
        chemin: &CheminDonnees,
        position: Position,
    ) -> Result<(), ErreurDonnees> {
        if self.arbre.obtenir(chemin).is_some() {
            self.relever_liste(chemin);
            let avant = self.journal.len();
            self.noter_marque(chemin);
            let r = self.arbre.placer(chemin, position);
            if r.is_err() {
                self.journal.truncate(avant);
            }
            return r;
        }
        let (inexistant, sauves) = self.preparer_creation(chemin);
        self.arbre.placer(chemin, position)?;
        self.noter_creation(inexistant, sauves);
        Ok(())
    }

    pub(crate) fn greffer(
        &mut self,
        chemin: &CheminDonnees,
        sous_arbre: SousArbre,
    ) -> Result<(), ErreurDonnees> {
        if let Some(ancien) = self.arbre.sous_arbre(chemin) {
            self.arbre.greffer(chemin, sous_arbre)?;
            self.journal.push(OperationInverse::RestaurerSousArbre {
                chemin: chemin.clone(),
                sous_arbre: ancien,
            });
            return Ok(());
        }
        let (inexistant, sauves) = self.preparer_creation(chemin);
        self.arbre.greffer(chemin, sous_arbre)?;
        self.noter_creation(inexistant, sauves);
        Ok(())
    }

    /// Défait toutes les écritures : contenu en ordre inverse, puis ordre des listes relevées.
    pub(crate) fn abandonner(self) {
        for op in self.journal.into_iter().rev() {
            op.annuler(self.arbre);
        }
        for ordre in &self.ordres {
            restaurer_ordre(self.arbre, ordre);
        }
    }

    pub(crate) fn valider(self) {}
}

/// Remet les entrées d'une liste `ordered-by user` dans l'ordre relevé. Sans effet si l'ordre est
/// déjà le bon ; sinon chaque entrée est placée, de la dernière à la première, juste avant celle
/// qui la suit (O(largeur)).
fn restaurer_ordre(arbre: &mut ArbreDonnees, ordre: &OrdreListe) {
    let actuelles: Vec<Predicat> = enfants_de(arbre, &ordre.parent)
        .into_iter()
        .filter(|e| e.nom() == ordre.nom && e.module() == ordre.module)
        .map(|e| e.etape().predicat)
        .collect();
    if actuelles == ordre.entrees {
        return;
    }
    let presentes: HashSet<&Predicat> = actuelles.iter().collect();
    let mut suivante: Option<&Predicat> = None;
    for p in ordre.entrees.iter().rev() {
        if !presentes.contains(p) {
            continue;
        }
        let chemin = ordre.parent.joindre(Etape::nouvelle(
            Some(ordre.module.as_str()),
            &ordre.nom,
            p.clone(),
        ));
        let position = match suivante {
            Some(s) => Position::Avant(s.clone()),
            None => Position::Dernier,
        };
        verifier_annulation(arbre.placer(&chemin, position));
        suivante = Some(p);
    }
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
        // exigence: BRIEF-TEST-3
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
        // exigence: BRIEF-TEST-3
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
        // exigence: BRIEF-TEST-3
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
        // exigence: BRIEF-TEST-3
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
        // exigence: BRIEF-TEST-3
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
        // exigence: BRIEF-TEST-3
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
        // exigence: BRIEF-TEST-3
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

    // ---------------------------------------------------------------------------------------------
    // Tests ajoutés à la deuxième relecture : marques « défaut » et ordre rendus après un échec,
    // durée du journal sur une grande liste.
    // ---------------------------------------------------------------------------------------------

    const T_DEFAUTS: &str = r#"
module t-defauts {
  yang-version 1.1; namespace "urn:test:defauts"; prefix tdf;
  container racine {
    leaf mtu { type uint16; default 1500; }
    leaf-list vu { type uint16; ordered-by user; default 1; default 2; }
    leaf-list vs { type uint16; default 7; }
    list regle { key seq; ordered-by user; leaf seq { type uint32; } leaf val { type string; } }
  }
}
"#;

    fn ctx_defauts() -> Arc<ContexteYang> {
        let c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(T_DEFAUTS, FormatSource::Yang)
            .expect("yang valide")
            .compiler()
            .expect("compile");
        Arc::new(c)
    }

    fn ch(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin valide")
    }

    /// Chemin et marque « défaut » de chaque nœud, dans l'ordre (l'égalité `==` ignore les marques).
    fn marques(arbre: &ArbreDonnees) -> Vec<(CheminDonnees, bool)> {
        arbre
            .parcourir()
            .map(|(c, v)| (c, v.est_defaut()))
            .collect()
    }

    /// Nœud d'édition qui échoue : `delete` d'une règle absente (`DonneesManquantes`).
    fn ajouter_echec(ed: &mut Edition) {
        ed.ajouter(
            &ch("/t-defauts:racine/regle[seq='999']"),
            Some(GenreOperation::Effacement),
            None,
            None,
        )
        .expect("ajouter l'échec");
    }

    #[test]
    fn echec_apres_merge_sur_feuille_par_defaut() {
        // exigence: RFC6243-2.3.3-MUST-2
        let c = ctx_defauts();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));
        let mtu = ch("/t-defauts:racine/mtu");
        arbre
            .definir_defaut(&mtu, Valeur::Uint16(1500))
            .expect("défaut");
        let copie = arbre.clone();

        let mut ed = Edition::nouvelle(Arc::clone(&c));
        ed.ajouter(
            &mtu,
            Some(GenreOperation::Fusion),
            Some(Valeur::Uint16(9000)),
            None,
        )
        .expect("ajouter mtu");
        ajouter_echec(&mut ed);

        let res = appliquer_edition(&mut arbre, &ed, OperationParDefaut::Fusion);
        assert!(matches!(res, Err(ErreurDonnees::DonneesManquantes { .. })));
        let vue = arbre.obtenir(&mtu).expect("mtu présent");
        assert_eq!(vue.valeur(), Some(&Valeur::Uint16(1500)));
        assert!(vue.est_defaut());
        assert_eq!(arbre, copie);
        assert_eq!(marques(&arbre), marques(&copie));
    }

    #[test]
    fn echec_apres_create_sur_entree_par_defaut() {
        // exigence: RFC6243-2.3.3-MUST-4
        // `create` d'une entrée de liste de feuilles (ordre système) marquée « défaut » : réussit
        // (le nœud marqué compte comme absent), puis l'échec doit rendre la marque.
        let c = ctx_defauts();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));
        let vs7 = ch("/t-defauts:racine/vs[.='7']");
        arbre
            .definir_defaut(&vs7, Valeur::Uint16(7))
            .expect("défaut");
        let copie = arbre.clone();

        let mut ed = Edition::nouvelle(Arc::clone(&c));
        ed.ajouter(
            &vs7,
            Some(GenreOperation::Creation),
            Some(Valeur::Uint16(7)),
            None,
        )
        .expect("ajouter vs");
        ajouter_echec(&mut ed);

        let res = appliquer_edition(&mut arbre, &ed, OperationParDefaut::Fusion);
        assert!(matches!(res, Err(ErreurDonnees::DonneesManquantes { .. })));
        assert!(arbre.obtenir(&vs7).is_some_and(|v| v.est_defaut()));
        assert_eq!(marques(&arbre), marques(&copie));
    }

    #[test]
    fn echec_apres_placer_sur_entree_par_defaut() {
        // exigence: RFC6243-2.3.3-MUST-4
        // Liste de feuilles `ordered-by user` [1, 2] marquée « défaut » ; `merge` de 2 en premier
        // (entrée marquée : traitée comme absente, donc placée), puis échec : ordre et marques rendus.
        let c = ctx_defauts();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));
        for v in [1u16, 2] {
            arbre
                .definir_defaut(
                    &ch(&format!("/t-defauts:racine/vu[.='{v}']")),
                    Valeur::Uint16(v),
                )
                .expect("défaut");
        }
        let copie = arbre.clone();

        let mut ed = Edition::nouvelle(Arc::clone(&c));
        ed.ajouter(
            &ch("/t-defauts:racine/vu[.='2']"),
            Some(GenreOperation::Fusion),
            Some(Valeur::Uint16(2)),
            Some(Insertion {
                position: Position::Premier,
            }),
        )
        .expect("ajouter vu");
        ajouter_echec(&mut ed);

        let res = appliquer_edition(&mut arbre, &ed, OperationParDefaut::Fusion);
        assert!(matches!(res, Err(ErreurDonnees::DonneesManquantes { .. })));
        assert_eq!(arbre, copie);
        assert_eq!(marques(&arbre), marques(&copie));
    }

    /// Édition sur une liste utilisateur de 10 000 entrées : 3 000 suppressions et 3 000
    /// déplacements en tête, construite directement (sans `Edition::ajouter`).
    fn edition_grande_liste(c: &Arc<ContexteYang>, avec_echec: bool) -> Edition {
        let racine = ch("/t-defauts:racine");
        let entree = |seq: u32, op: Option<GenreOperation>, ins: Option<Insertion>| {
            let chemin = ch(&format!("/t-defauts:racine/regle[seq='{seq}']"));
            NoeudEdition {
                enfants: vec![NoeudEdition {
                    chemin: chemin.joindre(Etape::simple(Some("t-defauts"), "seq")),
                    valeur: Some(Valeur::Uint32(seq)),
                    operation: None,
                    insertion: None,
                    enfants: Vec::new(),
                }],
                chemin,
                valeur: None,
                operation: op,
                insertion: ins,
            }
        };
        let mut enfants = Vec::new();
        for i in 0..3_000u32 {
            enfants.push(entree(i * 3, Some(GenreOperation::Effacement), None));
            enfants.push(entree(
                i * 3 + 1,
                None,
                Some(Insertion {
                    position: Position::Premier,
                }),
            ));
        }
        if avec_echec {
            enfants.push(entree(99_999, Some(GenreOperation::Effacement), None));
        }
        let mut ed = Edition::nouvelle(Arc::clone(c));
        ed.racines.push(NoeudEdition {
            chemin: racine,
            valeur: None,
            operation: None,
            insertion: None,
            enfants,
        });
        ed
    }

    #[test]
    fn journal_grande_liste_duree_et_annulation() {
        // exigence: BRIEF-PERF-1
        let c = ctx_defauts();
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&c));
        for i in 0..10_000u32 {
            arbre
                .placer(
                    &ch(&format!("/t-defauts:racine/regle[seq='{i}']")),
                    Position::Dernier,
                )
                .expect("placer");
        }
        let copie = arbre.clone();

        // Réussite : 6 000 opérations sur la liste.
        let ed = edition_grande_liste(&c, false);
        let mut ok = arbre.clone();
        let t0 = std::time::Instant::now();
        appliquer_edition(&mut ok, &ed, OperationParDefaut::Fusion).expect("appliquer");
        let duree = t0.elapsed();
        assert_eq!(ok.taille(), copie.taille() - 2 * 3_000);
        assert!(duree.as_secs() < 5, "appliquer_edition a pris {duree:?}");

        // Échec à la fin : l'arbre (ordre compris) est rendu tel quel.
        let ed = edition_grande_liste(&c, true);
        let t0 = std::time::Instant::now();
        let res = appliquer_edition(&mut arbre, &ed, OperationParDefaut::Fusion);
        let duree = t0.elapsed();
        assert!(matches!(res, Err(ErreurDonnees::DonneesManquantes { .. })));
        assert_eq!(arbre, copie);
        let premieres: Vec<CheminDonnees> = arbre
            .obtenir(&ch("/t-defauts:racine"))
            .map(|v| v.enfants().iter().take(3).map(|e| e.chemin()).collect())
            .unwrap_or_default();
        assert_eq!(
            premieres,
            vec![
                ch("/t-defauts:racine/regle[seq='0']"),
                ch("/t-defauts:racine/regle[seq='1']"),
                ch("/t-defauts:racine/regle[seq='2']"),
            ]
        );
        assert!(
            duree.as_secs() < 8,
            "échec et annulation ont pris {duree:?}"
        );
    }
}
