//! Empreintes SHA-256 par branche d'une configuration (J2, contrat WP202, corps de WP212).
//!
//! Une **empreinte de branche** est un résumé de 32 octets du contenu d'un sous-arbre : même contenu,
//! même empreinte, sur toutes les machines et après réouverture du fichier ; un seul octet de
//! contenu qui change, et l'empreinte change. M4 s'en sert pour dire **quelles branches** ont changé
//! entre deux versions (conflit fin de transaction), et le retour en arrière pour accepter un retour
//! partiel quand une écriture a eu lieu ailleurs (voir `retour`).
//!
//! Rien n'est stocké : une empreinte se calcule à la demande, en temps proportionnel à la taille de
//! la branche (le journal de J1 ne change pas). Un index d'empreintes ne sera décidé qu'après les
//! mesures de WP218.
//!
//! # Suite d'octets hachée (format `nos-branche-v1`)
//!
//! L'empreinte d'un nœud `n` est le SHA-256 (`sha2`, jamais `DefaultHasher`) de la suite d'octets :
//!
//! ```text
//! "nos-branche-v1"                      14 octets ASCII, sans terminateur
//! etiquette                              1 octet
//! longueur(nom)  nom                     u32 grand-boutiste, puis le nom qualifié « module:nom » en UTF-8
//! longueur(val)  val                     u32 grand-boutiste, puis la forme canonique de la valeur
//! nombre d'enfants                       u32 grand-boutiste
//! empreinte de chaque enfant             32 octets, dans l'ordre I5 de nos-data
//! ```
//!
//! - `etiquette` : `0x00` racine, `0x01` conteneur, `0x02` entrée de liste, `0x03` feuille,
//!   `0x04` entrée de liste de feuilles ;
//! - la racine a un nom vide ; `val` n'existe que pour les étiquettes `0x03` et `0x04` (forme
//!   canonique de `Valeur::canonique`, vide pour une feuille `empty`) ; pour les autres, `longueur(val)`
//!   vaut 0 ;
//! - les enfants sont dans l'ordre I5 de `nos-data` (clés d'abord, puis l'ordre du schéma ; entrées
//!   `ordered-by system` triées par clés, entrées `ordered-by user` dans l'ordre de l'utilisateur) :
//!   l'ordre d'écriture ne compte donc pas, sauf pour une liste `ordered-by user` ;
//! - `module` est le nom du module YANG qui **définit** le nœud (pas un préfixe) ; la forme canonique
//!   est celle de `Valeur::canonique` de `nos-data` : elle fait partie du format (la changer impose
//!   un nouveau nom `nos-branche-v2`) ; l'empreinte n'a de sens que pour une même empreinte de
//!   schéma ;
//! - la marque « valeur par défaut » n'est pas du contenu (I6 de `nos-data`) : elle n'entre pas dans
//!   la suite ; le chemin du nœud n'y entre pas non plus (deux branches identiques à deux endroits
//!   ont la même empreinte).
//!
//! Vecteurs de référence (module `ex-st` du modèle de test de WP212T, `conf` contenant
//! `interface[name='eth0']` avec `mtu` à `1500`), calculés avec cette définition :
//!
//! | Branche | Empreinte |
//! |---|---|
//! | feuille `mtu` (`1500`) | `001964c53b6513553333ba22204bc101ab5f0b8a082545ba1f081f5aa208a796` |
//! | feuille `name` (`eth0`) | `a2ef2fa3fa2c680f794b0900c3dfbd8325cc33e584b7b11b2bbba2f529d892a2` |
//! | entrée `interface[name='eth0']` | `023ee270084b53439f5b301c58ca2cc96d2d8124e67b6841f1a4d4d27d619d90` |
//! | conteneur `conf` | `56994d2bfde283190603c87603514f8c73676c2e8fe559f819bb0e1afad30fdb` |
//! | entrée de liste de feuilles (`tag` = `bonjour`, étiquette `0x04`) | `8ce8beebaa8545e574ad38f02d6c2037770101cbe68ac58828c27aa01a130424` |
//! | feuille `empty` (`ex-st:flag`, fictive, valeur vide, étiquette `0x03`) | `644b2454a32728d60fc15076260006df2c52e6c0674088da752582631b6749a1` |
//! | racine de cet arbre | `22bf58a52cafde14c67f0d738e8b5ce23bcb014d427c9952ca42e890b928b44e` |
//! | racine d'un arbre vide | `1fbdfb5cbede99bf072ecf30603967c295d7ece41f91726ac7406dd15efca09a` |
//!
//! ```no_run
//! use nos_store::empreintes::{empreinte_arbre, EmpreinteBranche};
//! # fn exemple(arbre: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_store::erreurs::ErreurStockage> {
//! use nos_data::chemin::CheminDonnees;
//! let racine = empreinte_arbre(arbre, &CheminDonnees::racine());
//! if let Some(e) = racine {
//!     let texte: String = e.to_string();
//!     let relue: EmpreinteBranche = texte.parse()?;
//!     assert_eq!(relue, e);
//! }
//! # Ok(()) }
//! ```

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_yang::contexte::ContexteYang;
use nos_yang::schema::GenreNoeud;
use sha2::{Digest, Sha256};

use crate::erreurs::ErreurStockage;
use crate::moteur::{IdEquipement, Instantane, Magasin, NumeroCommit};

/// Empreinte d'une branche : SHA-256 sur 32 octets (voir la suite d'octets, en tête du module).
///
/// `Display` donne 64 chiffres hexadécimaux **minuscules** ; `FromStr` est strict : exactement 64
/// chiffres hexadécimaux (majuscules et minuscules acceptées), sinon
/// [`ErreurStockage::FormatEmpreinteInconnu`]. L'ordre (`Ord`) est celui des octets, sans autre sens.
///
/// ```no_run
/// use nos_store::empreintes::EmpreinteBranche;
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let octets = [0u8; 32];
/// let e = EmpreinteBranche::depuis_octets(octets);
/// assert_eq!(e.octets(), &octets);
/// let texte = e.to_string();
/// assert_eq!(texte.len(), 64);
/// let relue: EmpreinteBranche = texte.parse()?;
/// assert_eq!(relue, e);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EmpreinteBranche([u8; 32]);

impl EmpreinteBranche {
    /// Construit une empreinte à partir de ses 32 octets (aucun contrôle : toute suite de 32 octets
    /// est une empreinte possible).
    ///
    /// ```
    /// use nos_store::empreintes::EmpreinteBranche;
    /// let e = EmpreinteBranche::depuis_octets([7u8; 32]);
    /// assert_eq!(e.octets()[0], 7);
    /// ```
    pub fn depuis_octets(octets: [u8; 32]) -> EmpreinteBranche {
        EmpreinteBranche(octets)
    }

    /// Les 32 octets de l'empreinte.
    ///
    /// ```
    /// use nos_store::empreintes::EmpreinteBranche;
    /// let e = EmpreinteBranche::depuis_octets([1u8; 32]);
    /// assert_eq!(e.octets().len(), 32);
    /// ```
    pub fn octets(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for EmpreinteBranche {
    /// 64 chiffres hexadécimaux minuscules, sans séparateur ni préfixe.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for octet in self.0 {
            write!(f, "{octet:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for EmpreinteBranche {
    type Err = ErreurStockage;

    /// Exactement 64 chiffres hexadécimaux (`0-9`, `a-f`, `A-F`) ; rien d'autre (ni espace, ni
    /// préfixe `0x`, ni retour à la ligne). 63 ou 65 chiffres, un `g`, un texte vide :
    /// [`ErreurStockage::FormatEmpreinteInconnu`] (`texte` = le texte reçu, `raison` en clair).
    /// Aller-retour exact avec `Display` (la casse n'est pas conservée : on relit des minuscules).
    fn from_str(texte: &str) -> Result<EmpreinteBranche, ErreurStockage> {
        let invalide = |raison: String| ErreurStockage::FormatEmpreinteInconnu {
            texte: texte.to_owned(),
            raison,
        };
        if texte.len() != 64 {
            return Err(invalide(format!(
                "longueur {} au lieu de 64 caractères",
                texte.len()
            )));
        }
        let mut octets = [0u8; 32];
        for (index, paire) in texte.as_bytes().chunks(2).enumerate() {
            let chiffre = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            match (chiffre(paire[0]), chiffre(paire[1])) {
                (Some(g), Some(d)) => octets[index] = (g << 4) | d,
                _ => {
                    return Err(invalide(format!(
                        "caractère non hexadécimal à la position {}",
                        index * 2
                    )));
                }
            }
        }
        Ok(EmpreinteBranche(octets))
    }
}

/// Empreinte de la branche de `arbre` désignée par `chemin`, ou `None` si elle n'existe pas.
///
/// Fonction **pure** : aucune lecture de disque, aucune horloge, aucun état (même arbre et même
/// chemin, même résultat, `X1`). Règles :
///
/// - le chemin vide (`CheminDonnees::racine()`) désigne la racine : l'empreinte existe toujours,
///   même pour un arbre vide ;
/// - le chemin peut être non normalisé (comme `ArbreDonnees::obtenir`) ;
/// - un chemin qui ne désigne aucun nœud de l'arbre rend `None` : nœud absent, chemin qui ne se
///   résout pas dans le schéma, liste sans prédicat (une liste entière n'est pas un nœud). Il n'y a
///   pas d'erreur : la distinction « absent » et « invalide » est faite par
///   [`Instantane::empreinte_branche`], qui connaît le schéma voulu ;
/// - la marque « valeur par défaut » est ignorée.
///
/// Coût : proportionnel au nombre de nœuds de la branche ; mémoire : une pile d'empreintes de 32
/// octets par niveau de l'arbre (jamais l'arbre copié).
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_store::empreintes::empreinte_arbre;
/// # fn exemple(arbre: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let chemin = CheminDonnees::analyser("/ex-st:conf/interface[name='eth0']/mtu")?;
/// let _empreinte = empreinte_arbre(arbre, &chemin);
/// # Ok(()) }
/// ```
pub fn empreinte_arbre(arbre: &ArbreDonnees, chemin: &CheminDonnees) -> Option<EmpreinteBranche> {
    fn ajouter_taille(hasher: &mut Sha256, octets: &[u8]) -> Option<()> {
        let taille = u32::try_from(octets.len()).ok()?;
        hasher.update(taille.to_be_bytes());
        hasher.update(octets);
        Some(())
    }

    fn empreinte_noeud(noeud: nos_data::arbre::VueNoeud<'_>) -> Option<EmpreinteBranche> {
        let etiquette = match noeud.schema().genre() {
            GenreNoeud::Conteneur { .. } => 0x01,
            GenreNoeud::Liste => 0x02,
            GenreNoeud::Feuille => 0x03,
            GenreNoeud::ListeFeuilles => 0x04,
            _ => return None,
        };
        let nom = format!("{}:{}", noeud.module(), noeud.nom());
        let valeur = if matches!(etiquette, 0x03 | 0x04) {
            noeud.valeur().map(|v| v.canonique()).unwrap_or_default()
        } else {
            String::new()
        };
        let enfants = noeud.enfants();
        let nombre = u32::try_from(enfants.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(b"nos-branche-v1");
        hasher.update([etiquette]);
        ajouter_taille(&mut hasher, nom.as_bytes())?;
        ajouter_taille(&mut hasher, valeur.as_bytes())?;
        hasher.update(nombre.to_be_bytes());
        for enfant in enfants {
            hasher.update(empreinte_noeud(enfant)?.0);
        }
        Some(EmpreinteBranche(hasher.finalize().into()))
    }

    if chemin.est_racine() {
        let racines = arbre.racines();
        let nombre = u32::try_from(racines.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(b"nos-branche-v1");
        hasher.update([0x00]);
        hasher.update(0u32.to_be_bytes());
        hasher.update(0u32.to_be_bytes());
        hasher.update(nombre.to_be_bytes());
        for racine in racines {
            hasher.update(empreinte_noeud(racine)?.0);
        }
        Some(EmpreinteBranche(hasher.finalize().into()))
    } else {
        empreinte_noeud(arbre.obtenir(chemin)?)
    }
}

/// Chemins qui diffèrent entre deux arbres `a` et `b` du même schéma, dans la branche `sous`.
///
/// Résultat : les chemins de `nos_data::diff::diff(a, b)?.chemins_touches()` (triés par l'ordre de
/// `CheminDonnees`, sans doublon) qui sont `sous` ou sous `sous`. Deux arbres égaux : liste vide.
/// `sous` = `CheminDonnees::racine()` : tous les chemins. Un changement **plus haut** que `sous`
/// (création, suppression ou déplacement d'un ancêtre de `sous`) est rendu sous la forme de `sous`
/// lui-même, et seulement si l'empreinte de `sous` diffère entre `a` et `b` (`None` d'un côté
/// seulement, ou contenus différents) ; sinon il est ignoré (la branche `sous` n'a pas changé).
///
/// Erreurs, dans cet ordre de contrôle :
///
/// 1. [`ErreurStockage::Donnees`] avec `ErreurDonnees::SchemaDifferent` si les empreintes de schéma
///    de `a` et `b` diffèrent ;
/// 2. [`ErreurStockage::CheminInvalide`] si `sous` ne se résout pas dans le schéma (sauf la racine) ;
/// 3. [`ErreurStockage::Donnees`] pour toute autre erreur de `nos-data`.
///
/// ```no_run
/// use nos_data::chemin::CheminDonnees;
/// use nos_store::empreintes::branches_differentes;
/// # fn exemple(a: &nos_data::arbre::ArbreDonnees, b: &nos_data::arbre::ArbreDonnees) -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let changees = branches_differentes(a, b, &CheminDonnees::racine())?;
/// for chemin in changees {
///     println!("{chemin} a changé");
/// }
/// # Ok(()) }
/// ```
pub fn branches_differentes(
    a: &ArbreDonnees,
    b: &ArbreDonnees,
    sous: &CheminDonnees,
) -> Result<Vec<CheminDonnees>, ErreurStockage> {
    if a.empreinte_schema() != b.empreinte_schema() {
        return Err(ErreurStockage::Donnees(
            nos_data::erreurs::ErreurDonnees::SchemaDifferent {
                attendu: a.empreinte_schema(),
                trouve: b.empreinte_schema(),
            },
        ));
    }
    let sous_normalise = if sous.est_racine() {
        CheminDonnees::racine()
    } else {
        sous.resoudre(a.schema())
            .map(|(chemin, _)| chemin)
            .map_err(|e| ErreurStockage::CheminInvalide {
                chemin: sous.clone(),
                raison: format!("le chemin ne se résout pas dans le schéma des arbres : {e}"),
            })?
    };
    let changements = nos_data::diff::diff(a, b).map_err(ErreurStockage::Donnees)?;
    let chemins_touches = changements.chemins_touches();
    let mut resultats: std::collections::BTreeSet<CheminDonnees> = chemins_touches
        .iter()
        .filter(|c| c.etapes().starts_with(sous_normalise.etapes()))
        .cloned()
        .collect();
    let parent_touche = chemins_touches.iter().any(|c| {
        sous_normalise.etapes().starts_with(c.etapes())
            && c.profondeur() < sous_normalise.profondeur()
    });
    if parent_touche && empreinte_arbre(a, &sous_normalise) != empreinte_arbre(b, &sous_normalise) {
        resultats.insert(sous_normalise);
    }
    Ok(resultats.into_iter().collect())
}

impl Instantane<'_> {
    /// Empreinte de la branche `chemin` de la config de `equipement` **telle qu'elle était à la
    /// version** `version` (même sens que `lire_version` : juste après ce commit, même s'il n'a pas
    /// touché l'équipement), sur l'état figé de cet instantané. Rend `Ok(None)` si l'équipement n'avait
    /// pas de config à cette version, ou si la branche n'existait pas.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`ErreurStockage::CommitInconnu`] si `version` n'existe pas (0 ou plus grand que le dernier
    ///    commit), **même si l'équipement est inconnu** ;
    /// 2. [`ErreurStockage::CheminInvalide`] si `chemin` ne se résout pas dans `schema` (le chemin
    ///    vide est toujours valide) ;
    /// 3. `Ok(None)` si l'équipement n'avait pas de config à cette version (aucun contrôle de schéma) ;
    /// 4. [`ErreurStockage::SchemaIncompatible`] si la config à relire a été écrite avec une
    ///    empreinte autre que celle de `schema` ;
    /// 5. [`ErreurStockage::Corrompu`], [`ErreurStockage::Donnees`], [`ErreurStockage::Moteur`].
    ///
    /// Lecture seule ; coût : celui de `lire_version`, plus la taille de la branche.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_data::chemin::CheminDonnees;
    /// # use nos_store::moteur::{IdEquipement, Instantane, NumeroCommit};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(vue: &Instantane<'_>, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let eq = IdEquipement::nouveau("pe1")?;
    /// let avant = vue.empreinte_branche(&eq, NumeroCommit(1), &CheminDonnees::racine(), &schema)?;
    /// # let _ = avant;
    /// # Ok(()) }
    /// ```
    pub fn empreinte_branche(
        &self,
        equipement: &IdEquipement,
        version: NumeroCommit,
        chemin: &CheminDonnees,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<EmpreinteBranche>, ErreurStockage> {
        let dernier = self
            .dernier_commit()?
            .ok_or(ErreurStockage::CommitInconnu { numero: version })?;
        if version.0 == 0 || version.0 > dernier.0 {
            return Err(ErreurStockage::CommitInconnu { numero: version });
        }
        valider_chemin(schema, chemin)?;
        Ok(self
            .lire_version(equipement, version, schema)?
            .as_ref()
            .and_then(|a| empreinte_arbre(a, chemin)))
    }
}

impl Magasin {
    /// Comme [`Instantane::empreinte_branche`], sur un instantané pris pour l'occasion (mêmes
    /// erreurs, même ordre de contrôle ; `Moteur` si l'instantané ne s'ouvre pas).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_data::chemin::CheminDonnees;
    /// # use nos_store::moteur::{IdEquipement, Magasin, NumeroCommit};
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(magasin: &Magasin, schema: Arc<ContexteYang>) -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let eq = IdEquipement::nouveau("pe1")?;
    /// let e = magasin.empreinte_branche(&eq, NumeroCommit(1), &CheminDonnees::racine(), &schema)?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn empreinte_branche(
        &self,
        equipement: &IdEquipement,
        version: NumeroCommit,
        chemin: &CheminDonnees,
        schema: &Arc<ContexteYang>,
    ) -> Result<Option<EmpreinteBranche>, ErreurStockage> {
        self.lecture()?
            .empreinte_branche(equipement, version, chemin, schema)
    }
}

// Les types publics de J2 sont `Send + Sync` (contrôle à la compilation).
const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<EmpreinteBranche>();
};

fn valider_chemin(
    schema: &Arc<ContexteYang>,
    chemin: &CheminDonnees,
) -> Result<(), ErreurStockage> {
    if chemin.est_racine() || chemin.resoudre(schema).is_ok() {
        return Ok(());
    }
    Err(ErreurStockage::CheminInvalide {
        chemin: chemin.clone(),
        raison: "le chemin ne se résout pas dans le schéma fourni".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empreinte_texte_fait_un_aller_retour() {
        let empreinte = EmpreinteBranche::depuis_octets([0xab; 32]);
        let texte = empreinte.to_string();
        assert_eq!(texte, "ab".repeat(32));
        assert_eq!(texte.parse::<EmpreinteBranche>().ok(), Some(empreinte));
    }

    #[test]
    fn empreinte_texte_refuse_une_longueur_invalide() {
        assert!("abc".parse::<EmpreinteBranche>().is_err());
    }
}
