//! Empreintes SHA-256 par branche d'une configuration (J2, contrat WP202, corps de WP212).
//!
//! Une **empreinte de branche** est un résumé de 32 octets du contenu d'un sous-arbre : même contenu,
//! même empreinte, sur toutes les machines et après réouverture du fichier ; un seul octet de
//! contenu qui change, et l'empreinte change. M4 s'en sert pour dire **quelles branches** ont changé
//! entre deux versions (conflit fin de transaction), et le retour en arrière pour accepter un retour
//! partiel quand une écriture a eu lieu ailleurs (voir `returned`).
//!
//! Rien n'est stocké : une empreinte se calcule à la demande, en temps proportionnel à la taille de
//! la branche (le journal de J1 ne change pas). Un index d'empreintes ne sera décidé qu'après les
//! mesures de WP218.
//!
//! # Suite d'octets hachée (format `nos-branch-v1`)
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
//! - `label` : `0x00` root, `0x01` container, `0x02` entrée de list, `0x03` leaf,
//!   `0x04` entrée de list de leaves ;
//! - current root a one name empty ; `val` n'exists que purpose les étiquettes `0x03` and `0x04` (form
//!   canonical_form de `DataValue::canonical_form`, empty purpose item leaf `empty`) ; purpose les others, `length(val)`
//!   vaut 0 ;
//! - les children sont inside l'order I5 de `nos-data` (clés d'abord, puis l'order du schéma ; entrées
//!   `ordered-by system` triées by clés, entrées `ordered-by user` inside l'order de l'user) :
//!   l'order d'écriture ne count donc step, sauf purpose item list `ordered-by user` ;
//! - `module` est le name du module YANG who **définit** le nœud (step one préfixe) ; current form canonical_form
//!   est celle de `DataValue::canonical_form` de `nos-data` : elle fait part du format (current change impose
//!   one new name `nos-branch-v2`) ; l'fingerprint n'a de direction que purpose item même fingerprint de
//!   schéma ;
//! - current brand « value by défaut » n'est step du content (I6 de `nos-data`) : elle n'between step inside
//!   current sequence ; le path du nœud n'y between step non more (two branches identical_items à two endroits
//!   ont current même fingerprint).
//!
//! Vecteurs de référence (module `example-st` du modèle de test de WP212T, `conf` contenant
//! `interface[name='eth0']` with `mtu` à `1500`), calculés with cette définition :
//!
//! | Branch | Fingerprint |
//! |---|---|
//! | leaf `mtu` (`1500`) | `001964c53b6513553333ba22204bc101ab5f0b8a082545ba1f081f5aa208a796` |
//! | leaf `name` (`eth0`) | `a2ef2fa3fa2c680f794b0900c3dfbd8325cc33e584b7b11b2bbba2f529d892a2` |
//! | entrée `interface[name='eth0']` | `023ee270084b53439f5b301c58ca2cc96d2d8124e67b6841f1a4d4d27d619d90` |
//! | container `conf` | `56994d2bfde283190603c87603514f8c73676c2e8fe559f819bb0e1afad30fdb` |
//! | entrée de list de leaves (`tag` = `hello`, étiquette `0x04`) | `8ce8beebaa8545e574ad38f02d6c2037770101cbe68ac58828c27aa01a130424` |
//! | leaf `empty` (`example-st:flag`, fictitious, value empty, étiquette `0x03`) | `644b2454a32728d60fc15076260006df2c52e6c0674088da752582631b6749a1` |
//! | root de cet tree | `22bf58a52cafde14c67f0d738e8b5ce23bcb014d427c9952ca42e890b928b44e` |
//! | root d'one tree empty | `1fbdfb5cbede99bf072ecf30603967c295d7ece41f91726ac7406dd15efca09a` |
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

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;
use sha2::{Digest, Sha256};

use crate::errors::StorageError;
use crate::engine::{DeviceId, Snapshot, Store, CommitNumber};

/// Empreinte d'une branche : SHA-256 sur 32 octets (voir la suite d'octets, en tête du module).
///
/// `Display` donne 64 chiffres hexadécimaux **minuscules** ; `FromStr` est strict : exactement 64
/// chiffres hexadécimaux (majuscules et minuscules acceptées), sinon
/// [`StorageError::UnknownFingerprintFormat`]. L'ordre (`Ord`) est celui des octets, sans autre sens.
///
/// ```no_run
/// use nos_store::fingerprints::BranchFingerprint;
/// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
/// let bytes = [0u8; 32];
/// let e = BranchFingerprint::from_bytes(bytes);
/// assert_eq!(e.bytes(), &bytes);
/// let text = e.to_string();
/// assert_eq!(text.len(), 64);
/// let reread_entry: BranchFingerprint = text.parse()?;
/// assert_eq!(reread_entry, e);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BranchFingerprint([u8; 32]);

impl BranchFingerprint {
    /// Construit une empreinte à partir de ses 32 octets (aucun contrôle : toute suite de 32 octets
    /// est une empreinte possible).
    ///
    /// ```
    /// use nos_store::fingerprints::BranchFingerprint;
    /// let e = BranchFingerprint::from_bytes([7u8; 32]);
    /// assert_eq!(e.bytes()[0], 7);
    /// ```
    pub fn from_bytes(bytes: [u8; 32]) -> BranchFingerprint {
        BranchFingerprint(bytes)
    }

    /// Les 32 octets de l'empreinte.
    ///
    /// ```
    /// use nos_store::fingerprints::BranchFingerprint;
    /// let e = BranchFingerprint::from_bytes([1u8; 32]);
    /// assert_eq!(e.bytes().len(), 32);
    /// ```
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for BranchFingerprint {
    /// 64 chiffres hexadécimaux minuscules, sans séparateur ni préfixe.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for BranchFingerprint {
    type Err = StorageError;

    /// Exactement 64 chiffres hexadécimaux (`0-9`, `a-f`, `A-F`) ; rien d'autre (ni espace, ni
    /// préfixe `0x`, ni retour à la ligne). 63 ou 65 chiffres, un `g`, un texte vide :
    /// [`StorageError::UnknownFingerprintFormat`] (`text` = le texte reçu, `reason` en clair).
    /// Aller-retour exact avec `Display` (la casse n'est pas conservée : on relit des minuscules).
    fn from_str(text: &str) -> Result<BranchFingerprint, StorageError> {
        let invalid = |reason: String| StorageError::UnknownFingerprintFormat {
            text: text.to_owned(),
            reason,
        };
        if text.len() != 64 {
            return Err(invalid(format!(
                "longueur {} au lieu de 64 caractères",
                text.len()
            )));
        }
        let mut bytes = [0u8; 32];
        for (index, pair) in text.as_bytes().chunks(2).enumerate() {
            let digit = |b: u8| match b {
                b'0'..=b'9' => Some(b - b'0'),
                b'a'..=b'f' => Some(b - b'a' + 10),
                b'A'..=b'F' => Some(b - b'A' + 10),
                _ => None,
            };
            match (digit(pair[0]), digit(pair[1])) {
                (Some(g), Some(d)) => bytes[index] = (g << 4) | d,
                _ => {
                    return Err(invalid(format!(
                        "caractère non hexadécimal à la position {}",
                        index * 2
                    )));
                }
            }
        }
        Ok(BranchFingerprint(bytes))
    }
}

/// Empreinte de la branche de `tree` désignée par `path`, ou `None` si elle n'existe pas.
///
/// Fonction **pure** : aucune lecture de disque, aucune horloge, aucun état (même arbre et même
/// chemin, même résultat, `X1`). Règles :
///
/// - le chemin vide (`DataPath::root()`) désigne la racine : l'empreinte existe toujours,
///   même pour un arbre vide ;
/// - le chemin peut être non normalisé (comme `DataTree::obtain`) ;
/// - un chemin qui ne désigne aucun nœud de l'arbre rend `None` : nœud absent, chemin qui ne se
///   résout pas dans le schéma, liste sans prédicat (une liste entière n'est pas un nœud). Il n'y a
///   pas d'erreur : la distinction « absent » et « invalide » est faite par
///   [`Snapshot::fingerprint_branch`], qui connaît le schéma voulu ;
/// - la marque « valeur par défaut » est ignorée.
///
/// Coût : proportionnel au nombre de nœuds de la branche ; mémoire : une pile d'empreintes de 32
/// octets par niveau de l'arbre (jamais l'arbre copié).
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_store::fingerprints::fingerprint_tree;
/// # fn exemple(tree: &nos_data::tree::DataTree) -> Result<(), nos_data::errors::DataError> {
/// let path = DataPath::parse("/ex-st:conf/interface[name='eth0']/mtu")?;
/// let _fingerprint = fingerprint_tree(tree, &path);
/// # Ok(()) }
/// ```
pub fn fingerprint_tree(tree: &DataTree, path: &DataPath) -> Option<BranchFingerprint> {
    fn add_size(hasher: &mut Sha256, bytes: &[u8]) -> Option<()> {
        let size = u32::try_from(bytes.len()).ok()?;
        hasher.update(size.to_be_bytes());
        hasher.update(bytes);
        Some(())
    }

    fn fingerprint_node(node: nos_data::tree::NodeView<'_>) -> Option<BranchFingerprint> {
        let label = match node.schema().kind() {
            NodeKind::Container { .. } => 0x01,
            NodeKind::List => 0x02,
            NodeKind::Leaf => 0x03,
            NodeKind::LeavesList => 0x04,
            _ => return None,
        };
        let name = format!("{}:{}", node.module(), node.name());
        let value = if matches!(label, 0x03 | 0x04) {
            node.value().map(|v| v.canonical_form()).unwrap_or_default()
        } else {
            String::new()
        };
        let children = node.children();
        let count = u32::try_from(children.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(b"nos-branche-v1");
        hasher.update([label]);
        add_size(&mut hasher, name.as_bytes())?;
        add_size(&mut hasher, value.as_bytes())?;
        hasher.update(count.to_be_bytes());
        for child in children {
            hasher.update(fingerprint_node(child)?.0);
        }
        Some(BranchFingerprint(hasher.finalize().into()))
    }

    if path.is_root() {
        let roots = tree.roots();
        let count = u32::try_from(roots.len()).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(b"nos-branche-v1");
        hasher.update([0x00]);
        hasher.update(0u32.to_be_bytes());
        hasher.update(0u32.to_be_bytes());
        hasher.update(count.to_be_bytes());
        for root in roots {
            hasher.update(fingerprint_node(root)?.0);
        }
        Some(BranchFingerprint(hasher.finalize().into()))
    } else {
        fingerprint_node(tree.obtain(path)?)
    }
}

/// Chemins qui diffèrent entre deux arbres `a` et `b` du même schéma, dans la branche `sub`.
///
/// Résultat : les chemins de `nos_data::diff::diff(a, b)?.touched_paths()` (triés par l'ordre de
/// `DataPath`, sans doublon) qui sont `sub` ou sous `sub`. Deux arbres égaux : liste vide.
/// `sub` = `DataPath::root()` : tous les chemins. Un changement **plus haut** que `sub`
/// (création, suppression ou déplacement d'un ancêtre de `sub`) est rendu sous la forme de `sub`
/// lui-même, et seulement si l'empreinte de `sub` diffère entre `a` et `b` (`None` d'un côté
/// seulement, ou contenus différents) ; sinon il est ignoré (la branche `sub` n'a pas changé).
///
/// Erreurs, dans cet ordre de contrôle :
///
/// 1. [`StorageError::Data`] avec `DataError::SchemaDifferent` si les empreintes de schéma
///    de `a` et `b` diffèrent ;
/// 2. [`StorageError::InvalidPath`] si `sub` ne se résout pas dans le schéma (sauf la racine) ;
/// 3. [`StorageError::Data`] pour toute autre erreur de `nos-data`.
///
/// ```no_run
/// use nos_data::path::DataPath;
/// use nos_store::fingerprints::branches_different;
/// # fn exemple(a: &nos_data::tree::DataTree, b: &nos_data::tree::DataTree) -> Result<(), nos_store::errors::StorageError> {
/// let changees = branches_different(a, b, &DataPath::root())?;
/// for path in changees {
///     println!("{chemin} a changé");
/// }
/// # Ok(()) }
/// ```
pub fn branches_different(
    a: &DataTree,
    b: &DataTree,
    sub: &DataPath,
) -> Result<Vec<DataPath>, StorageError> {
    if a.fingerprint_schema() != b.fingerprint_schema() {
        return Err(StorageError::Data(
            nos_data::errors::DataError::SchemaDifferent {
                expected: a.fingerprint_schema(),
                found: b.fingerprint_schema(),
            },
        ));
    }
    let sub_normalized = if sub.is_root() {
        DataPath::root()
    } else {
        sub.resolve(a.schema())
            .map(|(path, _)| path)
            .map_err(|e| StorageError::InvalidPath {
                path: sub.clone(),
                reason: format!("le chemin ne se résout pas dans le schéma des arbres : {e}"),
            })?
    };
    let changes = nos_data::diff::diff(a, b).map_err(StorageError::Data)?;
    let touched_paths = changes.touched_paths();
    let mut results: std::collections::BTreeSet<DataPath> = touched_paths
        .iter()
        .filter(|c| c.steps().starts_with(sub_normalized.steps()))
        .cloned()
        .collect();
    let parent_touched = touched_paths.iter().any(|c| {
        sub_normalized.steps().starts_with(c.steps())
            && c.depth() < sub_normalized.depth()
    });
    if parent_touched && fingerprint_tree(a, &sub_normalized) != fingerprint_tree(b, &sub_normalized) {
        results.insert(sub_normalized);
    }
    Ok(results.into_iter().collect())
}

impl Snapshot<'_> {
    /// Empreinte de la branche `path` de la config de `device` **telle qu'elle était à la
    /// version** `version` (même sens que `read_version` : juste après ce commit, même s'il n'a pas
    /// touché l'équipement), sur l'état figé de cet instantané. Rend `Ok(None)` si l'équipement n'avait
    /// pas de config à cette version, ou si la branche n'existait pas.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`StorageError::UnknownCommit`] si `version` n'existe pas (0 ou plus grand que le dernier
    ///    commit), **même si l'équipement est inconnu** ;
    /// 2. [`StorageError::InvalidPath`] si `path` ne se résout pas dans `schema` (le chemin
    ///    vide est toujours valide) ;
    /// 3. `Ok(None)` si l'équipement n'avait pas de config à cette version (aucun contrôle de schéma) ;
    /// 4. [`StorageError::SchemaIncompatible`] si la config à relire a été écrite avec une
    ///    empreinte autre que celle de `schema` ;
    /// 5. [`StorageError::Corrupted`], [`StorageError::Data`], [`StorageError::Engine`].
    ///
    /// Lecture seule ; coût : celui de `read_version`, plus la taille de la branche.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_data::path::DataPath;
    /// # use nos_store::engine::{DeviceId, Snapshot, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let eq = DeviceId::new("pe1")?;
    /// let prior = view.fingerprint_branch(&eq, CommitNumber(1), &DataPath::root(), &schema)?;
    /// # let _ = prior;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_branch(
        &self,
        device: &DeviceId,
        version: CommitNumber,
        path: &DataPath,
        schema: &Arc<YangContext>,
    ) -> Result<Option<BranchFingerprint>, StorageError> {
        let last = self
            .last_commit()?
            .ok_or(StorageError::UnknownCommit { number_value: version })?;
        if version.0 == 0 || version.0 > last.0 {
            return Err(StorageError::UnknownCommit { number_value: version });
        }
        validate_path(schema, path)?;
        Ok(self
            .read_version(device, version, schema)?
            .as_ref()
            .and_then(|a| fingerprint_tree(a, path)))
    }
}

impl Store {
    /// Comme [`Snapshot::fingerprint_branch`], sur un instantané pris pour l'occasion (mêmes
    /// erreurs, même ordre de contrôle ; `Engine` si l'instantané ne s'ouvre pas).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_data::path::DataPath;
    /// # use nos_store::engine::{DeviceId, Store, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let eq = DeviceId::new("pe1")?;
    /// let e = store.fingerprint_branch(&eq, CommitNumber(1), &DataPath::root(), &schema)?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_branch(
        &self,
        device: &DeviceId,
        version: CommitNumber,
        path: &DataPath,
        schema: &Arc<YangContext>,
    ) -> Result<Option<BranchFingerprint>, StorageError> {
        self.reading()?
            .fingerprint_branch(device, version, path, schema)
    }
}

// Les types publics de J2 sont `Send + Sync` (contrôle à la compilation).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<BranchFingerprint>();
};

fn validate_path(
    schema: &Arc<YangContext>,
    path: &DataPath,
) -> Result<(), StorageError> {
    if path.is_root() || path.resolve(schema).is_ok() {
        return Ok(());
    }
    Err(StorageError::InvalidPath {
        path: path.clone(),
        reason: "le chemin ne se résout pas dans le schéma fourni".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_text_round_trip() {
        let fingerprint = BranchFingerprint::from_bytes([0xab; 32]);
        let text = fingerprint.to_string();
        assert_eq!(text, "ab".repeat(32));
        assert_eq!(text.parse::<BranchFingerprint>().ok(), Some(fingerprint));
    }

    #[test]
    fn fingerprint_text_rejects_invalid_length() {
        assert!("abc".parse::<BranchFingerprint>().is_err());
    }
}
