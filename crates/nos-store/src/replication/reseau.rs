//! Transport gRPC chiffré entre les nœuds Raft.

use std::sync::Arc;

use crate::{
    erreurs::ErreurStockage,
    replication::{DelaisRaft, Grappe},
};

/// Première version de protocole prise en charge.
pub const PROTOCOLE_MIN: u16 = 1;
/// Dernière version de protocole de cette version du serveur.
pub const PROTOCOLE_MAX: u16 = 1;
/// Taille maximale d'un message Raft, vérifiée sur les octets reçus avant désérialisation.
pub const TAILLE_MAX_MESSAGE_RESEAU: usize = 16 * 1024 * 1024;
/// Nombre maximal d'entrées dans un message d'ajout, vérifié avant de créer les objets d'entrée.
pub const ENTREES_MAX_APPEND_ENTRIES: usize = 10_000;

/// Certificat d'autorité, certificat serveur et clé privée locale.
#[derive(Clone)]
pub struct CertificatsNoeud {
    autorite: Vec<u8>,
    certificat: Vec<u8>,
    cle: Vec<u8>,
}

impl std::fmt::Debug for CertificatsNoeud {
    /// Affiche les certificats publics sans révéler la clé privée.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificatsNoeud")
            .field("autorite_octets", &self.autorite.len())
            .field("certificat_octets", &self.certificat.len())
            .field("cle_octets", &self.cle.len())
            .field("cle", &"[masquée]")
            .finish()
    }
}

impl CertificatsNoeud {
    /// Analyse les trois contenus PEM et refuse toute clé ou chaîne illisible.
    pub fn depuis_pem(
        _autorite: &[u8],
        _certificat: &[u8],
        _cle: &[u8],
    ) -> Result<Self, ErreurStockage> {
        unimplemented!("WP811")
    }
}

/// Clients TLS vers les membres connus, avec appels bornés par les délais configurés.
#[derive(Debug)]
pub struct ReseauRaft;

impl ReseauRaft {
    /// Prépare le transport sécurisé du nœud sans désactiver la vérification TLS.
    pub fn nouveau(_certificats: CertificatsNoeud, _id_noeud: u64, _delais: DelaisRaft) -> Self {
        Self
    }
}

/// Serveur gRPC Raft en TLS mutuel.
#[derive(Debug)]
pub struct ServeurRaft;

impl ServeurRaft {
    /// Démarre l'écoute TLS mutuelle à l'adresse configurée.
    pub async fn demarrer(
        _adresse: &str,
        _certificats: CertificatsNoeud,
        _raft: Arc<Grappe>,
    ) -> Result<Self, ErreurStockage> {
        unimplemented!("WP811")
    }
    /// Arrête le serveur et attend la fin de ses tâches réseau.
    pub async fn arreter(self) -> Result<(), ErreurStockage> {
        unimplemented!("WP811")
    }
}

/// Négocie la version commune la plus élevée, ou refuse si elle est trop ancienne.
pub fn negocier_protocole(locale_max: u16, distante_max: u16) -> Result<u16, ErreurStockage> {
    let _ = (locale_max, distante_max);
    unimplemented!("WP811")
}
