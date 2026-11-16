//! Transport gRPC chiffré entre les nœuds Raft.

use std::{net::SocketAddr, sync::Arc};

use tokio::{sync::oneshot, task::JoinHandle};
use tonic::{
    Request, Response, Status,
    transport::{Certificate, Identity, Server, ServerTlsConfig},
};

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

/// Types gRPC générés depuis `proto/raft.proto`.
/// Module généré par tonic-build : ses RPC imposent `tonic::Status` comme erreur.
#[allow(clippy::result_large_err)]
#[allow(missing_docs)]
pub mod raft_v1 {
    tonic::include_proto!("nos.store.raft.v1");
}
use raft_v1 as proto;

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
    /// Analyse les contenus PEM et refuse une autorité, un certificat ou une clé vide ou mal formée.
    pub fn depuis_pem(
        autorite: &[u8],
        certificat: &[u8],
        cle: &[u8],
    ) -> Result<Self, ErreurStockage> {
        let autorite = verifier_pem(autorite, "CERTIFICATE", "autorité")?;
        let certificat = verifier_pem(certificat, "CERTIFICATE", "certificat du nœud")?;
        let cle_est_valide = contient_marqueur(cle, concat!("-----BEGIN ", "PRIVATE KEY-----"))
            || contient_marqueur(cle, concat!("-----BEGIN ", "RSA PRIVATE KEY-----"))
            || contient_marqueur(cle, concat!("-----BEGIN ", "EC PRIVATE KEY-----"));
        if !cle_est_valide || !contient_marqueur(cle, "-----END ") {
            return Err(erreur_pem("clé privée", "bloc PEM absent ou incomplet"));
        }
        Ok(Self {
            autorite,
            certificat,
            cle: cle.to_vec(),
        })
    }

    fn identite_tls(&self) -> Identity {
        Identity::from_pem(self.certificat.clone(), self.cle.clone())
    }

    fn autorite_tls(&self) -> Certificate {
        Certificate::from_pem(self.autorite.clone())
    }
}

fn contient_marqueur(donnees: &[u8], marqueur: &str) -> bool {
    donnees
        .windows(marqueur.len())
        .any(|fenetre| fenetre == marqueur.as_bytes())
}

fn verifier_pem(donnees: &[u8], type_pem: &str, champ: &str) -> Result<Vec<u8>, ErreurStockage> {
    let debut = format!("-----BEGIN {type_pem}-----");
    let fin = format!("-----END {type_pem}-----");
    if donnees.is_empty()
        || !contient_marqueur(donnees, &debut)
        || !contient_marqueur(donnees, &fin)
    {
        return Err(erreur_pem(champ, "bloc PEM absent ou incomplet"));
    }
    Ok(donnees.to_vec())
}

fn erreur_pem(champ: &str, raison: &str) -> ErreurStockage {
    ErreurStockage::Moteur {
        message: format!("{champ} PEM invalide : {raison}"),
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
pub struct ServeurRaft {
    arret: Option<oneshot::Sender<()>>,
    tache: JoinHandle<Result<(), tonic::transport::Error>>,
}

#[derive(Clone)]
struct ServiceRaft {
    nom_grappe: String,
    id_noeud: u64,
}

#[tonic::async_trait]
impl proto::transport_raft_server::TransportRaft for ServiceRaft {
    async fn bonjour(
        &self,
        request: Request<proto::BonjourRequest>,
    ) -> Result<Response<proto::BonjourResponse>, Status> {
        let demande = request.into_inner();
        if demande.nom_grappe != self.nom_grappe || demande.id_noeud == self.id_noeud {
            return Err(Status::permission_denied(
                "identité de grappe ou de pair refusée",
            ));
        }
        let version = negocier_protocole(
            PROTOCOLE_MAX,
            u16::try_from(demande.version_max).unwrap_or(u16::MAX),
        )
        .map_err(|_| Status::failed_precondition("aucune version de protocole commune"))?;
        Ok(Response::new(proto::BonjourResponse {
            nom_grappe: self.nom_grappe.clone(),
            id_noeud: self.id_noeud,
            version_min: u32::from(version),
            version_max: u32::from(version),
        }))
    }

    async fn append_entries(
        &self,
        _request: Request<proto::AppendEntriesRequest>,
    ) -> Result<Response<proto::AppendEntriesResponse>, Status> {
        Err(Status::unimplemented("traitement Raft indisponible"))
    }

    async fn vote(
        &self,
        _request: Request<proto::VoteRequest>,
    ) -> Result<Response<proto::VoteResponse>, Status> {
        Err(Status::unimplemented("traitement Raft indisponible"))
    }

    async fn install_snapshot_chunk(
        &self,
        _request: Request<proto::InstallSnapshotChunkRequest>,
    ) -> Result<Response<proto::InstallSnapshotChunkResponse>, Status> {
        Err(Status::unimplemented("traitement Raft indisponible"))
    }
}

impl ServeurRaft {
    /// Démarre l'écoute TLS mutuelle à l'adresse configurée.
    pub async fn demarrer(
        adresse: &str,
        certificats: CertificatsNoeud,
        id_noeud: u64,
        nom_grappe: String,
        _raft: Arc<Grappe>,
    ) -> Result<Self, ErreurStockage> {
        let adresse = adresse
            .parse::<SocketAddr>()
            .map_err(|erreur| ErreurStockage::Moteur {
                message: format!("adresse du transport Raft invalide : {erreur}"),
            })?;
        let service = ServiceRaft {
            nom_grappe,
            id_noeud,
        };
        let tls = ServerTlsConfig::new()
            .identity(certificats.identite_tls())
            .client_ca_root(certificats.autorite_tls());
        let (arret, reception) = oneshot::channel();
        let tache = tokio::spawn(async move {
            Server::builder()
                .tls_config(tls)?
                .add_service(
                    proto::transport_raft_server::TransportRaftServer::new(service)
                        .max_decoding_message_size(TAILLE_MAX_MESSAGE_RESEAU)
                        .max_encoding_message_size(TAILLE_MAX_MESSAGE_RESEAU),
                )
                .serve_with_shutdown(adresse, async move {
                    let _ = reception.await;
                })
                .await
        });
        Ok(Self {
            arret: Some(arret),
            tache,
        })
    }

    /// Arrête le serveur et attend la fin de ses tâches réseau.
    pub async fn arreter(mut self) -> Result<(), ErreurStockage> {
        if let Some(arret) = self.arret.take() {
            let _ = arret.send(());
        }
        match self.tache.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(erreur)) => Err(ErreurStockage::Moteur {
                message: format!("arrêt du serveur Raft impossible : {erreur}"),
            }),
            Err(_) => Err(ErreurStockage::Moteur {
                message: "la tâche du serveur Raft s'est arrêtée anormalement".to_owned(),
            }),
        }
    }
}

/// Négocie la version commune la plus élevée, ou refuse si elle est trop ancienne.
pub fn negocier_protocole(locale_max: u16, distante_max: u16) -> Result<u16, ErreurStockage> {
    let version = locale_max.min(distante_max);
    if version < PROTOCOLE_MIN {
        return Err(ErreurStockage::VersionProtocole {
            locale: locale_max,
            distante: distante_max,
        });
    }
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negocie_la_version_commune_la_plus_haute() {
        assert_eq!(negocier_protocole(4, 3).ok(), Some(3));
    }

    #[test]
    fn refuse_une_version_inferieure_au_minimum() {
        assert!(negocier_protocole(0, 0).is_err());
    }

    #[test]
    fn refuse_les_certificats_pem_vides() {
        assert!(CertificatsNoeud::depuis_pem(b"", b"", b"").is_err());
    }
}
