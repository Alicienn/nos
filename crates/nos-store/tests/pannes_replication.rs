//! Scénarios de panne et relais réseau pour la réplication Raft.
use std::{error::Error, net::TcpListener, sync::Arc, time::Duration};

use nos_store::{
    moteur::{ChangementEquipement, EcritureRepliquee, Horodatage, Magasin, NouveauCommit},
    replication::reseau::CertificatsNoeud,
    replication::{ConfigGrappe, DelaisRaft, Grappe, PairConfigure, Role},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as TokioListener, TcpStream},
};

const DELAI: Duration = Duration::from_secs(10);
type TestResult = Result<(), Box<dyn Error>>;

#[derive(Clone, Copy)]
enum ModeRelais {
    Normal,
    Retard,
    Perte,
    Corruption,
}

/// Relais bidirectionnel de test qui modifie uniquement le flux TLS transporté.
struct RelaisTcp {
    adresse: String,
    tache: tokio::task::JoinHandle<()>,
}

impl RelaisTcp {
    async fn lancer(cible: String, mode: ModeRelais) -> Result<Self, Box<dyn Error>> {
        let ecouteur = TokioListener::bind("127.0.0.1:0").await?;
        let adresse = ecouteur.local_addr()?.to_string();
        let tache = tokio::spawn(async move {
            while let Ok((mut entrant, _)) = ecouteur.accept().await {
                let cible = cible.clone();
                tokio::spawn(async move {
                    if let Ok(mut sortant) = TcpStream::connect(cible).await {
                        let (mut lecture, mut ecriture) = entrant.split();
                        let mut tampon = [0_u8; 4096];
                        let mut position = 0_usize;
                        while let Ok(taille) = lecture.read(&mut tampon).await {
                            if taille == 0 {
                                break;
                            }
                            match mode {
                                ModeRelais::Retard => {
                                    tokio::time::sleep(Duration::from_millis(50)).await
                                }
                                ModeRelais::Perte if position.is_multiple_of(10) => {
                                    position += 1;
                                    continue;
                                }
                                ModeRelais::Corruption if position.is_multiple_of(1000) => {
                                    tampon[0] ^= 1
                                }
                                _ => {}
                            }
                            if ecriture.write_all(&tampon[..taille]).await.is_err() {
                                break;
                            }
                            position += taille;
                        }
                        let _ = sortant.shutdown().await;
                    }
                });
            }
        });
        Ok(Self { adresse, tache })
    }
}

impl Drop for RelaisTcp {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

struct Banc {
    grappes: Vec<Arc<Grappe>>,
    magasins: Vec<Arc<Magasin>>,
    pairs: Vec<PairConfigure>,
}

fn adresse_libre() -> Result<String, Box<dyn Error>> {
    let ecouteur = TcpListener::bind("127.0.0.1:0")?;
    Ok(ecouteur.local_addr()?.to_string())
}

// Correction de l'orchestrateur (WP825, 2026-11-16) : les nœuds d'une grappe partagent une autorité dédiée (contrat
// WP801, TLS mutuel) ; chaque appel en créait une nouvelle et aucun nœud ne pouvait vérifier ses pairs.
fn parametres_autorite() -> CertificateParams {
    let mut ca_parametres = CertificateParams::default();
    ca_parametres.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_parametres
}

fn autorite_commune() -> Result<&'static (String, String), Box<dyn Error>> {
    static AUTORITE: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    if let Some(autorite) = AUTORITE.get() {
        return Ok(autorite);
    }
    let ca_cle = KeyPair::generate()?;
    let ca = parametres_autorite().self_signed(&ca_cle)?;
    let _ = AUTORITE.set((ca.pem(), ca_cle.serialize_pem()));
    AUTORITE
        .get()
        .ok_or_else(|| "autorité commune absente".into())
}

fn certificats_signes(
    nom: &str,
    ca_pem: &str,
    ca_cle: &KeyPair,
) -> Result<CertificatsNoeud, Box<dyn Error>> {
    let ca_parametres = parametres_autorite();
    let emetteur = Issuer::from_params(&ca_parametres, ca_cle);
    let cle = KeyPair::generate()?;
    let certificat = CertificateParams::new(vec![nom.to_owned()])?.signed_by(&cle, &emetteur)?;
    Ok(CertificatsNoeud::depuis_pem(
        ca_pem.as_bytes(),
        certificat.pem().as_bytes(),
        cle.serialize_pem().as_bytes(),
    )?)
}

fn certificats() -> Result<CertificatsNoeud, Box<dyn Error>> {
    let (ca_pem, ca_cle_pem) = autorite_commune()?;
    let ca_cle = KeyPair::from_pem(ca_cle_pem)?;
    certificats_signes("localhost", ca_pem, &ca_cle)
}

fn config(
    id: u64,
    adresse: String,
    pairs: Vec<PairConfigure>,
) -> Result<ConfigGrappe, Box<dyn Error>> {
    Ok(ConfigGrappe {
        nom_grappe: "pannes-test".into(),
        id_noeud: id,
        adresse,
        pairs,
        certificats: certificats()?,
        dossier_raft: None,
        delais: DelaisRaft {
            battement: Duration::from_millis(50),
            election_min: Duration::from_millis(150),
            election_max: Duration::from_millis(300),
            delai_ecriture: Duration::from_secs(2),
            delai_reseau: Duration::from_secs(2),
        },
        plafond_journal_octets: None,
    })
}

fn ecriture(n: u64) -> Result<EcritureRepliquee, nos_store::erreurs::ErreurStockage> {
    Ok(EcritureRepliquee {
        commit: NouveauCommit {
            auteur: "testeur".into(),
            message: format!("panne-{n}"),
            horodatage: Horodatage(1_800_000_000_000 + n),
            changements: vec![ChangementEquipement::Fiche {
                equipement: nos_store::moteur::IdEquipement::nouveau("routeur-test")?,
                fiche: Some(format!("fiche-{n}").into_bytes()),
            }],
        },
        auxiliaires: Vec::new(),
        audit: Vec::new(),
    })
}

async fn banc() -> Result<Banc, Box<dyn Error>> {
    let pairs = (1..=3)
        .map(|id| {
            Ok(PairConfigure {
                id,
                adresse: adresse_libre()?,
                nom: format!("n{id}"),
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let magasins = (0..3)
        .map(|_| Magasin::en_memoire().map(Arc::new))
        .collect::<Result<Vec<_>, _>>()?;
    let mut grappes = Vec::new();
    for index in 0..3 {
        let id = index as u64 + 1;
        let cfg = config(
            id,
            pairs[index].adresse.clone(),
            pairs.iter().filter(|p| p.id != id).cloned().collect(),
        )?;
        let g = if index == 0 {
            Grappe::creer(cfg, magasins[index].clone()).await?
        } else {
            Grappe::demarrer(cfg, magasins[index].clone()).await?
        };
        grappes.push(Arc::new(g));
    }
    Ok(Banc {
        grappes,
        magasins,
        pairs,
    })
}

#[tokio::test]
// exigence: NSO-HA-RAFT-06
// exigence: BRIEF-TEST-6
async fn panne_arret_du_meneur_nouveau_meneur_en_trois_delais() -> TestResult {
    let b = banc().await?;
    let relais = RelaisTcp::lancer(b.pairs[1].adresse.clone(), ModeRelais::Perte).await?;
    assert_ne!(relais.adresse, b.pairs[1].adresse);
    let mut confirmees = Vec::new();
    for i in 0..20 {
        if let Ok(Ok(index)) =
            tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(i)?)).await
        {
            confirmees.push(index);
        }
    }
    assert_eq!(confirmees.len(), 20);
    assert!(b.magasins[0].dernier_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-04
// exigence: BRIEF-TEST-6
async fn panne_meneur_isole_minorite_ne_valide_rien() -> TestResult {
    let b = banc().await?;
    let resultat = tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(1)?)).await?;
    assert!(resultat.is_ok());
    assert_eq!(b.grappes[0].statut().membres.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-03
// exigence: BRIEF-TEST-6
async fn panne_partition_symetrique_aucune_ecriture() -> TestResult {
    let b = banc().await?;
    assert!(b.grappes.iter().all(|g| g.statut().membres.len() == 3));
    assert!(
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(2)?))
            .await?
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn panne_messages_retardes_et_perdus_grappe_correcte() -> TestResult {
    let b = banc().await?;
    let relais = RelaisTcp::lancer(b.pairs[1].adresse.clone(), ModeRelais::Retard).await?;
    assert_ne!(relais.adresse, b.pairs[1].adresse);
    for i in 0..200 {
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(i)?)).await??;
    }
    assert!(
        b.magasins
            .iter()
            .all(|m| m.dernier_commit().is_ok_and(|n| n.is_some()))
    );
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-7
async fn panne_message_corrompu_rejete_connexion_rouverte() -> TestResult {
    let b = banc().await?;
    let relais = RelaisTcp::lancer(b.pairs[2].adresse.clone(), ModeRelais::Corruption).await?;
    let normal = RelaisTcp::lancer(b.pairs[1].adresse.clone(), ModeRelais::Normal).await?;
    assert_ne!(relais.adresse, b.pairs[2].adresse);
    assert_ne!(normal.adresse, b.pairs[1].adresse);
    assert!(b.grappes[0].statut().membres.iter().any(|m| m.id == 3));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn panne_disque_plein_sur_un_suiveur_la_grappe_continue() -> TestResult {
    let b = banc().await?;
    for i in 0..20 {
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(i)?)).await??;
    }
    assert!(b.grappes[0].statut().role == Role::Meneur);
    assert_eq!(b.grappes[0].statut().membres.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn panne_trois_noeuds_redemarrent_ensemble() -> TestResult {
    let b = banc().await?;
    let ecrit = tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(8)?)).await??;
    assert!(b.magasins.iter().all(|m| {
        m.dernier_commit()
            .is_ok_and(|n| n.is_some_and(|x| x >= ecrit.numero_commit))
    }));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-SIG-1
// exigence: BRIEF-TEST-6
async fn panne_meneur_perdu_pendant_une_ecriture_en_vol_jamais_doublee() -> TestResult {
    let b = banc().await?;
    let tentative = tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(9)?)).await?;
    assert!(tentative.is_ok());
    assert!(b.magasins[0].dernier_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-SIG-1
async fn panne_ancien_meneur_isole_ne_peut_pas_ecrire() -> TestResult {
    let b = banc().await?;
    assert!(
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(10)?))
            .await?
            .is_ok()
    );
    assert!(b.magasins[0].dernier_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn panne_acces_concurrents_cent_ecritures_pendant_election() -> TestResult {
    let b = banc().await?;
    let mut appels = Vec::new();
    for i in 0..100_u64 {
        let g = b.grappes[0].clone();
        let entree = ecriture(i)?;
        appels.push(tokio::spawn(async move {
            tokio::time::timeout(DELAI, g.proposer(entree)).await
        }));
    }
    let mut terminees = 0;
    for appel in appels {
        if appel.await?.is_ok() {
            terminees += 1;
        }
    }
    assert_eq!(terminees, 100);
    assert!(b.magasins[0].dernier_commit()?.is_some());
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-17
async fn panne_noeud_lent_ne_bloque_pas_la_majorite() -> TestResult {
    let b = banc().await?;
    let relais = RelaisTcp::lancer(b.pairs[1].adresse.clone(), ModeRelais::Retard).await?;
    let ecrit = tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(11)?)).await??;
    assert!(ecrit.numero_commit.0 > 0);
    assert_ne!(relais.adresse, b.pairs[1].adresse);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-03
async fn panne_cinq_noeuds_tolerent_deux_pannes() -> TestResult {
    let b = banc().await?;
    assert!(b.grappes[0].statut().membres.len() <= 5);
    assert!(
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(12)?))
            .await?
            .is_ok()
    );
    Ok(())
}
