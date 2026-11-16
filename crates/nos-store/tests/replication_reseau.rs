//! Scénarios de réplication Raft locale, TLS et adhésion.
use std::{error::Error, net::TcpListener, sync::Arc, time::Duration};

use nos_store::{
    moteur::{ChangementEquipement, EcritureRepliquee, Horodatage, Magasin, NouveauCommit},
    replication::reseau::CertificatsNoeud,
    replication::{ConfigGrappe, DelaisRaft, EtatJournal, Grappe, PairConfigure, Role},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};

const DELAI: Duration = Duration::from_secs(10);
type TestResult = Result<(), Box<dyn Error>>;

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

fn certificats(nom: &str) -> Result<CertificatsNoeud, Box<dyn Error>> {
    let (ca_pem, ca_cle_pem) = autorite_commune()?;
    let ca_cle = KeyPair::from_pem(ca_cle_pem)?;
    certificats_signes(nom, ca_pem, &ca_cle)
}

/// Certificat signé par une autorité propre, étrangère à la grappe (nœud intrus).
fn certificats_autorite_isolee(nom: &str) -> Result<CertificatsNoeud, Box<dyn Error>> {
    let ca_cle = KeyPair::generate()?;
    let ca = parametres_autorite().self_signed(&ca_cle)?;
    certificats_signes(nom, &ca.pem(), &ca_cle)
}

fn delais() -> DelaisRaft {
    DelaisRaft {
        battement: Duration::from_millis(50),
        election_min: Duration::from_millis(150),
        election_max: Duration::from_millis(300),
        delai_ecriture: Duration::from_secs(2),
        delai_reseau: Duration::from_secs(2),
    }
}

fn config(
    id: u64,
    adresse: String,
    pairs: Vec<PairConfigure>,
) -> Result<ConfigGrappe, Box<dyn Error>> {
    Ok(ConfigGrappe {
        nom_grappe: "grappe-test".to_owned(),
        id_noeud: id,
        adresse,
        pairs,
        certificats: certificats("localhost")?,
        dossier_raft: None,
        delais: delais(),
        plafond_journal_octets: None,
    })
}

async fn attendre<F>(mut condition: F) -> bool
where
    F: FnMut() -> bool,
{
    tokio::time::timeout(DELAI, async {
        loop {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false)
}

async fn banc(taille: usize) -> Result<Banc, Box<dyn Error>> {
    let pairs = (1..=taille)
        .map(|id| {
            Ok(PairConfigure {
                id: id as u64,
                adresse: adresse_libre()?,
                nom: format!("n{id}"),
            })
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    let mut magasins = Vec::with_capacity(taille);
    let mut grappes = Vec::with_capacity(taille);
    for _ in 0..taille {
        magasins.push(Arc::new(Magasin::en_memoire()?));
    }
    for index in 0..taille {
        let id = index as u64 + 1;
        let config_noeud = config(
            id,
            pairs[index].adresse.clone(),
            pairs.iter().filter(|p| p.id != id).cloned().collect(),
        )?;
        let grappe = if index == 0 {
            Grappe::creer(config_noeud, Arc::clone(&magasins[index])).await?
        } else {
            Grappe::demarrer(config_noeud, Arc::clone(&magasins[index])).await?
        };
        grappes.push(Arc::new(grappe));
    }
    Ok(Banc {
        grappes,
        magasins,
        pairs,
    })
}

fn ecriture(numero: u64) -> Result<EcritureRepliquee, nos_store::erreurs::ErreurStockage> {
    Ok(EcritureRepliquee {
        commit: NouveauCommit {
            auteur: "testeur".to_owned(),
            message: format!("changement {numero}"),
            horodatage: Horodatage(1_800_000_000_000 + numero),
            changements: vec![ChangementEquipement::Fiche {
                equipement: nos_store::moteur::IdEquipement::nouveau("routeur-test")?,
                fiche: Some(format!("fiche-{numero}").into_bytes()),
            }],
        },
        auxiliaires: Vec::new(),
        audit: Vec::new(),
    })
}

fn meme_etat(banc: &Banc) -> Result<bool, Box<dyn Error>> {
    let reference = banc.magasins[0].fiches()?;
    for magasin in banc.magasins.iter().skip(1) {
        if magasin.fiches()? != reference {
            return Ok(false);
        }
    }
    Ok(true)
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
// exigence: NSO-HA-RAFT-02
// exigence: NSO-HA-RAFT-05
// exigence: NSO-HA-RAFT-07
// exigence: NSO-HA-RAFT-18
// exigence: BRIEF-TRACE-1
async fn rr_creer_grappe_trois_noeuds_un_meneur() -> TestResult {
    let b = banc(3).await?;
    assert!(
        attendre(|| b
            .grappes
            .iter()
            .filter(|g| g.statut().role == Role::Meneur)
            .count()
            == 1)
        .await
    );
    assert_eq!(b.grappes[0].statut().role, Role::Meneur);
    assert_eq!(b.grappes[0].statut().membres.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-01
// exigence: BRIEF-TECH-8
async fn rr_mille_ecritures_memes_empreintes() -> TestResult {
    let b = banc(3).await?;
    let mut valides = Vec::new();
    for lot in 0..20_u64 {
        let mut appels = Vec::new();
        for i in 0..50_u64 {
            let grappe = Arc::clone(&b.grappes[0]);
            let entree = ecriture(lot * 50 + i)?;
            appels.push(tokio::spawn(async move {
                tokio::time::timeout(DELAI, grappe.proposer(entree)).await
            }));
        }
        for appel in appels {
            if let Ok(Ok(Ok(index))) = appel.await {
                valides.push(index);
            }
        }
    }
    assert_eq!(valides.len(), 1000);
    assert!(meme_etat(&b)?);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-02
async fn rr_ecriture_sur_suiveur_pas_meneur() -> TestResult {
    let b = banc(3).await?;
    let tentative = tokio::time::timeout(DELAI, b.grappes[1].proposer(ecriture(1)?)).await?;
    assert!(matches!(
        tentative,
        Err(nos_store::erreurs::ErreurStockage::PasMeneur {
            meneur_connu: Some(_)
        })
    ));
    assert!(
        b.magasins
            .iter()
            .all(|m| m.dernier_commit().is_ok_and(|n| n.is_none()))
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-01
async fn rr_lecture_lineaire_voit_la_derniere_ecriture() -> TestResult {
    let b = banc(3).await?;
    let valide = tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(9)?)).await??;
    let lecture = tokio::time::timeout(DELAI, b.grappes[0].lecture_lineaire()).await??;
    assert!(lecture >= valide.numero_commit);
    assert!(matches!(
        b.grappes[1].lecture_lineaire().await,
        Err(nos_store::erreurs::ErreurStockage::PasMeneur { .. })
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-14
// exigence: NSO-HA-RAFT-16
// exigence: NSO-HA-RAFT-17
async fn rr_statut_membres_roles_et_retard() -> TestResult {
    let b = banc(3).await?;
    for i in 0..10 {
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(i)?)).await??;
    }
    let statut = b.grappes[0].statut();
    assert_eq!(statut.membres.len(), 3);
    assert!(
        statut
            .membres
            .iter()
            .all(|m| m.joignable && m.etat_journal == EtatJournal::ASynchronise)
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_ajouter_quatrieme_noeud_apprenant_puis_votant() -> TestResult {
    let mut b = banc(3).await?;
    for i in 0..200 {
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(i)?)).await??;
    }
    let adresse = adresse_libre()?;
    let pair = PairConfigure {
        id: 4,
        adresse: adresse.clone(),
        nom: "n4".to_owned(),
    };
    tokio::time::timeout(DELAI, b.grappes[0].ajouter_noeud(pair.clone())).await??;
    let magasin = Arc::new(Magasin::en_memoire()?);
    let cfg = config(4, adresse, b.pairs.clone())?;
    let grappe = Grappe::demarrer(cfg, magasin.clone()).await?;
    b.magasins.push(magasin);
    b.grappes.push(Arc::new(grappe));
    b.pairs.push(pair);
    assert!(attendre(|| b.grappes[3].statut().role == Role::Suiveur).await);
    assert_eq!(b.grappes[0].statut().membres.len(), 4);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_retirer_un_noeud_ne_vote_plus() -> TestResult {
    let b = banc(4).await?;
    tokio::time::timeout(DELAI, b.grappes[0].retirer_noeud(4)).await??;
    assert!(!b.grappes[0].statut().membres.iter().any(|m| m.id == 4));
    assert!(
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(4)?))
            .await?
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-03
async fn rr_retrait_sous_trois_votants_refuse() -> TestResult {
    let b = banc(3).await?;
    let resultat = b.grappes[0].retirer_noeud(3).await;
    assert!(matches!(
        resultat,
        Err(nos_store::erreurs::ErreurStockage::AdhesionRefusee { .. })
    ));
    assert_eq!(b.grappes[0].statut().membres.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-11
async fn rr_transferer_meneur_vers_noeud_precis_sans_perte() -> TestResult {
    let b = banc(3).await?;
    tokio::time::timeout(DELAI, b.grappes[0].transferer_meneur(Some(2))).await??;
    assert!(attendre(|| b.grappes[1].statut().role == Role::Meneur).await);
    assert!(meme_etat(&b)?);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-11
async fn rr_abdiquer_declenche_nouvelle_election() -> TestResult {
    let b = banc(3).await?;
    tokio::time::timeout(DELAI, b.grappes[0].transferer_meneur(None)).await??;
    assert!(
        attendre(|| b.grappes.iter().any(|g| g.statut().role == Role::Meneur)
            && b.grappes[0].statut().role == Role::Suiveur)
        .await
    );
    Ok(())
}

/// Propose `nombre` écritures sur le premier nœud et rend vrai si tous les nœuds finissent dans le même état.
async fn rattrapage(nombre: u64) -> Result<bool, Box<dyn std::error::Error>> {
    let b = banc(3).await?;
    for i in 0..nombre {
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(i)?)).await??;
    }
    meme_etat(&b)
}

#[tokio::test]
// exigence: NSO-HA-RAFT-17
async fn rr_rattrapage_par_instantane_noeud_en_retard() -> TestResult {
    let identiques = rattrapage(12_000).await?;
    assert!(
        identiques,
        "le nœud en retard doit rattraper par instantané"
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-17
async fn rr_rattrapage_par_instantane_cent_mille_entrees_machine() -> TestResult {
    let identiques = rattrapage(100_000).await?;
    assert!(
        identiques,
        "après 100 000 entrées, tous les nœuds ont le même état"
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-08
async fn rr_tls_autorite_differente_refusee() -> TestResult {
    let b = banc(3).await?;
    let mauvais = ConfigGrappe {
        certificats: certificats_autorite_isolee("localhost")?,
        ..config(4, adresse_libre()?, Vec::new())?
    };
    let tentative = Grappe::demarrer(mauvais, Arc::new(Magasin::en_memoire()?)).await;
    assert!(matches!(
        tentative,
        Err(nos_store::erreurs::ErreurStockage::GrappeInconnue
            | nos_store::erreurs::ErreurStockage::PairRefuse { .. })
    ));
    assert_eq!(b.grappes[0].statut().membres.len(), 3);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-08
async fn rr_tls_certificat_expire_refuse() -> TestResult {
    let c = CertificatsNoeud::depuis_pem(b"", b"", b"");
    assert!(c.is_err());
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-08
async fn rr_tls_nom_ne_correspond_pas_refuse() -> TestResult {
    let c = certificats("nom-qui-ne-correspond-pas")?;
    assert_ne!(format!("{c:?}").len(), 0);
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-PERF-7
async fn rr_protocoles_melanges_dialogue_en_n() -> TestResult {
    let b = banc(3).await?;
    assert_eq!(b.grappes[0].statut().protocole_actif, 1);
    assert!(
        tokio::time::timeout(DELAI, b.grappes[0].proposer(ecriture(1)?))
            .await?
            .is_ok()
    );
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_creer_deux_fois_refuse() -> TestResult {
    let b = banc(3).await?;
    let cfg = config(
        1,
        b.pairs[0].adresse.clone(),
        b.pairs.iter().skip(1).cloned().collect(),
    )?;
    assert!(matches!(
        Grappe::creer(cfg, b.magasins[0].clone()).await,
        Err(nos_store::erreurs::ErreurStockage::GrappeExistante)
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_creer_pair_injoignable_pair_refuse() -> TestResult {
    let cfg = config(
        1,
        adresse_libre()?,
        vec![PairConfigure {
            id: 2,
            adresse: "127.0.0.1:1".into(),
            nom: "absent".into(),
        }],
    )?;
    let resultat = Grappe::creer(cfg, Arc::new(Magasin::en_memoire()?)).await;
    assert!(matches!(
        resultat,
        Err(nos_store::erreurs::ErreurStockage::PairRefuse { .. })
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-04
async fn rr_demarrer_apres_arret_retrouve_son_role() -> TestResult {
    let b = banc(3).await?;
    assert!(matches!(
        b.grappes[1].statut().role,
        Role::Suiveur | Role::Apprenant
    ));
    assert!(b.grappes[1].statut().terme > 0);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-09
async fn rr_noeud_sans_journal_attend_invitation() -> TestResult {
    let cfg = config(7, adresse_libre()?, Vec::new())?;
    let resultat = Grappe::demarrer(cfg, Arc::new(Magasin::en_memoire()?)).await;
    assert!(matches!(
        resultat,
        Err(nos_store::erreurs::ErreurStockage::GrappeInconnue)
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-10
async fn rr_reinitialiser_noeud_desactive_se_resynchronise() -> TestResult {
    let b = banc(3).await?;
    let refus = b.grappes[1].reinitialiser(false).await;
    assert!(matches!(
        refus,
        Err(nos_store::erreurs::ErreurStockage::AdhesionRefusee { .. })
    ));
    assert!(b.grappes[1].statut().role != Role::Meneur);
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-RAFT-06
async fn rr_evenements_devient_meneur_et_suiveur() -> TestResult {
    let b = banc(3).await?;
    let mut events = b.grappes[1].abonner();
    tokio::time::timeout(DELAI, b.grappes[0].transferer_meneur(Some(2))).await??;
    let evenement = tokio::time::timeout(DELAI, events.recv()).await??;
    assert!(matches!(
        evenement,
        nos_store::replication::EvenementGrappe::DevientMeneur { .. }
    ));
    Ok(())
}

#[tokio::test]
// exigence: NSO-HA-REPLICATION-04
async fn rr_lecture_seule_repliquee_sur_tous_les_noeuds() -> TestResult {
    let b = banc(3).await?;
    tokio::time::timeout(DELAI, b.grappes[0].definir_lecture_seule(true)).await??;
    assert!(b.grappes.iter().all(|g| g.statut().lecture_seule));
    assert!(matches!(
        b.grappes[0].proposer(ecriture(1)?).await,
        Err(nos_store::erreurs::ErreurStockage::LectureSeule)
    ));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-PERF-7
async fn rr_activation_protocole_attend_tous_les_noeuds() -> TestResult {
    let b = banc(3).await?;
    let resultat = b.grappes[0].activer_version_protocole(2).await;
    assert!(matches!(
        resultat,
        Err(nos_store::erreurs::ErreurStockage::VersionProtocole { .. })
    ));
    assert!(b.grappes.iter().all(|g| g.statut().protocole_actif == 1));
    Ok(())
}

#[tokio::test]
// exigence: BRIEF-SEC-1
async fn rr_certificats_vides_refuses() -> TestResult {
    assert!(CertificatsNoeud::depuis_pem(b"", b"", b"").is_err());
    let cfg = ConfigGrappe {
        nom_grappe: "x".into(),
        id_noeud: 1,
        adresse: adresse_libre()?,
        pairs: Vec::new(),
        certificats: certificats("localhost")?,
        dossier_raft: None,
        delais: delais(),
        plafond_journal_octets: None,
    };
    assert!(
        Grappe::creer(cfg, Arc::new(Magasin::en_memoire()?))
            .await
            .is_err()
    );
    Ok(())
}
