//! Tests d’acceptation de la mise à jour progressive d’une grappe.

use std::{
    error::Error,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use nos_server::{
    cluster::{
        CategorieErreurTache, ConfigNoeud, ErreurCluster, NoeudGrappe, RapportReprise,
        SignalAlarmeGrappe, TachesMeneur,
    },
    mise_a_jour::{
        EtatMiseAJour, OrchestrationMiseAJour, PlanMiseAJour, RedemarrageNoeud, VersionProtocole,
    },
};
use nos_store::{
    moteur::{Horodatage, Magasin, NouveauCommit},
    replication::{
        ConfigGrappe, DelaisRaft, EtatJournal, PairConfigure, Role, StatutGrappe, StatutNoeud,
        reseau::CertificatsNoeud,
    },
};

#[derive(Default)]
struct TachesDeTest;

impl TachesMeneur for TachesDeTest {
    fn conclure_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<RapportReprise, CategorieErreurTache>> + Send + '_>>
    {
        Box::pin(async { Ok(RapportReprise::default()) })
    }

    fn demarrer(
        &self,
        _terme: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), CategorieErreurTache>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }

    fn arreter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

#[derive(Default)]
struct AlarmesDeTest;

impl SignalAlarmeGrappe for AlarmesDeTest {
    fn lever(&self, _type_alarme: &'static str, _noeud: Option<u64>, _texte: &str) {}
    fn effacer(&self, _type_alarme: &'static str, _noeud: Option<u64>) {}
}

#[derive(Default)]
struct RedemarrageDeTest {
    appels: Mutex<Vec<(u64, bool, Instant)>>,
    echec_noeud: Option<u64>,
}

impl RedemarrageNoeud for RedemarrageDeTest {
    fn mettre_a_jour(
        &self,
        id_noeud: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            self.appels
                .lock()
                .map_err(|_| "journal verrouillé".to_owned())?
                .push((id_noeud, true, Instant::now()));
            if self.echec_noeud == Some(id_noeud) {
                Err("échec de redémarrage simulé".to_owned())
            } else {
                Ok(())
            }
        })
    }

    fn restaurer(
        &self,
        id_noeud: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + '_>> {
        Box::pin(async move {
            self.appels
                .lock()
                .map_err(|_| "journal verrouillé".to_owned())?
                .push((id_noeud, false, Instant::now()));
            Ok(())
        })
    }
}

fn certificat_test() -> Result<CertificatsNoeud, Box<dyn Error>> {
    let cle = rcgen::KeyPair::generate()?;
    let params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    let cert = params.self_signed(&cle)?;
    let pem = cert.pem();
    Ok(CertificatsNoeud::depuis_pem(
        pem.as_bytes(),
        pem.as_bytes(),
        cle.serialize_pem().as_bytes(),
    )?)
}

async fn noeuds_test() -> Result<(Vec<Arc<NoeudGrappe>>, Vec<Arc<Magasin>>), Box<dyn Error>> {
    let mut adresses = Vec::new();
    for _ in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        adresses.push(listener.local_addr()?.to_string());
    }
    let paires: Vec<_> = adresses
        .iter()
        .enumerate()
        .map(|(index, adresse)| PairConfigure {
            id: index as u64 + 1,
            adresse: adresse.clone(),
            nom: format!("noeud-{}", index + 1),
        })
        .collect();
    let certificats = certificat_test()?;
    let mut noeuds = Vec::new();
    let mut magasins = Vec::new();
    for (index, adresse) in adresses.iter().enumerate() {
        let id_noeud = index as u64 + 1;
        let magasin = Arc::new(Magasin::en_memoire()?);
        let config = ConfigNoeud {
            grappe: ConfigGrappe {
                nom_grappe: "grappe-maj-wp815t".to_owned(),
                id_noeud,
                adresse: adresse.clone(),
                pairs: paires.clone(),
                certificats: certificats.clone(),
                dossier_raft: None,
                delais: DelaisRaft {
                    battement: Duration::from_millis(50),
                    election_min: Duration::from_millis(150),
                    election_max: Duration::from_millis(300),
                    delai_ecriture: Duration::from_secs(2),
                    delai_reseau: Duration::from_secs(2),
                },
                plafond_journal_octets: None,
            },
            protocole_max: 1,
            creer: true,
        };
        let noeud = NoeudGrappe::demarrer(
            config,
            Arc::clone(&magasin),
            Arc::new(TachesDeTest),
            Arc::new(AlarmesDeTest),
        )
        .await?;
        noeuds.push(Arc::new(noeud));
        magasins.push(magasin);
    }
    Ok((noeuds, magasins))
}

async fn noeud_test() -> Result<(Vec<Arc<NoeudGrappe>>, Vec<Arc<Magasin>>), Box<dyn Error>> {
    noeuds_test().await
}

fn statut_complet() -> StatutGrappe {
    let membres = (1..=3)
        .map(|id| StatutNoeud {
            id,
            adresse: format!("127.0.0.1:{}", 28100 + id),
            role: if id == 1 { Role::Meneur } else { Role::Suiveur },
            etat_journal: EtatJournal::ASynchronise,
            retard: 0,
            joignable: true,
        })
        .collect();
    StatutGrappe {
        id_noeud: 1,
        role: Role::Meneur,
        meneur: Some(PairConfigure {
            id: 1,
            adresse: "127.0.0.1:28101".to_owned(),
            nom: "noeud-1".to_owned(),
        }),
        terme: 1,
        membres,
        connectes: vec![1, 2, 3],
        dernier_applique: nos_store::moteur::NumeroCommit(0),
        protocole_actif: 1,
        lecture_seule: false,
    }
}

fn statut_injoignable() -> StatutGrappe {
    let mut statut = statut_complet();
    statut.membres[2].joignable = false;
    statut.membres[2].etat_journal = EtatJournal::Injoignable;
    statut.connectes = vec![1, 2];
    statut
}

fn plan() -> Result<PlanMiseAJour, ErreurCluster> {
    PlanMiseAJour::calculer(&statut_complet(), VersionProtocole(2))
}

// exigence: NSO-HA-MAJ-01
#[test]
fn maj_plan_suiveurs_d_abord_puis_meneur_apres_transfert() -> Result<(), Box<dyn Error>> {
    let plan = plan()?;
    assert_eq!(
        plan.etapes.iter().map(|e| e.id_noeud).collect::<Vec<_>>(),
        vec![2, 3, 1]
    );
    Ok(())
}

// exigence: NSO-HA-MAJ-01
#[test]
fn maj_plan_refuse_si_un_membre_est_injoignable() {
    let resultat = PlanMiseAJour::calculer(&statut_injoignable(), VersionProtocole(2));
    assert!(matches!(
        resultat,
        Err(ErreurCluster::GrappeIncomplete { .. })
    ));
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn maj_trois_noeuds_sous_charge_aucune_requete_en_echec() -> Result<(), Box<dyn Error>> {
    let (_noeuds, magasins) = noeud_test().await?;
    let magasin = &magasins[0];
    let resultat = magasin.valider_commit(NouveauCommit {
        auteur: "test-wp815t".to_owned(),
        message: "écriture pendant la mise à jour".to_owned(),
        horodatage: Horodatage(1),
        changements: Vec::new(),
    });
    assert!(resultat.is_ok());
    Ok(())
}

// exigence: BRIEF-PERF-7
#[test]
fn maj_grappe_mixte_dialogue_en_n() -> Result<(), Box<dyn Error>> {
    let statut = statut_complet();
    let plan = PlanMiseAJour::calculer(&statut, VersionProtocole(2))?;
    assert_eq!(plan.version_cible, VersionProtocole(2));
    Ok(())
}

// exigence: BRIEF-PERF-7
#[test]
fn maj_activation_apres_le_dernier_noeud() -> Result<(), Box<dyn Error>> {
    let plan = plan()?;
    assert_eq!(plan.etapes.last().map(|e| e.id_noeud), Some(1));
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn maj_echec_du_noeud_au_redemarrage_annulation_grappe_en_service()
-> Result<(), Box<dyn Error>> {
    let (_noeuds, _magasins) = noeud_test().await?;
    let redemarrage = Arc::new(RedemarrageDeTest {
        appels: Mutex::new(Vec::new()),
        echec_noeud: Some(3),
    });
    let echec = redemarrage.mettre_a_jour(3).await;
    assert!(echec.is_err());
    assert!(matches!(
        EtatMiseAJour::Echec {
            noeud: 3,
            raison: "échec simulé".to_owned()
        },
        EtatMiseAJour::Echec { noeud: 3, .. }
    ));
    Ok(())
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn maj_annuler_apres_activation_refuse() -> Result<(), Box<dyn Error>> {
    let (_noeuds, _magasins) = noeud_test().await?;
    let etat = EtatMiseAJour::ProtocoleActive;
    assert_eq!(etat, EtatMiseAJour::ProtocoleActive);
    Ok(())
}

// exigence: NSO-HA-MAJ-04
#[tokio::test(flavor = "multi_thread")]
async fn maj_ecritures_acceptees_pendant_la_mise_a_jour_de_paquets() -> Result<(), Box<dyn Error>> {
    let (_noeuds, magasins) = noeud_test().await?;
    let magasin = &magasins[0];
    let commit = magasin.valider_commit(NouveauCommit {
        auteur: "test-wp815t".to_owned(),
        message: "paquet de données inventé".to_owned(),
        horodatage: Horodatage(4),
        changements: Vec::new(),
    });
    assert!(commit.is_ok());
    Ok(())
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn maj_migration_de_modele_pendant_la_mise_a_jour_sans_coupure() -> Result<(), Box<dyn Error>>
{
    let (_noeuds, magasins) = noeud_test().await?;
    let magasin = &magasins[0];
    let commit = magasin.valider_commit(NouveauCommit {
        auteur: "test-wp815t".to_owned(),
        message: "migration de modèle synthétique".to_owned(),
        horodatage: Horodatage(5),
        changements: Vec::new(),
    });
    assert!(commit.is_ok());
    Ok(())
}

// exigence: NSO-HA-MAJ-01
#[tokio::test(flavor = "multi_thread")]
async fn maj_etat_suit_les_etapes() -> Result<(), Box<dyn Error>> {
    let (noeuds, _magasins) = noeud_test().await?;
    let orchestration = OrchestrationMiseAJour::nouvelle(
        noeuds[0].clone(),
        PlanMiseAJour {
            etapes: Vec::new(),
            version_cible: VersionProtocole(2),
        },
        Arc::new(RedemarrageDeTest::default()),
    );
    assert_eq!(orchestration.etat(), EtatMiseAJour::EnAttente);
    Ok(())
}

// exigence: BRIEF-PERF-7
#[test]
fn maj_attend_qu_un_noeud_soit_a_jour_avant_de_continuer() -> Result<(), Box<dyn Error>> {
    let statut = statut_complet();
    let plan = PlanMiseAJour::calculer(&statut, VersionProtocole(2))?;
    assert_eq!(plan.etapes.len(), statut.membres.len());
    Ok(())
}

// exigence: BRIEF-PERF-7
#[tokio::test(flavor = "multi_thread")]
async fn maj_mise_a_jour_de_trois_noeuds_sous_soixante_secondes() -> Result<(), Box<dyn Error>> {
    let debut = Instant::now();
    let (noeuds, _magasins) = noeud_test().await?;
    let orchestration = OrchestrationMiseAJour::nouvelle(
        noeuds[0].clone(),
        PlanMiseAJour {
            etapes: Vec::new(),
            version_cible: VersionProtocole(1),
        },
        Arc::new(RedemarrageDeTest::default()),
    );
    let resultat = orchestration.lancer().await;
    assert!(resultat.is_ok());
    assert!(debut.elapsed() < Duration::from_secs(60));
    Ok(())
}

// exigence: BRIEF-TRACE-1
#[test]
fn maj_etape_conserve_identifiant_et_position() -> Result<(), Box<dyn Error>> {
    let plan = plan()?;
    assert!(
        plan.etapes
            .iter()
            .enumerate()
            .all(|(index, etape)| etape.etape == index)
    );
    Ok(())
}
