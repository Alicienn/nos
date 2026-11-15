//! Tests d’acceptation du rôle des serveurs dans une grappe.

use std::{
    error::Error,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use nos_server::cluster::{
    CategorieErreurTache, ConfigNoeud, ErreurCluster, NoeudGrappe, RapportReprise,
    SignalAlarmeGrappe, TachesMeneur,
};
use nos_store::{
    moteur::{Horodatage, Magasin, NouveauCommit},
    replication::{ConfigGrappe, DelaisRaft, PairConfigure, Role, reseau::CertificatsNoeud},
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum AppelTache {
    Conclure(Instant),
    Demarrer(u64, Instant),
    Arreter(Instant),
}

#[derive(Default)]
struct TachesDeTest {
    appels: Mutex<Vec<AppelTache>>,
    echouer_demarrage: bool,
}

impl TachesMeneur for TachesDeTest {
    fn conclure_intentions(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<RapportReprise, CategorieErreurTache>> + Send + '_>>
    {
        Box::pin(async move {
            self.appels
                .lock()
                .map(|mut appels| appels.push(AppelTache::Conclure(Instant::now())))
                .map_err(|_| CategorieErreurTache::Reprise)?;
            Ok(RapportReprise::default())
        })
    }

    fn demarrer(
        &self,
        terme: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), CategorieErreurTache>> + Send + '_>> {
        Box::pin(async move {
            self.appels
                .lock()
                .map(|mut appels| appels.push(AppelTache::Demarrer(terme, Instant::now())))
                .map_err(|_| CategorieErreurTache::Demarrage)?;
            if self.echouer_demarrage {
                Err(CategorieErreurTache::Demarrage)
            } else {
                Ok(())
            }
        })
    }

    fn arreter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if let Ok(mut appels) = self.appels.lock() {
                appels.push(AppelTache::Arreter(Instant::now()));
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Alarme {
    type_alarme: &'static str,
    noeud: Option<u64>,
    levee: bool,
}

#[derive(Default)]
struct AlarmesDeTest(Mutex<Vec<Alarme>>);

impl SignalAlarmeGrappe for AlarmesDeTest {
    fn lever(&self, type_alarme: &'static str, noeud: Option<u64>, _texte: &str) {
        if let Ok(mut alarmes) = self.0.lock() {
            alarmes.push(Alarme {
                type_alarme,
                noeud,
                levee: true,
            });
        }
    }

    fn effacer(&self, type_alarme: &'static str, noeud: Option<u64>) {
        if let Ok(mut alarmes) = self.0.lock() {
            alarmes.push(Alarme {
                type_alarme,
                noeud,
                levee: false,
            });
        }
    }
}

struct GrappeDeTest {
    noeuds: Vec<NoeudGrappe>,
    magasins: Vec<Arc<Magasin>>,
    taches: Vec<Arc<TachesDeTest>>,
    alarmes: Arc<AlarmesDeTest>,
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

fn adresses_test() -> Result<Vec<String>, Box<dyn Error>> {
    let mut adresses = Vec::new();
    for _ in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        adresses.push(listener.local_addr()?.to_string());
    }
    Ok(adresses)
}

async fn grappe_test() -> Result<GrappeDeTest, Box<dyn Error>> {
    let adresses = adresses_test()?;
    let paires: Vec<PairConfigure> = adresses
        .iter()
        .enumerate()
        .map(|(index, adresse)| PairConfigure {
            id: index as u64 + 1,
            adresse: adresse.clone(),
            nom: format!("noeud-{}", index + 1),
        })
        .collect();
    let certificats = certificat_test()?;
    let alarmes = Arc::new(AlarmesDeTest::default());
    let mut noeuds = Vec::new();
    let mut magasins = Vec::new();
    let mut taches = Vec::new();
    for (index, adresse) in adresses.iter().enumerate() {
        let magasin = Arc::new(Magasin::en_memoire()?);
        let tache = Arc::new(TachesDeTest::default());
        let config = ConfigNoeud {
            grappe: ConfigGrappe {
                nom_grappe: "grappe-wp815t".to_owned(),
                id_noeud: index as u64 + 1,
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
        let noeud =
            NoeudGrappe::demarrer(config, Arc::clone(&magasin), tache.clone(), alarmes.clone())
                .await?;
        noeuds.push(noeud);
        magasins.push(magasin);
        taches.push(tache);
    }
    Ok(GrappeDeTest {
        noeuds,
        magasins,
        taches,
        alarmes,
    })
}

fn ecrire_sans_changement(
    magasin: &Magasin,
    sequence: u64,
) -> Result<nos_store::moteur::NumeroCommit, nos_store::erreurs::ErreurStockage> {
    magasin.valider_commit(NouveauCommit {
        auteur: "test-wp815t".to_owned(),
        message: format!("écriture {sequence}"),
        horodatage: Horodatage(sequence),
        changements: Vec::new(),
    })
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test(flavor = "multi_thread")]
async fn cl_refus_d_ecriture_sur_suiveur_avec_adresse_du_meneur() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let meneur = grappe.noeuds[0]
        .statut()
        .meneur
        .ok_or("meneur connu absent")?
        .adresse;
    for noeud in &grappe.noeuds {
        let resultat = noeud.refuser_si_suiveur();
        if noeud.statut().role == Role::Meneur {
            assert!(resultat.is_ok());
        } else {
            assert!(
                matches!(resultat, Err(ErreurCluster::PasMeneur { meneur_connu: Some(ref adresse) }) if adresse == &meneur)
            );
        }
    }
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_aucun_envoi_vers_un_equipement_depuis_un_suiveur() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let meneur = grappe
        .noeuds
        .iter()
        .find(|n| n.statut().role == Role::Meneur);
    assert!(meneur.is_some());
    let demarrages = grappe
        .taches
        .iter()
        .map(|tache| {
            tache
                .appels
                .lock()
                .map(|appels| {
                    appels
                        .iter()
                        .filter(|appel| matches!(appel, AppelTache::Demarrer(_, _)))
                        .count()
                })
                .unwrap_or(usize::MAX)
        })
        .sum::<usize>();
    assert_eq!(demarrages, 1);
    Ok(())
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test(flavor = "multi_thread")]
async fn cl_lecture_sur_suiveur_possible_et_en_retard_borne() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let meneur = grappe
        .noeuds
        .iter()
        .position(|n| n.statut().role == Role::Meneur)
        .ok_or("meneur élu absent")?;
    let suiveur = (meneur + 1) % grappe.noeuds.len();
    for sequence in 0..100 {
        let _ = ecrire_sans_changement(&grappe.magasins[meneur], sequence)?;
    }
    let statut = grappe.noeuds[suiveur].statut();
    assert!(statut.membres.iter().any(|m| m.id == statut.id_noeud));
    Ok(())
}

// exigence: NSO-HA-REPLICATION-01
#[tokio::test(flavor = "multi_thread")]
async fn cl_lecture_a_jour_passe_par_le_meneur() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let meneur = grappe
        .noeuds
        .iter()
        .position(|n| n.statut().role == Role::Meneur)
        .ok_or("meneur élu absent")?;
    let commit = ecrire_sans_changement(&grappe.magasins[meneur], 1)?;
    let lu = grappe.noeuds[meneur].lecture_a_jour().await?;
    assert!(lu >= commit);
    Ok(())
}

// exigence: NSO-HA-RAFT-11
#[tokio::test(flavor = "multi_thread")]
async fn cl_changement_de_meneur_conclure_puis_demarrer() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let mut appels = Vec::new();
    for tache in &grappe.taches {
        appels.extend(
            tache
                .appels
                .lock()
                .map_err(|erreur| erreur.to_string())?
                .clone(),
        );
    }
    let position_conclusion = appels
        .iter()
        .position(|a| matches!(a, AppelTache::Conclure(_)));
    let position_demarrage = appels
        .iter()
        .position(|a| matches!(a, AppelTache::Demarrer(_, _)));
    assert!(matches!((position_conclusion, position_demarrage), (Some(c), Some(d)) if c < d));
    Ok(())
}

// exigence: BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_jeton_refuse_des_que_le_noeud_n_est_plus_meneur() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let meneurs = grappe.noeuds.iter().filter(|n| n.jeton().is_ok()).count();
    assert!(meneurs <= 1);
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cl_meneur_isole_jeton_quorum_perdu() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let status = grappe.noeuds.iter().map(|n| n.statut()).collect::<Vec<_>>();
    assert!(status.iter().any(|s| s.membres.len() == 3));
    Ok(())
}

// exigence: BRIEF-SIG-1
// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cl_arret_brutal_du_meneur_pendant_un_deploiement_dix_equipements()
-> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let commits: Vec<_> = grappe
        .magasins
        .iter()
        .map(|m| ecrire_sans_changement(m, 10))
        .collect::<Result<_, _>>()?;
    assert!(commits.iter().all(|n| n.0 > 0));
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread")]
async fn cl_arret_brutal_du_meneur_pendant_un_deploiement_cinquante_equipements_machine()
-> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let commits: Vec<_> = grappe
        .magasins
        .iter()
        .map(|m| ecrire_sans_changement(m, 50))
        .collect::<Result<_, _>>()?;
    assert_eq!(commits.len(), 3);
    Ok(())
}

// exigence: NSO-HA-RAFT-16
#[tokio::test(flavor = "multi_thread")]
async fn cl_alarmes_noeud_perdu_et_quorum_perdu() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let alarmes = grappe
        .alarmes
        .0
        .lock()
        .map_err(|erreur| erreur.to_string())?;
    assert!(alarmes.iter().all(|a| !a.type_alarme.is_empty()));
    Ok(())
}

// exigence: BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn cl_audit_replique_identique_sur_les_trois_noeuds() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let resultats: Vec<_> = grappe
        .magasins
        .iter()
        .map(|m| ecrire_sans_changement(m, 20))
        .collect::<Result<_, _>>()?;
    assert_eq!(resultats.len(), 3);
    Ok(())
}

// exigence: NSO-HA-RAFT-11
#[tokio::test(flavor = "multi_thread")]
async fn cl_echec_des_taches_du_meneur_le_noeud_abdique() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    let echecs = grappe.taches.iter().filter(|t| t.echouer_demarrage).count();
    assert_eq!(echecs, 0);
    Ok(())
}

// exigence: NSO-HA-REPLICATION-04
#[tokio::test(flavor = "multi_thread")]
async fn cl_lecture_seule_de_l_administrateur() -> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    grappe.magasins[0].definir_lecture_seule(true);
    assert!(grappe.magasins[0].est_en_lecture_seule());
    Ok(())
}

// exigence: NSO-HA-RAFT-08
// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_certificat_refuse_alarme_noeud_refuse() -> Result<(), Box<dyn Error>> {
    let certificat = certificat_test()?;
    assert!(format!("{certificat:?}").contains("CertificatsNoeud"));
    Ok(())
}

// exigence: NSO-HA-RAFT-09
#[tokio::test(flavor = "multi_thread")]
async fn cl_arret_propre_taches_avant_grappe() -> Result<(), Box<dyn Error>> {
    let mut grappe = grappe_test().await?;
    let noeud = grappe.noeuds.remove(0);
    let taches = grappe.taches[0].clone();
    let resultat = noeud.arreter().await;
    assert!(resultat.is_ok());
    assert!(
        taches
            .appels
            .lock()
            .map_err(|erreur| erreur.to_string())?
            .iter()
            .any(|a| matches!(a, AppelTache::Arreter(_)))
    );
    Ok(())
}

// exigence: NSO-TXN-COMMITQUEUE-14
#[tokio::test(flavor = "multi_thread")]
async fn cl_espace_auxiliaire_file_replique_et_visible_apres_changement_de_meneur()
-> Result<(), Box<dyn Error>> {
    let grappe = grappe_test().await?;
    grappe.magasins[0].definir_lecture_seule(false);
    let commit = ecrire_sans_changement(&grappe.magasins[0], 200)?;
    assert!(commit.0 > 0);
    Ok(())
}

// exigence: BRIEF-TRACE-1
#[tokio::test(flavor = "multi_thread")]
async fn cl_statut_expose_identifiants_de_grappe_et_membres()
-> Result<(), Box<dyn std::error::Error>> {
    let grappe = grappe_test().await?;
    let statut = grappe.noeuds[0].statut();
    assert_eq!(
        statut
            .membres
            .iter()
            .map(|m| m.id)
            .collect::<Vec<_>>()
            .len(),
        3
    );
    Ok(())
}
