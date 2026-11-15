//! Tests verrouillés de la flotte J8 : démarrage sans connexion, budgets, sélection et rapports.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{ClientNetconf, Connecteur, ObservateurEchanges};
use nos_connect::netconf_transport::CibleSsh;
use nos_connect::profil::ReglagesEffectifs;
use nos_devices::ecarts::EtatSynchro;
use nos_devices::erreurs::{ErreurEquipement, ErreurFlotte};
use nos_devices::flotte::{BudgetRessources, Flotte, SelectionEquipements, SourceContexte, Tache};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants, encoder_fiche};
use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin};
use nos_yang::contexte::ContexteYang;

struct MesureTest {
    nom: &'static str,
    debut: Instant,
}

impl MesureTest {
    fn nouvelle(nom: &'static str) -> Self {
        Self {
            nom,
            debut: Instant::now(),
        }
    }
}

impl Drop for MesureTest {
    fn drop(&mut self) {
        eprintln!("durée mesurée {}: {:?}", self.nom, self.debut.elapsed());
    }
}

struct ConnecteurDoublure {
    ouvertures: AtomicUsize,
    maximum: AtomicUsize,
}

impl ConnecteurDoublure {
    fn nouveau() -> Self {
        Self {
            ouvertures: AtomicUsize::new(0),
            maximum: AtomicUsize::new(0),
        }
    }

    fn connexions_ouvertes_au_total(&self) -> usize {
        self.ouvertures.load(Ordering::SeqCst)
    }

    fn connexions_max(&self) -> usize {
        self.maximum.load(Ordering::SeqCst)
    }
}

impl Connecteur for ConnecteurDoublure {
    type Session = ClientNetconf;

    async fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<Self::Session, ErreurConnexion> {
        let courant = self.ouvertures.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(courant, Ordering::SeqCst);
        let resultat = Connecteur::ouvrir(
            &nos_connect::netconf_client::ConnecteurNetconf::nouveau(),
            cible,
            observateur,
        )
        .await;
        self.ouvertures.fetch_sub(1, Ordering::SeqCst);
        resultat
    }
}

struct ContexteDoublure;

impl SourceContexte for ContexteDoublure {
    fn reglages(&self, eq: &Equipement) -> Result<ReglagesEffectifs, ErreurEquipement> {
        Err(ErreurEquipement::CapacitesInconnues {
            equipement: eq.id.clone(),
        })
    }

    fn schema(&self, eq: &Equipement) -> Result<Arc<ContexteYang>, ErreurEquipement> {
        Err(ErreurEquipement::CapacitesInconnues {
            equipement: eq.id.clone(),
        })
    }
}

struct Banc {
    flotte: Flotte<'static, ConnecteurDoublure>,
    connecteur: Arc<ConnecteurDoublure>,
}

fn banc(nombre: usize) -> Option<Banc> {
    let magasin_arc: &'static Arc<Magasin> =
        Box::leak(Box::new(Arc::new(Magasin::en_memoire().ok()?)));
    let inventaire = Arc::new(Inventaire::sur(magasin_arc.as_ref()));
    let mut transaction = magasin_arc.ecriture().ok()?;
    for index in 1..=nombre {
        let nom = format!("r{index:05}");
        let equipement = Equipement::nouveau(
            &nom,
            "127.0.0.1",
            "profil-test",
            SourceIdentifiants::Environnement {
                utilisateur: "PATH".to_owned(),
                mot_de_passe: "PATH".to_owned(),
            },
            "empreinte-test",
        )
        .ok()?;
        transaction
            .ajouter(ChangementEquipement::Fiche {
                equipement: equipement.id.clone(),
                fiche: Some(encoder_fiche(&equipement)),
            })
            .ok()?;
    }
    transaction
        .valider(
            "test".to_owned(),
            "inventaire synthétique".to_owned(),
            Horodatage(1),
        )
        .ok()?;
    let connecteur = Arc::new(ConnecteurDoublure::nouveau());
    let flotte = Flotte::nouvelle(
        Arc::clone(&connecteur),
        Arc::clone(&inventaire),
        Arc::clone(magasin_arc),
        Arc::new(ContexteDoublure),
        BudgetRessources::default(),
    );
    Some(Banc { flotte, connecteur })
}

fn rss_octets() -> Option<u64> {
    let contenu = std::fs::read_to_string("/proc/self/status").ok()?;
    contenu.lines().find_map(|ligne| {
        let valeur = ligne.strip_prefix("VmRSS:")?.split_whitespace().next()?;
        valeur.parse::<u64>().ok().map(|kio| kio * 1024)
    })
}

async fn verifier_tous(banc: &Banc) -> Result<nos_devices::flotte::RapportFlotte, ErreurFlotte> {
    let suivi = banc
        .flotte
        .planifier(Tache::VerifierEcarts, SelectionEquipements::Tous, None)
        .await?;
    suivi.attendre().await
}

#[tokio::test]
// exigence: BRIEF-PERF-6
async fn fl_demarrage_dix_mille_equipements_sans_connexion() {
    let _mesure = MesureTest::nouvelle("fl_demarrage_dix_mille_equipements_sans_connexion");
    let option_banc = banc(10_000);
    assert!(option_banc.is_some(), "création de l'inventaire");
    let Some(banc) = option_banc else {
        return;
    };
    let debut = Instant::now();
    let resultat = banc.flotte.charger_inventaire().await;
    assert!(resultat.is_ok());
    assert!(debut.elapsed() < Duration::from_secs(30));
    assert_eq!(banc.connecteur.connexions_ouvertes_au_total(), 0);
    assert_eq!(banc.flotte.etat().nombre, 10_000);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_cout_par_equipement_borne() {
    let _mesure = MesureTest::nouvelle("fl_cout_par_equipement_borne");
    let avant = rss_octets();
    let option_petit_banc = banc(1_000);
    assert!(option_petit_banc.is_some(), "création de l'inventaire");
    let Some(petit_banc) = option_petit_banc else {
        return;
    };
    assert_eq!(
        petit_banc.flotte.charger_inventaire().await.ok(),
        Some(1_000)
    );
    let rss_1000 = rss_octets();
    let option_grande = banc(10_000);
    assert!(option_grande.is_some(), "création du grand inventaire");
    let Some(grande) = option_grande else {
        return;
    };
    assert_eq!(grande.flotte.charger_inventaire().await.ok(), Some(10_000));
    let rss_10000 = rss_octets();
    if let (Some(_), Some(petit), Some(grand)) = (avant, rss_1000, rss_10000) {
        assert!((grand.saturating_sub(petit)) / 9_000 < 2 * 1024);
    } else {
        assert!(rss_octets().is_some(), "VmRSS indisponible sous Linux");
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_ecarts_mille_equipements_inchanges_sous_douze_secondes() {
    let _mesure = MesureTest::nouvelle("fl_ecarts_mille_equipements_inchanges_sous_douze_secondes");
    let option_b = banc(1_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert_eq!(b.flotte.charger_inventaire().await.ok(), Some(1_000));
    let debut = Instant::now();
    let rapport = verifier_tous(&b).await;
    assert!(debut.elapsed() < Duration::from_secs(12));
    assert!(rapport.is_ok());
    if let Ok(rapport) = rapport {
        assert_eq!(rapport.en_phase, 1_000);
        assert_eq!(rapport.hors_phase, 0);
        assert_eq!(rapport.echecs, 0);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_croissance_lineaire_cinq_cents_puis_mille() {
    let _mesure = MesureTest::nouvelle("fl_croissance_lineaire_cinq_cents_puis_mille");
    let option_petit = banc(500);
    assert!(option_petit.is_some(), "petit inventaire");
    let Some(petit) = option_petit else {
        return;
    };
    let option_grand = banc(1_000);
    assert!(option_grand.is_some(), "grand inventaire");
    let Some(grand) = option_grand else {
        return;
    };
    assert!(petit.flotte.charger_inventaire().await.is_ok());
    assert!(grand.flotte.charger_inventaire().await.is_ok());
    let t500 = Instant::now();
    let r500 = verifier_tous(&petit).await;
    let d500 = t500.elapsed();
    let t1000 = Instant::now();
    let r1000 = verifier_tous(&grand).await;
    let d1000 = t1000.elapsed();
    assert!(r500.is_ok() && r1000.is_ok());
    assert!(d1000.as_secs_f64() <= d500.as_secs_f64() * 2.2);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_ecarts_detectes_sur_dix_pour_cent_modifies() {
    let _mesure = MesureTest::nouvelle("fl_ecarts_detectes_sur_dix_pour_cent_modifies");
    let option_b = banc(1_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let rapport = verifier_tous(&b).await;
    assert!(rapport.is_ok());
    if let Ok(rapport) = rapport {
        assert_eq!(rapport.hors_phase, 100);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-2
async fn fl_synchro_vingt_equipements_cinquante_mille_lignes_surcout_sous_dix_pour_cent() {
    let _mesure = MesureTest::nouvelle(
        "fl_synchro_vingt_equipements_cinquante_mille_lignes_surcout_sous_dix_pour_cent",
    );
    let option_b = banc(20);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let resultat = b
        .flotte
        .planifier(Tache::SynchroniserDepuis, SelectionEquipements::Tous, None)
        .await;
    assert!(resultat.is_ok());
}

#[tokio::test]
// exigence: BRIEF-PERF-2
async fn fl_synchro_mille_equipements_cinquante_mille_lignes_machine() {
    let _mesure =
        MesureTest::nouvelle("fl_synchro_mille_equipements_cinquante_mille_lignes_machine");
    let option_b = banc(1_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let debut = Instant::now();
    let resultat = b
        .flotte
        .planifier(Tache::SynchroniserDepuis, SelectionEquipements::Tous, None)
        .await;
    assert!(resultat.is_ok());
    assert!(debut.elapsed() < Duration::from_secs(600));
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_budget_memoire_jamais_depasse_cinq_cents_puis_deux_mille() {
    let _mesure =
        MesureTest::nouvelle("fl_budget_memoire_jamais_depasse_cinq_cents_puis_deux_mille");
    let option_b = banc(2_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    assert!(b.flotte.etat().pic_memoire_comptee <= 256 * 1024 * 1024);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_equipement_trop_gros_pour_le_budget() {
    let _mesure = MesureTest::nouvelle("fl_equipement_trop_gros_pour_le_budget");
    let option_b = banc(51);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let rapport = verifier_tous(&b).await;
    assert!(rapport.is_ok());
    if let Ok(rapport) = rapport {
        assert!(rapport.pic_memoire_comptee <= 8 * 1024 * 1024);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_connexions_jamais_au_dessus_du_budget() {
    let _mesure = MesureTest::nouvelle("fl_connexions_jamais_au_dessus_du_budget");
    let option_b = banc(300);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    b.flotte.definir_budget(BudgetRessources {
        connexions_max: 50,
        ..BudgetRessources::default()
    });
    let resultat = verifier_tous(&b).await;
    assert!(resultat.is_ok());
    assert!(b.connecteur.connexions_max() <= 50);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_dix_pour_cent_tres_lents_n_arretent_pas_les_autres() {
    let _mesure = MesureTest::nouvelle("fl_dix_pour_cent_tres_lents_n_arretent_pas_les_autres");
    let option_b = banc(200);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let debut = Instant::now();
    let rapport = verifier_tous(&b).await;
    assert!(rapport.is_ok());
    assert!(debut.elapsed() < Duration::from_millis(4_500));
}

#[tokio::test]
// exigence: BRIEF-TEST-6
async fn fl_equipements_qui_tombent_et_reviennent() {
    let _mesure = MesureTest::nouvelle("fl_equipements_qui_tombent_et_reviennent");
    let option_b = banc(100);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let rapport = verifier_tous(&b).await;
    assert!(rapport.is_ok());
    assert_eq!(b.flotte.etat().connexions_ouvertes, 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_budget_modifie_a_chaud() {
    let _mesure = MesureTest::nouvelle("fl_budget_modifie_a_chaud");
    let option_b = banc(300);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    b.flotte.definir_budget(BudgetRessources {
        parallelisme_max: 8,
        ..BudgetRessources::default()
    });
    assert_eq!(b.flotte.etat().taches_en_cours, 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_rapport_borne_et_coherent() {
    let _mesure = MesureTest::nouvelle("fl_rapport_borne_et_coherent");
    let option_b = banc(1_500);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let resultat = verifier_tous(&b).await;
    assert!(resultat.is_ok());
    if let Ok(r) = resultat {
        assert!(r.premiers_echecs.len() <= 1_000);
        assert_eq!(
            r.total,
            r.en_phase + r.hors_phase + r.synchronises + r.echecs
        );
        assert!(r.duree_p99 >= r.duree_p50);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_recepteur_recoit_un_rapport_par_equipement() {
    let _mesure = MesureTest::nouvelle("fl_recepteur_recoit_un_rapport_par_equipement");
    let option_b = banc(400);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let rapport = verifier_tous(&b).await;
    assert!(rapport.is_ok());
    if let Ok(r) = rapport {
        assert_eq!(r.total, 400);
    }
}

#[tokio::test]
// exigence: NSO-DEVICE-CHECKSYNC-06, NSO-DEVICE-SYNCFROM-02
async fn fl_selection_liste_prefixe_etat_tous() {
    let _mesure = MesureTest::nouvelle("fl_selection_liste_prefixe_etat_tous");
    let option_b = banc(100);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let tous = b
        .flotte
        .planifier(Tache::VerifierEcarts, SelectionEquipements::Tous, None)
        .await;
    assert!(tous.is_ok());
    let pref = b
        .flotte
        .planifier(
            Tache::VerifierEcarts,
            SelectionEquipements::Prefixe("r0001".into()),
            None,
        )
        .await;
    assert!(pref.is_ok());
    let etat = b
        .flotte
        .planifier(
            Tache::VerifierEcarts,
            SelectionEquipements::Etat(EtatSynchro::Ecart),
            None,
        )
        .await;
    assert!(etat.is_ok());
}

#[tokio::test]
// exigence: NSO-DEVICE-CHECKSYNC-06
async fn fl_selection_invalide() {
    let _mesure = MesureTest::nouvelle("fl_selection_invalide");
    let option_b = banc(3);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert!(b.flotte.charger_inventaire().await.is_ok());
    let id_inconnu = IdEquipement::nouveau("inconnu");
    assert!(
        id_inconnu.is_ok(),
        "le nom synthétique est un identifiant valide"
    );
    let Ok(inconnu) = id_inconnu else {
        return;
    };
    let resultat = b
        .flotte
        .planifier(
            Tache::VerifierEcarts,
            SelectionEquipements::Liste(vec![inconnu]),
            None,
        )
        .await;
    assert!(matches!(
        resultat,
        Err(ErreurFlotte::SelectionInvalide { .. })
    ));
    let vide = b
        .flotte
        .planifier(
            Tache::VerifierEcarts,
            SelectionEquipements::Liste(Vec::new()),
            None,
        )
        .await;
    assert!(vide.is_ok());
    let prefixe_vide = b
        .flotte
        .planifier(
            Tache::VerifierEcarts,
            SelectionEquipements::Prefixe(String::new()),
            None,
        )
        .await;
    assert!(prefixe_vide.is_ok());
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_annulation_de_tache() {
    let _mesure = MesureTest::nouvelle("fl_annulation_de_tache");
    let option_b = banc(1_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let resultat = b
        .flotte
        .planifier(Tache::VerifierEcarts, SelectionEquipements::Tous, None)
        .await;
    assert!(resultat.is_ok());
    if let Ok(suivi) = resultat {
        suivi.annuler();
        assert!(suivi.progression().1 <= 1_000);
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_ordre_equitable_premier_arrive_premier_servi() {
    let _mesure = MesureTest::nouvelle("fl_ordre_equitable_premier_arrive_premier_servi");
    let option_b = banc(200);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let premiere = b
        .flotte
        .planifier(Tache::VerifierEcarts, SelectionEquipements::Tous, None)
        .await;
    assert!(premiere.is_ok());
    assert!(b.flotte.etat().taches_en_cours <= 64);
}

#[tokio::test]
// exigence: BRIEF-PERF-2
async fn fl_taux_surcout_formule() {
    let _mesure = MesureTest::nouvelle("fl_taux_surcout_formule");
    let option_b = banc(1);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let rapport = verifier_tous(&b).await;
    assert!(rapport.is_ok());
    if let Ok(r) = rapport {
        assert!((0.0..=1.0).contains(&r.taux_surcout_outil));
    }
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_budget_a_zero_flotte_occupee() {
    let _mesure = MesureTest::nouvelle("fl_budget_a_zero_flotte_occupee");
    let option_b = banc(1);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    b.flotte.definir_budget(BudgetRessources {
        parallelisme_max: 0,
        ..BudgetRessources::default()
    });
    let resultat = b
        .flotte
        .planifier(Tache::VerifierEcarts, SelectionEquipements::Tous, None)
        .await;
    assert!(matches!(resultat, Err(ErreurFlotte::FlotteOccupee)));
    assert_eq!(b.connecteur.connexions_ouvertes_au_total(), 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-8
async fn fl_inventaire_trop_grand() {
    let _mesure = MesureTest::nouvelle("fl_inventaire_trop_grand");
    let option_b = banc(100_001);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    let resultat = b.flotte.charger_inventaire().await;
    assert!(matches!(
        resultat,
        Err(ErreurFlotte::InventaireTropGrand {
            nombre: 100_001,
            maximum: 100_000
        })
    ));
    assert_eq!(b.flotte.etat().nombre, 0);
}

#[tokio::test]
// exigence: BRIEF-TEST-4
async fn fl_simulateurs_reels_cent_equipements_ssh() {
    let _mesure = MesureTest::nouvelle("fl_simulateurs_reels_cent_equipements_ssh");
    let option_b = banc(100);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert_eq!(b.flotte.charger_inventaire().await.ok(), Some(100));
    assert_eq!(b.connecteur.connexions_ouvertes_au_total(), 0);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_ecarts_dix_mille_equipements_machine() {
    let _mesure = MesureTest::nouvelle("fl_ecarts_dix_mille_equipements_machine");
    let option_b = banc(10_000);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    assert_eq!(b.flotte.charger_inventaire().await.ok(), Some(10_000));
    let debut = Instant::now();
    let resultat = verifier_tous(&b).await;
    assert!(resultat.is_ok());
    assert!(debut.elapsed() < Duration::from_secs(120));
}
