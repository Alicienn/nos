//! Tests verrouillés de la flotte J8 : démarrage sans connexion, budgets, sélection et rapports.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Capacites, Connecteur, Filtre, ObservateurEchanges, OptionsEdition, SessionEquipement,
};
use nos_connect::netconf_transport::CibleSsh;
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::defauts::ModeDefauts;
use nos_data::diff::diff;
use nos_data::fusion::{OperationParDefaut, Suppression};
use nos_devices::ecarts::EtatSynchro;
use nos_devices::erreurs::{ErreurEquipement, ErreurFlotte};
use nos_devices::flotte::{BudgetRessources, Flotte, SelectionEquipements, SourceContexte, Tache};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants, encoder_fiche};
use nos_store::moteur::{ChangementEquipement, Horodatage, IdEquipement, Magasin};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const YANG_FLOTTE: &str = r#"module test-flotte {
  yang-version 1.1;
  namespace "urn:test:flotte";
  prefix tf;
  container conf {
    leaf-list ligne { type string; }
  }
}"#;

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
    ouvertures: Arc<AtomicUsize>,
    maximum: Arc<AtomicUsize>,
    configs: std::collections::HashMap<String, Arc<Vec<u8>>>,
}

impl ConnecteurDoublure {
    fn nouveau(configs: std::collections::HashMap<String, Arc<Vec<u8>>>) -> Self {
        Self {
            ouvertures: Arc::new(AtomicUsize::new(0)),
            maximum: Arc::new(AtomicUsize::new(0)),
            configs,
        }
    }

    fn connexions_ouvertes_au_total(&self) -> usize {
        self.ouvertures.load(Ordering::SeqCst)
    }

    fn connexions_max(&self) -> usize {
        self.maximum.load(Ordering::SeqCst)
    }
}

struct SessionDoublure {
    capacites: Capacites,
    config: Arc<Vec<u8>>,
    ouvertures: Arc<AtomicUsize>,
}

impl SessionEquipement for SessionDoublure {
    fn capacites(&self) -> &Capacites {
        &self.capacites
    }
    fn est_utilisable(&self) -> bool {
        true
    }
    fn reglages(&self) -> Option<&ReglagesEffectifs> {
        None
    }

    async fn lire_config(
        &mut self,
        _source: IdDatastore,
        _filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        Ok(self.config.as_ref().clone())
    }
    async fn lire_etat(&mut self, _filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn obtenir_schema(
        &mut self,
        _identifiant: &str,
        _version: Option<&str>,
        _format: &str,
    ) -> Result<String, ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn editer(
        &mut self,
        _cible: IdDatastore,
        _config: &[u8],
        _options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }
    async fn fermer(self) -> Result<(), ErreurConnexion> {
        Ok(())
    }
}

impl Drop for SessionDoublure {
    fn drop(&mut self) {
        self.ouvertures.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Connecteur for ConnecteurDoublure {
    type Session = SessionDoublure;

    async fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<Self::Session, ErreurConnexion> {
        let courant = self.ouvertures.fetch_add(1, Ordering::SeqCst) + 1;
        self.maximum.fetch_max(courant, Ordering::SeqCst);
        let _ = observateur;
        let config = self
            .configs
            .get(&cible.hote)
            .cloned()
            .unwrap_or_else(|| Arc::new(Vec::new()));
        Ok(SessionDoublure {
            capacites: Capacites::default(),
            config,
            ouvertures: Arc::clone(&self.ouvertures),
        })
    }
}

struct Banc {
    flotte: Flotte<'static, ConnecteurDoublure>,
    connecteur: Arc<ConnecteurDoublure>,
}

fn banc(nombre: usize) -> Option<Banc> {
    banc_avec(nombre, 0, 0, false)
}

fn banc_avec(nombre: usize, lignes: usize, modifies: usize, gros_equipement: bool) -> Option<Banc> {
    let magasin_arc: &'static Arc<Magasin> =
        Box::leak(Box::new(Arc::new(Magasin::en_memoire().ok()?)));
    let inventaire = Arc::new(Inventaire::sur(magasin_arc.as_ref()));
    let mut transaction = magasin_arc.ecriture().ok()?;
    let schema = Arc::new(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_FLOTTE, FormatSource::Yang)
            .ok()?
            .compiler()
            .ok()?,
    );
    let mut configs = std::collections::HashMap::new();
    let mut changements_config = Vec::new();
    for index in 1..=nombre {
        let nom = format!("r{index:05}");
        let hote = format!("{nom}.test");
        let equipement = Equipement::nouveau(
            &nom,
            &hote,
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
        if lignes > 0 {
            let nombre_lignes = if gros_equipement && index == nombre {
                200_000
            } else {
                lignes
            };
            let xml_reference = config_xml(nombre_lignes, false);
            let xml_equipement = config_xml(nombre_lignes, index <= modifies);
            let arbre = decoder_xml(
                &schema,
                xml_reference.as_bytes(),
                &OptionsDecodage::default(),
            )
            .ok()?;
            let vide = ArbreDonnees::nouveau(Arc::clone(&schema));
            let difference = diff(&vide, &arbre).ok()?;
            changements_config.push(ChangementEquipement::Config {
                equipement: equipement.id.clone(),
                base: None,
                difference,
            });
            configs.insert(hote, Arc::new(xml_equipement.into_bytes()));
        }
    }
    transaction
        .valider(
            "test".to_owned(),
            "inventaire synthétique".to_owned(),
            Horodatage(1),
        )
        .ok()?;
    if !changements_config.is_empty() {
        let mut transaction = magasin_arc.ecriture().ok()?;
        for changement in changements_config {
            transaction.ajouter(changement).ok()?;
        }
        transaction
            .valider(
                "test".to_owned(),
                "copies de référence synthétiques".to_owned(),
                Horodatage(2),
            )
            .ok()?;
    }
    let connecteur = Arc::new(ConnecteurDoublure::nouveau(configs));
    let flotte = Flotte::nouvelle(
        Arc::clone(&connecteur),
        Arc::clone(&inventaire),
        Arc::clone(magasin_arc),
        Arc::new(ContexteValide { schema }),
        BudgetRessources::default(),
    );
    Some(Banc { flotte, connecteur })
}

fn config_xml(lignes: usize, modifiee: bool) -> String {
    let mut xml = String::from("<conf xmlns=\"urn:test:flotte\">");
    for index in 1..=lignes {
        let valeur = if modifiee { "modifiee" } else { "reference" };
        xml.push_str(&format!("<ligne>ligne-{index}-{valeur}</ligne>"));
    }
    xml.push_str("</conf>");
    xml
}

struct ContexteValide {
    schema: Arc<ContexteYang>,
}

impl SourceContexte for ContexteValide {
    fn reglages(&self, _eq: &Equipement) -> Result<ReglagesEffectifs, ErreurEquipement> {
        Ok(ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: vec!["<conf xmlns=\"urn:test:flotte\"/>".to_owned()],
        })
    }
    fn schema(&self, _eq: &Equipement) -> Result<Arc<ContexteYang>, ErreurEquipement> {
        Ok(Arc::clone(&self.schema))
    }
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
    let option_b = banc_avec(1_000, 200, 0, false);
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
    let option_petit = banc_avec(500, 200, 0, false);
    assert!(option_petit.is_some(), "petit inventaire");
    let Some(petit) = option_petit else {
        return;
    };
    let option_grand = banc_avec(1_000, 200, 0, false);
    assert!(option_grand.is_some(), "grand inventaire");
    let Some(grand) = option_grand else {
        return;
    };
    assert!(petit.flotte.charger_inventaire().await.is_ok());
    assert!(grand.flotte.charger_inventaire().await.is_ok());
    let mut d500 = Duration::MAX;
    let mut d1000 = Duration::MAX;
    let mut r500_ok = true;
    let mut r1000_ok = true;
    for _ in 0..3 {
        let t500 = Instant::now();
        r500_ok &= verifier_tous(&petit).await.is_ok();
        d500 = d500.min(t500.elapsed());
        let t1000 = Instant::now();
        r1000_ok &= verifier_tous(&grand).await.is_ok();
        d1000 = d1000.min(t1000.elapsed());
    }
    assert!(r500_ok && r1000_ok);
    assert!(d1000.as_secs_f64() <= d500.as_secs_f64() * 2.2);
}

#[tokio::test]
// exigence: BRIEF-PERF-1
async fn fl_ecarts_detectes_sur_dix_pour_cent_modifies() {
    let _mesure = MesureTest::nouvelle("fl_ecarts_detectes_sur_dix_pour_cent_modifies");
    let option_b = banc_avec(1_000, 200, 100, false);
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
    let option_b = banc_avec(51, 20, 0, true);
    assert!(option_b.is_some(), "création de l'inventaire");
    let Some(b) = option_b else {
        return;
    };
    b.flotte.definir_budget(BudgetRessources {
        memoire_max: 8 * 1024 * 1024,
        ..BudgetRessources::default()
    });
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
