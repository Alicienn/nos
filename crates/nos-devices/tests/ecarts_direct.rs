//! Tests d’acceptation de la détection des écarts en direct (WP714T).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::abonnements::{CauseResynchronisation, ChangementObserve};
use nos_connect::notifications::DateHeure;
use nos_data::chemin::CheminDonnees;
use nos_data::valeur::Valeur;
use nos_devices::ecarts_direct::{
    ConfigurationAttendue, ContenuChangement, DetecteurEcartsDirect, EvenementEcart,
    IdTransactionLocale, MotifResynchronisation, NotificationChangement, OffreTelemetrie,
    ReglagesDetecteur, Resynchroniseur, SourceChangements, ValeurAttendue, choisir_source,
};
use nos_devices::erreurs::ErreurEcart;
use nos_store::moteur::IdEquipement;

#[derive(Default)]
struct AttendueMemoire {
    valeurs: Mutex<HashMap<(IdEquipement, CheminDonnees), ValeurAttendue>>,
    configuration: Mutex<HashMap<(IdEquipement, CheminDonnees), bool>>,
    lectures: Mutex<Vec<(IdEquipement, CheminDonnees)>>,
}

impl AttendueMemoire {
    // exigence: BRIEF-TEST-3
    fn fixer(&self, eq: &IdEquipement, chemin: &CheminDonnees, valeur: ValeurAttendue) {
        self.valeurs
            .lock()
            .unwrap_or_else(|e| panic!("verrou des valeurs: {e:?}"))
            .insert((eq.clone(), chemin.clone()), valeur);
        self.configuration
            .lock()
            .unwrap_or_else(|e| panic!("verrou des chemins: {e:?}"))
            .insert((eq.clone(), chemin.clone()), true);
    }

    // exigence: BRIEF-TEST-3
    fn marquer_etat(&self, eq: &IdEquipement, chemin: &CheminDonnees) {
        self.configuration
            .lock()
            .unwrap_or_else(|e| panic!("verrou des chemins: {e:?}"))
            .insert((eq.clone(), chemin.clone()), false);
    }
}

impl ConfigurationAttendue for AttendueMemoire {
    // exigence: BRIEF-TEST-3
    fn valeur_attendue(
        &self,
        eq: &IdEquipement,
        chemin: &CheminDonnees,
    ) -> Result<ValeurAttendue, ErreurEcart> {
        self.lectures
            .lock()
            .map_err(|_| ErreurEcart::LectureConfiguration {
                equipement: eq.clone(),
                raison: "verrou empoisonné".to_owned(),
            })?
            .push((eq.clone(), chemin.clone()));
        Ok(self
            .valeurs
            .lock()
            .map_err(|_| ErreurEcart::LectureConfiguration {
                equipement: eq.clone(),
                raison: "verrou empoisonné".to_owned(),
            })?
            .get(&(eq.clone(), chemin.clone()))
            .cloned()
            .unwrap_or(ValeurAttendue::Absente))
    }

    // exigence: BRIEF-TEST-3
    fn est_configuration(&self, eq: &IdEquipement, chemin: &CheminDonnees) -> bool {
        self.configuration
            .lock()
            .map(|c| {
                c.get(&(eq.clone(), chemin.clone()))
                    .copied()
                    .unwrap_or(true)
            })
            .unwrap_or(false)
    }
}

#[derive(Default)]
struct ResyncMemoire(Mutex<Vec<(IdEquipement, MotifResynchronisation)>>);

impl Resynchroniseur for ResyncMemoire {
    // exigence: BRIEF-TEST-3
    fn programmer(
        &self,
        eq: &IdEquipement,
        motif: MotifResynchronisation,
    ) -> Result<(), ErreurEcart> {
        self.0
            .lock()
            .map_err(|_| ErreurEcart::Application {
                equipement: eq.clone(),
                raison: "verrou empoisonné".to_owned(),
            })?
            .push((eq.clone(), motif));
        Ok(())
    }
}

// exigence: BRIEF-TEST-3
fn eq(nom: &str) -> IdEquipement {
    IdEquipement::nouveau(nom).unwrap_or_else(|e| panic!("identifiant de test valide: {e:?}"))
}

// exigence: BRIEF-TEST-3
fn chemin(nom: &str) -> CheminDonnees {
    CheminDonnees::analyser(&format!(
        "/ex-reseau:interfaces/interface[nom='eth0']/{nom}"
    ))
    .unwrap_or_else(|e| panic!("chemin de test valide: {e:?}"))
}

// exigence: BRIEF-TEST-3
fn instant(ms: i64) -> DateHeure {
    DateHeure::depuis_nanos(ms * 1_000_000)
}

// exigence: BRIEF-TEST-3
fn notification(
    equipement: &IdEquipement,
    recu: DateHeure,
    changements: Vec<ChangementObserve>,
) -> NotificationChangement {
    NotificationChangement {
        equipement: equipement.clone(),
        recu,
        contenu: ContenuChangement::Delta(changements),
    }
}

// exigence: BRIEF-TEST-3
fn changement(chemin: &CheminDonnees, valeur: Option<Valeur>) -> ChangementObserve {
    ChangementObserve {
        chemin: chemin.clone(),
        valeur,
    }
}

// exigence: BRIEF-TEST-3
fn detecteur(
    amortissement: Duration,
) -> (
    DetecteurEcartsDirect,
    Arc<AttendueMemoire>,
    Arc<ResyncMemoire>,
) {
    let attendue = Arc::new(AttendueMemoire::default());
    let resync = Arc::new(ResyncMemoire::default());
    let mut reglages = ReglagesDetecteur::par_defaut();
    reglages.amortissement = amortissement;
    (
        DetecteurEcartsDirect::nouveau(reglages, attendue.clone(), resync.clone()),
        attendue,
        resync,
    )
}

// exigence: BRIEF-PERF-1
// exigence: BRIEF-TEST-3
// exigence: NSO-OPS-CONFORMITE-01
#[test]
fn test_ecart_feuille_hors_bande() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-a");
    let chemin = chemin("mtu");
    attendue.fixer(
        &equipement,
        &chemin,
        ValeurAttendue::Explicite(Valeur::Uint16(1500)),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let debut = Instant::now();
    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![changement(&chemin, Some(Valeur::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("notification traitée: {e:?}"));

    assert!(debut.elapsed() < Duration::from_secs(1));
    let Some(EvenementEcart::Ecart(ecart)) = evenements.first() else {
        panic!("un écart de feuille devait être émis");
    };
    assert_eq!(ecart.equipement, equipement);
    assert_eq!(ecart.chemin, chemin);
    assert_eq!(ecart.attendu, Some(Valeur::Uint16(1500)));
    assert_eq!(ecart.observe, Some(Valeur::Uint16(9000)));
}

// exigence: BRIEF-PERF-1
// exigence: NSO-OPS-CONFORMITE-02
#[test]
fn test_ecart_amortissement_retour_arriere() {
    let (mut detecteur, attendue, _) = detecteur(Duration::from_millis(500));
    let equipement = eq("routeur-b");
    let chemin = chemin("mtu");
    attendue.fixer(
        &equipement,
        &chemin,
        ValeurAttendue::Explicite(Valeur::Uint16(1500)),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let premiere = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![changement(&chemin, Some(Valeur::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("première notification: {e:?}"));
    let retour = detecteur
        .traiter(notification(
            &equipement,
            instant(1_200),
            vec![changement(&chemin, Some(Valeur::Uint16(1500)))],
        ))
        .unwrap_or_else(|e| panic!("notification de retour: {e:?}"));
    let apres_delai = detecteur.echeance(instant(2_000));

    assert!(premiere.is_empty());
    assert!(retour.is_empty());
    assert!(apres_delai.is_empty());
}

// exigence: BRIEF-PERF-1
// exigence: NSO-TXN-VALIDATION-06
#[test]
fn test_ecart_ignore_commit_orchestrateur() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-c");
    let chemin = chemin("mtu");
    attendue.fixer(
        &equipement,
        &chemin,
        ValeurAttendue::Explicite(Valeur::Uint16(9000)),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let tx = IdTransactionLocale(11);
    detecteur
        .debut_transaction(&equipement, tx, vec![chemin.clone()], instant(1_000))
        .unwrap_or_else(|e| panic!("début de transaction: {e:?}"));
    detecteur
        .fin_transaction(&equipement, tx, instant(1_100))
        .unwrap_or_else(|e| panic!("fin de transaction: {e:?}"));

    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_200),
            vec![changement(&chemin, Some(Valeur::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("écho de commit traité: {e:?}"));

    assert!(evenements.is_empty());
}

// exigence: BRIEF-PERF-1
// exigence: NSO-OPS-CONFORMITE-04
#[test]
fn test_ecart_mixte_commit_et_hors_bande() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-d");
    let chemin_a = chemin("mtu");
    let chemin_b = chemin("description");
    attendue.fixer(
        &equipement,
        &chemin_a,
        ValeurAttendue::Explicite(Valeur::Uint16(9000)),
    );
    attendue.fixer(
        &equipement,
        &chemin_b,
        ValeurAttendue::Explicite(Valeur::Chaine("attendue".to_owned())),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let tx = IdTransactionLocale(12);
    detecteur
        .debut_transaction(&equipement, tx, vec![chemin_a.clone()], instant(1_000))
        .unwrap_or_else(|e| panic!("début de transaction: {e:?}"));
    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_100),
            vec![
                changement(&chemin_a, Some(Valeur::Uint16(9000))),
                changement(&chemin_b, Some(Valeur::Chaine("hors-bande".to_owned()))),
            ],
        ))
        .unwrap_or_else(|e| panic!("notification mixte traitée: {e:?}"));

    assert_eq!(evenements.len(), 1);
    let EvenementEcart::Ecart(ecart) = &evenements[0] else {
        panic!("seul le changement hors bande doit produire un écart");
    };
    assert_eq!(ecart.chemin, chemin_b);
}

// exigence: RFC8641-3.6-MUST-1
// exigence: NSO-OPS-CONFORMITE-05
#[test]
fn test_ecart_ignore_donnees_etat() {
    let (mut detecteur, attendue, resync) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-e");
    let chemin = chemin("compteur-paquets");
    attendue.marquer_etat(&equipement, &chemin);
    detecteur
        .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![changement(&chemin, Some(Valeur::Uint64(42)))],
        ))
        .unwrap_or_else(|e| panic!("donnée d'état traitée: {e:?}"));

    assert!(evenements.is_empty());
    assert!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .is_empty()
    );
}

// exigence: RFC6243-3-MUST-1
#[test]
fn test_ecart_with_defaults_semantique() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-f");
    let chemin = chemin("mtu");
    attendue.fixer(
        &equipement,
        &chemin,
        ValeurAttendue::Defaut(Valeur::Uint16(1500)),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![changement(&chemin, Some(Valeur::Uint16(1500)))],
        ))
        .unwrap_or_else(|e| panic!("valeur par défaut traitée: {e:?}"));

    assert!(evenements.is_empty());
}

// exigence: RFC8641-3.11.1-MUST-1
#[test]
fn test_ecart_ordre_arrivee_evenements() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-ordre");
    let chemin_z = chemin("z-mtu");
    let chemin_a = chemin("a-description");
    attendue.fixer(
        &equipement,
        &chemin_z,
        ValeurAttendue::Explicite(Valeur::Uint16(1500)),
    );
    attendue.fixer(
        &equipement,
        &chemin_a,
        ValeurAttendue::Explicite(Valeur::Chaine("attendue".to_owned())),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![
                changement(&chemin_z, Some(Valeur::Uint16(9000))),
                changement(&chemin_a, Some(Valeur::Chaine("hors-bande".to_owned()))),
            ],
        ))
        .unwrap_or_else(|e| panic!("mises à jour ordonnées traitées: {e:?}"));

    assert_eq!(evenements.len(), 2);
    let chemins_observes: Vec<_> = evenements
        .iter()
        .map(|evenement| match evenement {
            EvenementEcart::Ecart(ecart) => ecart.chemin.clone(),
            autre => panic!("un écart était attendu, reçu {autre:?}"),
        })
        .collect();
    assert_eq!(chemins_observes, vec![chemin_z, chemin_a]);
}

// exigence: BRIEF-TEST-3
#[test]
fn test_ecart_demande_resync_source() {
    let (mut detecteur, _, resync) = detecteur(Duration::from_secs(1));
    let equipement = eq("routeur-g");
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let evenements = detecteur
        .traiter(NotificationChangement {
            equipement: equipement.clone(),
            recu: instant(1_000),
            contenu: ContenuChangement::Resynchroniser(CauseResynchronisation::MiseAJourIncomplete),
        })
        .unwrap_or_else(|e| panic!("signal incomplet traité: {e:?}"));

    assert!(matches!(
        evenements.as_slice(),
        [EvenementEcart::ResynchronisationProgrammee {
            motif: MotifResynchronisation::Source(CauseResynchronisation::MiseAJourIncomplete),
            ..
        }]
    ));
    assert_eq!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .len(),
        1,
        "une relecture complète doit être demandée"
    );
}

// exigence: BRIEF-PERF-1
#[test]
fn test_ecart_repli_polling_periodique() {
    let offre = OffreTelemetrie::default();
    let reglages = ReglagesDetecteur::par_defaut();
    assert_eq!(
        choisir_source(&offre, &reglages),
        SourceChangements::Sondage {
            periode: reglages.periode_sondage
        }
    );

    let (mut detecteur, _, resync) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-h");
    detecteur
        .demarrer(
            equipement.clone(),
            SourceChangements::Sondage {
                periode: Duration::from_secs(30),
            },
        )
        .unwrap_or_else(|e| panic!("démarrage du sondage: {e:?}"));
    assert!(detecteur.echeance(instant(29_000)).is_empty());
    let evenements = detecteur.echeance(instant(30_000));

    assert!(matches!(
        evenements.as_slice(),
        [EvenementEcart::ResynchronisationProgrammee {
            motif: MotifResynchronisation::Sondage,
            ..
        }]
    ));
    assert_eq!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .len(),
        1
    );
}

// exigence: BRIEF-PERF-1
// exigence: BRIEF-PERF-8
#[test]
fn test_ecart_flotte_10k_sans_changement() {
    let attendue = Arc::new(AttendueMemoire::default());
    let resync = Arc::new(ResyncMemoire::default());
    let mut detecteur =
        DetecteurEcartsDirect::nouveau(ReglagesDetecteur::par_defaut(), attendue, resync.clone());
    for n in 0..10_000 {
        detecteur
            .demarrer(
                eq(&format!("routeur-{n}")),
                SourceChangements::GnmiSurChangement,
            )
            .unwrap_or_else(|e| panic!("démarrage du suivi de flotte: {e:?}"));
    }

    let evenements = detecteur.echeance(instant(120_000));

    assert_eq!(detecteur.nombre_suivis(), 10_000);
    assert!(evenements.is_empty());
    assert!(
        resync
            .0
            .lock()
            .unwrap_or_else(|e| panic!("verrou resync: {e:?}"))
            .is_empty()
    );
}

// exigence: BRIEF-PERF-1
#[test]
fn test_ecart_flotte_100_modifications() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let chemin = chemin("mtu");
    let mut equipements = Vec::with_capacity(10_000);
    for n in 0..10_000 {
        let equipement = eq(&format!("routeur-{n}"));
        detecteur
            .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
            .unwrap_or_else(|e| panic!("démarrage du suivi de flotte: {e:?}"));
        equipements.push(equipement);
    }
    for equipement in equipements.iter().take(100) {
        attendue.fixer(
            equipement,
            &chemin,
            ValeurAttendue::Explicite(Valeur::Uint16(1500)),
        );
    }

    let mut ecarts = 0;
    for equipement in equipements.iter().take(100) {
        let evenements = detecteur
            .traiter(notification(
                equipement,
                instant(1_000),
                vec![changement(&chemin, Some(Valeur::Uint16(9000)))],
            ))
            .unwrap_or_else(|e| panic!("modification de flotte traitée: {e:?}"));
        ecarts += evenements
            .iter()
            .filter(|e| matches!(e, EvenementEcart::Ecart(_)))
            .count();
    }

    assert_eq!(ecarts, 100);
}

// exigence: BRIEF-PERF-8
#[test]
fn test_ecart_memoire_empreintes_partielles() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-gros");
    let chemin_cible = chemin("mtu");
    for n in 0..50_000 {
        let chemin_ligne = CheminDonnees::analyser(&format!("/ex-reseau:interfaces/ligne-{n}"))
            .unwrap_or_else(|e| panic!("chemin inventé valide: {e:?}"));
        attendue.fixer(
            &equipement,
            &chemin_ligne,
            ValeurAttendue::Explicite(Valeur::Uint64(n)),
        );
    }
    attendue.fixer(
        &equipement,
        &chemin_cible,
        ValeurAttendue::Explicite(Valeur::Uint16(1500)),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));

    let evenements = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![changement(&chemin_cible, Some(Valeur::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("changement ciblé traité: {e:?}"));
    let lectures = attendue
        .lectures
        .lock()
        .unwrap_or_else(|e| panic!("verrou lectures: {e:?}"));

    assert_eq!(lectures.len(), 1);
    assert_eq!(lectures[0].1, chemin_cible);
    assert!(matches!(evenements.first(), Some(EvenementEcart::Ecart(_))));
}

// exigence: BRIEF-PERF-8
#[test]
fn test_ecart_arret_suivi_equipement() {
    let (mut detecteur, _, _) = detecteur(Duration::from_secs(1));
    let equipement = eq("routeur-stop");
    detecteur
        .demarrer(equipement.clone(), SourceChangements::GnmiSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    assert_eq!(detecteur.nombre_suivis(), 1);

    detecteur
        .arreter(&equipement)
        .unwrap_or_else(|e| panic!("arrêt du suivi: {e:?}"));

    assert_eq!(detecteur.nombre_suivis(), 0);
    assert_eq!(detecteur.source(&equipement), None);
}

// exigence: BRIEF-PERF-1
// exigence: NSO-OPS-ALARME-17
#[test]
fn test_ecart_idempotence_notification() {
    let (mut detecteur, attendue, _) = detecteur(Duration::ZERO);
    let equipement = eq("routeur-idem");
    let chemin = chemin("mtu");
    attendue.fixer(
        &equipement,
        &chemin,
        ValeurAttendue::Explicite(Valeur::Uint16(1500)),
    );
    detecteur
        .demarrer(equipement.clone(), SourceChangements::YangPushSurChangement)
        .unwrap_or_else(|e| panic!("démarrage du suivi: {e:?}"));
    let evenement_initial = detecteur
        .traiter(notification(
            &equipement,
            instant(1_000),
            vec![changement(&chemin, Some(Valeur::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("première notification: {e:?}"));
    let evenement_repete = detecteur
        .traiter(notification(
            &equipement,
            instant(1_100),
            vec![changement(&chemin, Some(Valeur::Uint16(9000)))],
        ))
        .unwrap_or_else(|e| panic!("notification répétée: {e:?}"));

    assert_eq!(
        evenement_initial
            .iter()
            .filter(|e| matches!(e, EvenementEcart::Ecart(_)))
            .count(),
        1
    );
    assert!(evenement_repete.is_empty());
}
