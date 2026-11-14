//! Scénarios de panne verrouillés (WP512T) : un équipement Juniper simulé qui se tait.
//!
//! Le profil est inventé dans ce fichier (forme du contrat WP501, aucun contenu constructeur) ; ses
//! délais (`delais.reponse_s: 1`) sont ceux que la session doit respecter. Le simulateur de
//! `nos-testkit` reste connecté mais ne répond pas (`Effet::Muet`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
use nos_connect::netconf_client::{
    ClientNetconf, Connecteur, ConnecteurNetconf, OptionsEdition, SessionEquipement,
};
use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
use nos_connect::profil::{ProfilEquipement, StrategieEcriture};
use nos_data::arbre::IdDatastore;
use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthentificationSim, ConfigSimulateur, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::NoeudXml;

const PROFIL: &str = "nom: junos-muet\n\
marque: juniper\n\
modele: junos-router\n\
famille: junos\n\
niveau_support: simulateur\n\
reconnaissance: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]\n\
transport: { type: netconf, port: 830 }\n\
modules: { source: get-schema, depart: [\"junos-essai-*\"] }\n\
datastore_cible: candidate\n\
filtres_lecture: ['<configuration xmlns=\"http://xml.example.test/junos-essai\"/>']\n\
strategie_ecriture:\n  type: candidate-commit\n\
delais: { connexion_s: 5, reponse_s: 1 }\n";

const CONFIG_INITIALE: &str = concat!(
    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
    "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom></conf>",
    "</data>"
);
const CHARGE: &str = "<conf xmlns=\"urn:example:conf\"><nom>pe-muet</nom></conf>";

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    match resultat {
        Ok(v) => v,
        Err(e) => panic!("{contexte} : {e:?}"),
    }
}

fn erreur_de<T: std::fmt::Debug>(resultat: Result<T, ErreurConnexion>) -> ErreurConnexion {
    match resultat {
        Ok(v) => panic!("une erreur était attendue, obtenu {v:?}"),
        Err(e) => e,
    }
}

fn aleatoire() -> String {
    let mut h = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

struct Banc {
    sim: PoigneeSimulateur,
    utilisateur: String,
    mot_de_passe: String,
}

impl Banc {
    /// Simulateur muet dès l'opération donnée.
    async fn muet_sur(operation: &str) -> Banc {
        let utilisateur = format!("u{}", aleatoire());
        let mot_de_passe = format!("p{}{}", aleatoire(), aleatoire());
        let auth = AuthentificationSim::MotDePasse {
            utilisateur: utilisateur.clone(),
            mot_de_passe: mot_de_passe.clone(),
        };
        let mut config = ConfigSimulateur::nouvelle("sim-wp512t-muet", auth);
        config.config_initiale = Some(Arc::new(ok(
            NoeudXml::analyser(CONFIG_INITIALE),
            "configuration initiale",
        )));
        config.comportements.pannes.push(Panne {
            declencheur: Declencheur::Operation(operation.to_owned()),
            effet: Effet::Muet,
            repetition: Repetition::Toujours,
        });
        let sim = ok(
            Simulateur::demarrer(config).await,
            "démarrage du simulateur",
        );
        Banc {
            sim,
            utilisateur,
            mot_de_passe,
        }
    }

    async fn ouvrir(&self, profil: &ProfilEquipement) -> ClientNetconf {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
            VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
        );
        cible.port = self.sim.adresse().port();
        ok(
            ConnecteurNetconf::pour_profil(profil.clone())
                .ouvrir(&cible, None)
                .await,
            "ouverture de la session",
        )
    }

    /// Noms des opérations reçues, dans l'ordre.
    fn operations(&self) -> Vec<String> {
        self.sim
            .journal()
            .into_iter()
            .filter(|m| m.sens == Sens::Recu && m.xml.trim_start().starts_with("<rpc"))
            .map(|m| {
                let debut = m.xml.find('>').map_or(0, |p| p + 1);
                m.xml[debut..]
                    .trim_start()
                    .trim_start_matches('<')
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '-')
                    .collect::<String>()
            })
            .filter(|n| n != "close-session")
            .collect()
    }
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn p10_panne_simulateur_muet() {
    let profil = ok(ProfilEquipement::depuis_yaml(PROFIL), "profil inventé");
    assert_eq!(profil.delais.reponse, Duration::from_secs(1));
    assert!(matches!(
        profil.strategie_ecriture_effective(),
        Ok(StrategieEcriture::CandidateCommit { .. })
    ));
    let banc = Banc::muet_sur("edit-config").await;
    let mut session = banc.ouvrir(&profil).await;
    ok(session.verrouiller(IdDatastore::Candidate).await, "verrou");

    let debut = Instant::now();
    let e = erreur_de(
        session
            .editer(
                IdDatastore::Candidate,
                CHARGE.as_bytes(),
                &OptionsEdition::default(),
            )
            .await,
    );
    let duree = debut.elapsed();
    // Erreur typée, avec le délai du profil, rendue dans un temps borné.
    assert!(
        matches!(
            e.cause(),
            ErreurConnexion::DelaiDepasse { operation, duree }
                if operation == "edit-config" && *duree == Duration::from_secs(1)
        ),
        "{e}"
    );
    assert!(duree >= Duration::from_millis(900), "trop tôt : {duree:?}");
    assert!(duree < Duration::from_secs(6), "trop tard : {duree:?}");
    // Écriture à l'effet incertain ; la session est abandonnée, rien d'autre n'est envoyé.
    assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!session.est_utilisable());
    let suite = erreur_de(session.deverrouiller(IdDatastore::Candidate).await);
    assert!(
        matches!(suite.cause(), ErreurConnexion::SessionFermee),
        "{suite}"
    );
    assert_eq!(banc.operations(), ["lock", "edit-config"]);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn p10b_panne_simulateur_muet_au_commit() {
    let profil = ok(ProfilEquipement::depuis_yaml(PROFIL), "profil inventé");
    let banc = Banc::muet_sur("commit").await;
    let mut session = banc.ouvrir(&profil).await;
    ok(session.verrouiller(IdDatastore::Candidate).await, "verrou");
    ok(
        session
            .editer(
                IdDatastore::Candidate,
                CHARGE.as_bytes(),
                &OptionsEdition::default(),
            )
            .await,
        "édition",
    );
    let e = erreur_de(session.valider_candidat().await);
    assert!(
        matches!(
            e.cause(),
            ErreurConnexion::DelaiDepasse { operation, .. } if operation == "commit"
        ),
        "{e}"
    );
    // Le commit a pu partir : l'effet est incertain, jamais « inchangé ».
    assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!session.est_utilisable());
    assert_eq!(banc.operations(), ["lock", "edit-config", "commit"]);
}
