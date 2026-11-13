//! Tests d'acceptation verrouillés (WP412T) : RESTCONF, ressources de données (`GET`, `HEAD`,
//! `OPTIONS`, `POST`, `PUT`, `PATCH`, `DELETE`) de `nos-north`, J4.
//!
//! Écrits contre le CONTRAT WP402 (§3 RESTCONF, §8 erreurs, §10 choix) et la spec WP412T, sans lire
//! d'implémentation. Les requêtes vont **directement** à `donnees::traiter` (et à
//! `donnees::reponse_erreur`), sans routeur ni TLS : l'identité est fournie dans la requête.
//!
//! # Banc
//!
//! - Le cœur des tests (`CoeurTest`) implémente `Coeur` en mémoire : arbre `running` et arbre d'état
//!   (`config false`) du serveur, instantanés par commit (pour `lire_config` à une version), historique,
//!   verrous, commit confirmé, deux équipements (`sim1` synchronisé, `sim2` jamais synchronisé).
//!   Le plan est celui de `nos_txn::plan::calculer_plan` (le même calcul que M4) ; `appliquer_plan`
//!   écrit dans `running` (ou dans la copie de l'équipement) et enregistre un commit
//!   `<message> [transaction <id>]` dont l'auteur est l'identité. Pour `sim1`, `appliquer_plan` envoie
//!   en plus la charge du plan au simulateur de `nos-testkit` (D-104, `BRIEF-SIG-1`).
//! - `candidate` n'est jamais touché par une écriture RESTCONF : le cœur de test compte les appels
//!   (`appels`) et le test D-100 vérifie qu'aucun appel `candidate` n'a lieu.
//! - Le cœur de test ne se sert d'aucun codec JSON : seul l'implémenté sous test (WP412, WP414) lit et
//!   écrit les corps. Les tests lisent les réponses avec `serde_json` et inspectent les arbres du cœur
//!   par `ArbreDonnees::obtenir`.
//!
//! # Choix d'interprétation (détail dans `agentwork/reports/wp412t.md`)
//!
//! - Le modèle `ncs` des tests est écrit par le projet (module `ncs`, `devices/device/config`) : les
//!   vrais modèles viennent d'un dossier extérieur et ne sont pas dans le dépôt.
//! - D-32 (deux instances dans un `POST`) exige `malformed-message`, comme la spec WP412T ; le codec
//!   JSON, lui, range ce cas sous `bad-element` : la porte doit convertir.
//! - D-105 (équipement jamais synchronisé) exige `409` avec `operation-failed`, comme la spec.
//! - D-101 et D-102 posent le verrou et le commit confirmé **directement dans le cœur de test**
//!   (contrat M4), pas par un serveur NETCONF qui n'existe pas encore.
//! - Les cas D-95 (horodatage d'une ressource) ne comparent à la date du datastore que quand la
//!   spec l'impose (descendant modifié, rien de changé) : un horodatage propre à la ressource ou celui
//!   du datastore sont tous deux permis pour une ressource intacte.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::future::ready;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
    use std::time::Duration;

    use nos_connect::profil::ReglagesEffectifs;
    use nos_data::arbre::{ArbreDonnees, IdDatastore};
    use nos_data::chemin::{CheminDonnees, Predicat};
    use nos_data::defauts::ModeDefauts;
    use nos_data::fusion::{OperationParDefaut, Suppression, appliquer_edition};
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, SituationHttp, TypeErreur};
    use nos_north::restconf::donnees::{FormatCorps, ReponseRestconf, RequeteRestconf};
    use nos_north::restconf::donnees::{reponse_erreur, traiter};
    use nos_north::restconf::requete::MethodeHttp;
    use nos_north::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ConfirmeNord, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, NumeroCommit};
    use nos_testkit::client_netconf::{
        ClientNetconf, OptionsEdition, ParametresConnexion, PolitiqueCleHote, Secret,
    };
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, ConfigSimulateur, MessageJournal,
        PoigneeSimulateur, Sens, Simulateur, VersionBase,
    };
    use nos_testkit::sim_store::{Datastore as DatastoreSim, SchemaLeger};
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{EmpreintePlan, Plan, calculer_plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::prelude::{Just, ProptestConfig, Strategy, prop_assert, prop_oneof, proptest};
    use serde_json::Value;

    // ------------------------------------------------------------------ modèles YANG d'exemple

    /// Module `ex` : container, list à clé composée, list à clé simple, leaf-list `ordered-by user`,
    /// leaf à `default` et à plage, nœud `config false`, choix, RPC. Écrit par le projet.
    const EX_YANG: &str = r#"module ex {
  yang-version 1.1;
  namespace "urn:nos:ex412";
  prefix ex;
  revision 2025-01-10;
  container top {
    leaf nom { type string; }
    leaf niveau {
      type uint8 { range "1..10"; }
      default 5;
    }
    leaf-list tags {
      type string;
      ordered-by user;
    }
    list item {
      key "k1 k2";
      leaf k1 { type string; }
      leaf k2 { type string; }
      leaf val { type string; }
    }
    list simple {
      key "id";
      leaf id { type string; }
      leaf valeur { type string; }
      leaf note { type string; }
    }
    container etat {
      config false;
      leaf compteur { type uint32; }
    }
    choice mode {
      case a { leaf mode-a { type string; } }
      case b { leaf mode-b { type string; } }
    }
  }
  container autre {
    leaf x { type string; }
  }
  rpc reset {
    input { leaf delai { type uint8; } }
    output { leaf etat { type string; } }
  }
}
"#;

    /// Module qui enrichit `ex:top` par `augment` (feuille d'un autre module).
    const EX_AUG_YANG: &str = r#"module ex-aug {
  yang-version 1.1;
  namespace "urn:nos:ex412-aug";
  prefix exa;
  import ex { prefix ex; }
  revision 2025-01-10;
  augment "/ex:top" {
    leaf bonus { type string; }
  }
}
"#;

    /// Mini-modèle `ncs` : équipements montés sous `devices/device/config` (point n° 1 de WP402).
    const NCS_YANG: &str = r#"module ncs {
  yang-version 1.1;
  namespace "urn:nos:ncs412";
  prefix ncs;
  revision 2025-01-10;
  container devices {
    list device {
      key "name";
      leaf name { type string; }
      container config;
    }
  }
}
"#;

    const SCHEMA_LEGER_SIM: &str = "listes:\n  - chemin: /{urn:nos:ex412}top/{urn:nos:ex412}item\n    cles: [k1, k2]\n  - chemin: /{urn:nos:ex412}top/{urn:nos:ex412}simple\n    cles: [id]\n";

    const JSON: &str = "application/yang-data+json";
    const XML: &str = "application/yang-data+xml";

    const UTILISATEUR_SIM: &str = "admin";
    const MOT_DE_PASSE_SIM: &str = "mdp-test-wp412t";

    /// Instant du premier commit : 2027-01-15 08:00:00 UTC (millisecondes) ; un commit par heure.
    const BASE_MS: u64 = 1_800_000_000_000;
    const PAS_MS: u64 = 3_600_000;

    struct Schemas {
        serveur: Arc<ContexteYang>,
        equipement: Arc<ContexteYang>,
    }

    fn schemas() -> &'static Schemas {
        static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
        SCHEMAS.get_or_init(|| {
            let serveur = ConstructeurContexte::nouveau()
                .ajouter_module_texte(EX_YANG, FormatSource::Yang)
                .and_then(|c| c.ajouter_module_texte(EX_AUG_YANG, FormatSource::Yang))
                .and_then(|c| c.ajouter_module_texte(NCS_YANG, FormatSource::Yang))
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}"));
            let texte_equipement = EX_YANG.replace(
                "leaf nom { type string; }",
                "leaf nom { type string; }\n    leaf materiel { type string; }",
            );
            let equipement = ConstructeurContexte::nouveau()
                .ajouter_module_texte(&texte_equipement, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de l'équipement : {e:?}"));
            Schemas {
                serveur: Arc::new(serveur),
                equipement: Arc::new(equipement),
            }
        })
    }

    // ------------------------------------------------------------------ aides : arbres de données

    fn ch(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).unwrap_or_else(|e| panic!("chemin « {texte} » : {e:?}"))
    }

    fn poser(arbre: &mut ArbreDonnees, chemin: &str, valeur: &str) {
        arbre
            .definir_texte(&ch(chemin), valeur)
            .unwrap_or_else(|e| panic!("poser {chemin} = {valeur} : {e:?}"));
    }

    fn creer_noeud(arbre: &mut ArbreDonnees, chemin: &str) {
        arbre
            .creer(&ch(chemin))
            .unwrap_or_else(|e| panic!("créer {chemin} : {e:?}"));
    }

    fn texte_de(arbre: &ArbreDonnees, chemin: &str) -> Option<String> {
        arbre
            .obtenir(&ch(chemin))
            .and_then(|v| v.valeur().map(|x| x.canonique()))
    }

    fn existe(arbre: &ArbreDonnees, chemin: &str) -> bool {
        arbre.obtenir(&ch(chemin)).is_some()
    }

    /// Contenu initial de `running` du serveur : cinq entrées `simple`, deux `item`, deux `tags`.
    fn peupler_serveur(a: &mut ArbreDonnees) {
        poser(a, "/ex:top/nom", "coeur");
        poser(a, "/ex:top/item[k1='a'][k2='b']/val", "ab");
        poser(a, "/ex:top/item[k1='b'][k2='a']/val", "ba");
        poser(a, "/ex:top/simple[id='a']/valeur", "va");
        poser(a, "/ex:top/simple[id='a']/note", "na");
        poser(a, "/ex:top/simple[id='b']/valeur", "vb");
        poser(a, "/ex:top/simple[id='a,b']/valeur", "virgule");
        poser(a, "/ex:top/simple[id='a/b']/valeur", "barre");
        poser(a, "/ex:top/simple[id='x%41']/valeur", "pct");
        creer_noeud(a, "/ex:top/tags[.='rouge']");
        creer_noeud(a, "/ex:top/tags[.='a/b']");
        poser(a, "/ex:top/ex-aug:bonus", "valeur-bonus");
    }

    /// Nombre d'entrées `simple` de `peupler_serveur`.
    const ENTREES_SIMPLE: usize = 5;

    fn peupler_etat(a: &mut ArbreDonnees) {
        poser(a, "/ex:top/etat/compteur", "1");
    }

    fn peupler_equipement(a: &mut ArbreDonnees) {
        poser(a, "/ex:top/nom", "sim1");
        poser(a, "/ex:top/materiel", "routeur");
        poser(a, "/ex:top/simple[id='a']/valeur", "copie-sim1");
    }

    // ------------------------------------------------------------------ le cœur de test

    type Res<T> = Result<T, ErreurNord>;

    fn usage<T>(message: &str) -> Res<T> {
        Err(ErreurNord::Usage {
            message: message.to_owned(),
        })
    }

    fn id_equipement(nom: &str) -> IdEquipement {
        IdEquipement::nouveau(nom).unwrap_or_else(|e| panic!("équipement {nom} : {e:?}"))
    }

    fn reglages_test() -> ReglagesEffectifs {
        ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: Suppression::Delete,
            operation_par_defaut: OperationParDefaut::Fusion,
            mode_defauts: ModeDefauts::Explicite,
            filtres_lecture: Vec::new(),
        }
    }

    struct Instantane {
        horodatage: u64,
        arbre: ArbreDonnees,
    }

    struct EquipementTest {
        schema: Arc<ContexteYang>,
        copie: Option<ArbreDonnees>,
        version: u64,
        port_sim: Option<u16>,
    }

    struct PlanPrepare {
        empreinte: EmpreintePlan,
        cible: Option<IdEquipement>,
        voulue: ArbreDonnees,
    }

    /// Un commit appliqué par la porte (ce que `appliquer_plan` a reçu).
    #[derive(Clone)]
    struct Applique {
        identite: Identite,
        message: String,
        transaction: IdTransaction,
        equipements: Vec<IdEquipement>,
        charge: Vec<u8>,
        empreinte: EmpreintePlan,
    }

    struct EtatCoeur {
        running: ArbreDonnees,
        etat: ArbreDonnees,
        /// Instantané après chaque commit ; l'indice `n - 1` est le commit `n`.
        instantanes: Vec<Instantane>,
        historique: Vec<ResumeCommit>,
        verrous: BTreeMap<&'static str, VerrouNord>,
        confirmation: Option<EtatConfirmationNord>,
        equipements: BTreeMap<IdEquipement, EquipementTest>,
        dernier_plan: Option<PlanPrepare>,
        appels: Vec<String>,
        appliques: Vec<Applique>,
    }

    struct CoeurTest {
        schema_serveur: Arc<ContexteYang>,
        etat: Mutex<EtatCoeur>,
    }

    fn enregistrer_commit(
        etat: &mut EtatCoeur,
        auteur: &str,
        message: String,
        equipements: Vec<IdEquipement>,
    ) -> NumeroCommit {
        let numero = etat.historique.len() as u64 + 1;
        let horodatage = BASE_MS + numero * PAS_MS;
        etat.instantanes.push(Instantane {
            horodatage,
            arbre: etat.running.clone(),
        });
        etat.historique.push(ResumeCommit {
            numero: NumeroCommit(numero),
            auteur: auteur.to_owned(),
            horodatage: Horodatage(horodatage),
            message,
            equipements,
        });
        NumeroCommit(numero)
    }

    /// Extrait du `chemin` de `arbre` (ancêtres compris). Une liste ou liste de feuilles désignée sans
    /// clé rend l'extrait du parent si elle a au moins une entrée. `None` : le nœud n'existe pas.
    fn extraire_chemin(arbre: &ArbreDonnees, chemin: &CheminDonnees) -> Option<ArbreDonnees> {
        if chemin.est_racine() {
            return Some(arbre.clone());
        }
        let direct = arbre.extraire(std::slice::from_ref(chemin));
        if !direct.est_vide() {
            return Some(direct);
        }
        let dernier = chemin.derniere_etape()?;
        if dernier.predicat != Predicat::Aucun {
            return None;
        }
        let parent = chemin.parent()?;
        let extrait = if parent.est_racine() {
            arbre.clone()
        } else {
            arbre.extraire(std::slice::from_ref(&parent))
        };
        let a_des_entrees = if parent.est_racine() {
            extrait.racines().iter().any(|v| v.nom() == dernier.nom)
        } else {
            extrait
                .obtenir(&parent)
                .is_some_and(|v| v.enfants().iter().any(|e| e.nom() == dernier.nom))
        };
        a_des_entrees.then_some(extrait)
    }

    fn protocole(
        type_erreur: TypeErreur,
        etiquette: EtiquetteErreur,
        message: &str,
        info: Vec<(String, String)>,
    ) -> ErreurNord {
        ErreurNord::Protocole {
            type_erreur,
            etiquette,
            chemin: None,
            message: message.to_owned(),
            app_tag: None,
            info,
        }
    }

    fn refuser_si_occupe(etat: &EtatCoeur, identite: &Identite) -> Res<()> {
        if let Some(verrou) = etat.verrous.get("running")
            && identite.session != Some(verrou.session)
        {
            return Err(protocole(
                TypeErreur::Protocol,
                EtiquetteErreur::LockDenied,
                "le datastore est verrouillé par une autre session",
                vec![("session-id".to_owned(), verrou.session.to_string())],
            ));
        }
        if etat.confirmation.is_some() {
            return Err(protocole(
                TypeErreur::Application,
                EtiquetteErreur::InUse,
                "un commit confirmé est en attente de confirmation",
                Vec::new(),
            ));
        }
        Ok(())
    }

    async fn envoyer_au_simulateur(port: u16, charge: &str) -> Res<()> {
        let parametres = ParametresConnexion {
            hote: "127.0.0.1".to_owned(),
            port,
            utilisateur: UTILISATEUR_SIM.to_owned(),
            secret: Secret::MotDePasse(MOT_DE_PASSE_SIM.to_owned()),
            cle_hote: PolitiqueCleHote::AccepterTout,
            delai: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        };
        let mut session = match ClientNetconf::connecter(parametres).await {
            Ok(s) => s,
            Err(e) => return usage(&format!("connexion au simulateur : {e:?}")),
        };
        let reponse = session
            .edit_config(DatastoreSim::Running, charge, OptionsEdition::default())
            .await;
        match reponse {
            Ok(r) if r.ok => {}
            Ok(r) => {
                return usage(&format!(
                    "edit-config refusé par le simulateur : {}",
                    r.brut
                ));
            }
            Err(e) => return usage(&format!("edit-config : {e:?}")),
        }
        let _ = session.close_session().await;
        Ok(())
    }

    impl CoeurTest {
        fn nouveau() -> CoeurTest {
            let s = schemas();
            let mut running = ArbreDonnees::nouveau(Arc::clone(&s.serveur));
            peupler_serveur(&mut running);
            let mut etat_donnees = ArbreDonnees::nouveau(Arc::clone(&s.serveur));
            peupler_etat(&mut etat_donnees);
            let mut copie = ArbreDonnees::nouveau(Arc::clone(&s.equipement));
            peupler_equipement(&mut copie);
            let mut equipements = BTreeMap::new();
            equipements.insert(
                id_equipement("sim1"),
                EquipementTest {
                    schema: Arc::clone(&s.equipement),
                    copie: Some(copie),
                    version: 1,
                    port_sim: None,
                },
            );
            equipements.insert(
                id_equipement("sim2"),
                EquipementTest {
                    schema: Arc::clone(&s.equipement),
                    copie: None,
                    version: 0,
                    port_sim: None,
                },
            );
            let mut etat = EtatCoeur {
                running,
                etat: etat_donnees,
                instantanes: Vec::new(),
                historique: Vec::new(),
                verrous: BTreeMap::new(),
                confirmation: None,
                equipements,
                dernier_plan: None,
                appels: Vec::new(),
                appliques: Vec::new(),
            };
            enregistrer_commit(
                &mut etat,
                "systeme",
                "configuration initiale".to_owned(),
                Vec::new(),
            );
            CoeurTest {
                schema_serveur: Arc::clone(&s.serveur),
                etat: Mutex::new(etat),
            }
        }

        fn verrouiller(&self) -> MutexGuard<'_, EtatCoeur> {
            self.etat.lock().unwrap_or_else(|e| e.into_inner())
        }

        // ---- ce que les tests inspectent ou provoquent, hors du trait

        fn running(&self) -> ArbreDonnees {
            self.verrouiller().running.clone()
        }

        fn copie_equipement(&self, nom: &str) -> ArbreDonnees {
            let etat = self.verrouiller();
            etat.equipements
                .get(&id_equipement(nom))
                .and_then(|e| e.copie.clone())
                .unwrap_or_else(|| panic!("équipement {nom} sans copie"))
        }

        fn version_equipement(&self, nom: &str) -> u64 {
            self.verrouiller()
                .equipements
                .get(&id_equipement(nom))
                .map_or(0, |e| e.version)
        }

        fn nombre_commits(&self) -> usize {
            self.verrouiller().historique.len()
        }

        fn appels(&self) -> Vec<String> {
            self.verrouiller().appels.clone()
        }

        fn nombre_appels(&self, nom: &str) -> usize {
            self.verrouiller()
                .appels
                .iter()
                .filter(|a| a.as_str() == nom)
                .count()
        }

        fn appliques(&self) -> Vec<Applique> {
            self.verrouiller().appliques.clone()
        }

        fn historique_recent(&self, n: usize) -> Vec<ResumeCommit> {
            let etat = self.verrouiller();
            etat.historique.iter().rev().take(n).cloned().collect()
        }

        /// Un autre client modifie la configuration : un commit de plus (auteur `autre`).
        fn ecrire_direct(&self, modifier: impl FnOnce(&mut ArbreDonnees)) {
            let mut etat = self.verrouiller();
            modifier(&mut etat.running);
            enregistrer_commit(
                &mut etat,
                "autre",
                "écriture directe".to_owned(),
                Vec::new(),
            );
        }

        /// Les données d'état changent : aucun commit, aucune configuration modifiée.
        fn modifier_etat(&self, modifier: impl FnOnce(&mut ArbreDonnees)) {
            let mut etat = self.verrouiller();
            modifier(&mut etat.etat);
        }

        fn poser_verrou_direct(&self, session: u32) {
            self.verrouiller().verrous.insert(
                "running",
                VerrouNord {
                    datastore: Datastore::Running,
                    session,
                    utilisateur: "netconf".to_owned(),
                },
            );
        }

        fn fixer_confirmation(&self, confirmation: Option<EtatConfirmationNord>) {
            self.verrouiller().confirmation = confirmation;
        }

        fn brancher_simulateur(&self, nom: &str, port: u16) {
            if let Some(e) = self.verrouiller().equipements.get_mut(&id_equipement(nom)) {
                e.port_sim = Some(port);
            }
        }

        // ---- lecture

        fn lire(&self, cible: &CibleNord, version: VersionLue) -> Res<Option<ArbreDonnees>> {
            let etat = self.verrouiller();
            match cible {
                CibleNord::Serveur(chemin) => {
                    let arbre = match version {
                        VersionLue::Courante => &etat.running,
                        VersionLue::Commit(n) => {
                            let Some(i) = etat.instantanes.get((n.0 as usize).wrapping_sub(1))
                            else {
                                return Ok(None);
                            };
                            &i.arbre
                        }
                        VersionLue::Instant(t) => {
                            let Some(i) =
                                etat.instantanes.iter().rev().find(|i| i.horodatage <= t.0)
                            else {
                                return Ok(None);
                            };
                            &i.arbre
                        }
                    };
                    Ok(extraire_chemin(arbre, chemin))
                }
                CibleNord::Equipement { id, chemin } => {
                    let Some(equipement) = etat.equipements.get(id) else {
                        return Err(ErreurNord::Transaction(Box::new(
                            ErreurTxn::EquipementInconnu {
                                equipement: id.clone(),
                            },
                        )));
                    };
                    let Some(copie) = equipement.copie.as_ref() else {
                        return Err(ErreurNord::Transaction(Box::new(
                            ErreurTxn::EquipementNonSynchronise {
                                equipement: id.clone(),
                            },
                        )));
                    };
                    Ok(extraire_chemin(copie, chemin))
                }
            }
        }

        // ---- écriture

        fn preparer(
            &self,
            identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> Res<PlanNord> {
            let mut etat = self.verrouiller();
            etat.appels.push("preparer_plan".to_owned());
            refuser_si_occupe(&etat, identite)?;
            let Some(premiere) = modifications.first() else {
                return usage("aucune modification");
            };
            let cible = premiere.equipement.clone();
            if modifications.iter().any(|m| m.equipement != cible) {
                return usage("modifications de plusieurs cibles dans un seul plan");
            }
            let (base, version) = match &cible {
                None => {
                    let version = etat.historique.len() as u64;
                    (etat.running.clone(), version)
                }
                Some(id) => {
                    let Some(equipement) = etat.equipements.get(id) else {
                        return Err(ErreurNord::Transaction(Box::new(
                            ErreurTxn::EquipementInconnu {
                                equipement: id.clone(),
                            },
                        )));
                    };
                    let Some(copie) = equipement.copie.clone() else {
                        return Err(ErreurNord::Transaction(Box::new(
                            ErreurTxn::EquipementNonSynchronise {
                                equipement: id.clone(),
                            },
                        )));
                    };
                    (copie, equipement.version)
                }
            };
            let mut voulue = base.clone();
            for m in modifications {
                match m.cible {
                    nos_txn::plan::CibleModification::Voulue(arbre) => voulue = arbre,
                    nos_txn::plan::CibleModification::Edition(edition) => {
                        appliquer_edition(&mut voulue, &edition, OperationParDefaut::Fusion)
                            .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                    }
                }
            }
            let stockee = ConfigStockee {
                empreinte_schema: base.empreinte_schema(),
                arbre: base,
                version: NumeroCommit(version),
            };
            let id_plan = cible.clone().unwrap_or_else(|| id_equipement("serveur"));
            let plan = calculer_plan(&id_plan, &stockee, &voulue, &reglages_test())
                .map_err(|e| ErreurNord::Transaction(Box::new(e)))?;
            let empreinte = plan.empreinte;
            let vide = plan.est_vide();
            etat.dernier_plan = Some(PlanPrepare {
                empreinte,
                cible: cible.clone(),
                voulue,
            });
            Ok(PlanNord {
                plan,
                empreinte,
                equipements: cible.into_iter().collect(),
                vide,
            })
        }
    }

    // ------------------------------------------------------------------ le trait Coeur

    impl Coeur for CoeurTest {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            Arc::clone(&self.schema_serveur)
        }

        fn schema_equipement(&self, id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            let resultat = match self.verrouiller().equipements.get(id) {
                Some(e) => Ok(Arc::clone(&e.schema)),
                None => Err(ErreurNord::Transaction(Box::new(
                    ErreurTxn::EquipementInconnu {
                        equipement: id.clone(),
                    },
                ))),
            };
            Box::pin(ready(resultat))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            let ids = self.verrouiller().equipements.keys().cloned().collect();
            Box::pin(ready(Ok(ids)))
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
            cible: &CibleNord,
            version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            Box::pin(ready(self.lire(cible, version)))
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let resultat = match cible {
                CibleNord::Serveur(chemin) => Ok(extraire_chemin(&self.verrouiller().etat, chemin)),
                CibleNord::Equipement { .. } => Ok(None),
            };
            Box::pin(ready(resultat))
        }

        fn preparer_plan(
            &self,
            identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            Box::pin(ready(self.preparer(identite, modifications)))
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            self.verrouiller()
                .appels
                .push("preparer_plan_candidate".to_owned());
            Box::pin(ready(usage("candidate ne doit pas être touché")))
        }

        fn appliquer_plan(
            &self,
            identite: &Identite,
            plan: &PlanNord,
            options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            let identite = identite.clone();
            let plan = plan.clone();
            let options = options.clone();
            Box::pin(async move {
                let (cible, port) = {
                    let mut etat = self.verrouiller();
                    etat.appels.push("appliquer_plan".to_owned());
                    refuser_si_occupe(&etat, &identite)?;
                    let Some(prepare) = etat.dernier_plan.as_ref() else {
                        return usage("appliquer_plan sans preparer_plan");
                    };
                    if prepare.empreinte != plan.empreinte {
                        return usage("le plan appliqué n'est pas celui qui a été préparé");
                    }
                    let cible = prepare.cible.clone();
                    let port = cible
                        .as_ref()
                        .and_then(|id| etat.equipements.get(id))
                        .and_then(|e| e.port_sim);
                    (cible, port)
                };
                if let Some(port) = port
                    && !plan.plan.charge.is_empty()
                {
                    let charge = String::from_utf8_lossy(&plan.plan.charge).into_owned();
                    envoyer_au_simulateur(port, &charge).await?;
                }
                let mut etat = self.verrouiller();
                let Some(prepare) = etat.dernier_plan.take() else {
                    return usage("plan perdu");
                };
                if plan.vide {
                    return Ok(ResultatCommitNord {
                        transaction: plan.plan.id,
                        version: None,
                        plan_texte: None,
                    });
                }
                match &cible {
                    None => etat.running = prepare.voulue,
                    Some(id) => {
                        if let Some(e) = etat.equipements.get_mut(id) {
                            e.copie = Some(prepare.voulue);
                            e.version += 1;
                        }
                    }
                }
                let message = format!("{} [transaction {}]", options.message, plan.plan.id);
                let numero =
                    enregistrer_commit(&mut etat, &identite.nom, message, plan.equipements.clone());
                etat.appliques.push(Applique {
                    identite,
                    message: options.message.clone(),
                    transaction: plan.plan.id,
                    equipements: plan.equipements.clone(),
                    charge: plan.plan.charge.clone(),
                    empreinte: plan.empreinte,
                });
                Ok(ResultatCommitNord {
                    transaction: plan.plan.id,
                    version: Some(numero),
                    plan_texte: None,
                })
            })
        }

        fn modifier_candidate(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            self.verrouiller()
                .appels
                .push("modifier_candidate".to_owned());
            Box::pin(ready(usage("candidate ne doit pas être touché")))
        }

        fn valider(&self, _identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            self.verrouiller()
                .appels
                .push(format!("valider {}", datastore.nom()));
            Box::pin(ready(Ok(())))
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            self.verrouiller()
                .appels
                .push("annuler_candidate".to_owned());
            Box::pin(ready(usage("candidate ne doit pas être touché")))
        }

        fn poser_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let Some(session) = identite.session else {
                return Box::pin(ready(usage("session exigée")));
            };
            let mut etat = self.verrouiller();
            if let Some(v) = etat.verrous.get(datastore.nom())
                && v.session != session
            {
                return Box::pin(ready(Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::LockDenied,
                    "verrou tenu",
                    vec![("session-id".to_owned(), v.session.to_string())],
                ))));
            }
            etat.verrous.insert(
                datastore.nom(),
                VerrouNord {
                    datastore,
                    session,
                    utilisateur: identite.nom.clone(),
                },
            );
            Box::pin(ready(Ok(())))
        }

        fn liberer_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut etat = self.verrouiller();
            if etat
                .verrous
                .get(datastore.nom())
                .is_some_and(|v| Some(v.session) == identite.session)
            {
                etat.verrous.remove(datastore.nom());
            }
            Box::pin(ready(Ok(())))
        }

        fn session_terminee(&self, session: u32) -> FuturCoeur<'_, ()> {
            self.verrouiller()
                .verrous
                .retain(|_, v| v.session != session);
            Box::pin(ready(Ok(())))
        }

        fn tenant_verrou(&self, datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            let v = self.verrouiller().verrous.get(datastore.nom()).cloned();
            Box::pin(ready(Ok(v)))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            let c = self.verrouiller().confirmation.clone();
            Box::pin(ready(Ok(c)))
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            _entree: nos_data::codec_json::ArbreOperation,
        ) -> FuturCoeur<'_, Option<nos_data::codec_json::ArbreOperation>> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn historique(
            &self,
            _identite: &Identite,
            limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            Box::pin(ready(Ok(self.historique_recent(limite))))
        }

        fn autoriser(
            &self,
            _identite: &Identite,
            _action: ActionAcces,
            _cible: &CibleNord,
        ) -> Result<(), ErreurNord> {
            Ok(())
        }
    }

    /// Authentificateur de test : aucune authentification n'a lieu ici (l'identité est dans la requête).
    struct AuthentificateurTest;

    impl Authentificateur for AuthentificateurTest {
        fn verifier_mot_de_passe(
            &self,
            _nom: &str,
            _mot_de_passe: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusé".to_owned(),
            })
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusé".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusé".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ le banc

    struct Banc {
        coeur: Arc<CoeurTest>,
        contexte: ContextePortes,
        sim: Option<PoigneeSimulateur>,
    }

    impl Banc {
        fn nouveau() -> Banc {
            let coeur = Arc::new(CoeurTest::nouveau());
            let contexte = ContextePortes::nouveau(
                Arc::clone(&coeur) as Arc<dyn Coeur>,
                Arc::new(AuthentificateurTest),
                LimitesPortes::default(),
            );
            Banc {
                coeur,
                contexte,
                sim: None,
            }
        }

        /// Banc avec un simulateur NETCONF de `nos-testkit` derrière `sim1`.
        async fn avec_simulateur() -> Banc {
            let mut banc = Banc::nouveau();
            let mut config = ConfigSimulateur::nouvelle(
                "sim1",
                AuthentificationSim::MotDePasse {
                    utilisateur: UTILISATEUR_SIM.to_owned(),
                    mot_de_passe: MOT_DE_PASSE_SIM.to_owned(),
                },
            );
            config.schema = SchemaLeger::depuis_yaml(SCHEMA_LEGER_SIM)
                .unwrap_or_else(|e| panic!("schéma léger du simulateur : {e:?}"));
            let sim = Simulateur::demarrer(config)
                .await
                .unwrap_or_else(|e| panic!("démarrage du simulateur : {e:?}"));
            banc.coeur.brancher_simulateur("sim1", sim.adresse().port());
            banc.sim = Some(sim);
            banc
        }

        async fn envoyer(&self, requete: RequeteRestconf) -> ReponseRestconf {
            traiter(&self.contexte, &requete).await
        }

        async fn arreter(self) {
            if let Some(sim) = self.sim {
                sim.arreter().await;
            }
        }
    }

    // ------------------------------------------------------------------ requêtes et réponses

    fn identite() -> Identite {
        Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::from([192, 0, 2, 7]),
            Porte::Restconf,
        )
    }

    fn requete(methode: MethodeHttp, uri: &str) -> RequeteRestconf {
        RequeteRestconf {
            methode,
            uri: uri.to_owned(),
            en_tetes: vec![("Accept".to_owned(), JSON.to_owned())],
            corps: Vec::new(),
            identite: identite(),
        }
    }

    fn get(uri: &str) -> RequeteRestconf {
        requete(MethodeHttp::Get, uri)
    }

    trait OutilsRequete {
        fn entete(self, nom: &str, valeur: &str) -> Self;
        fn sans_entete(self, nom: &str) -> Self;
        fn avec_json(self, corps: &str) -> Self;
        fn avec_corps(self, type_contenu: &str, corps: &[u8]) -> Self;
    }

    impl OutilsRequete for RequeteRestconf {
        fn entete(mut self, nom: &str, valeur: &str) -> Self {
            self.en_tetes.push((nom.to_owned(), valeur.to_owned()));
            self
        }

        fn sans_entete(mut self, nom: &str) -> Self {
            self.en_tetes.retain(|(n, _)| !n.eq_ignore_ascii_case(nom));
            self
        }

        fn avec_json(self, corps: &str) -> Self {
            self.avec_corps(JSON, corps.as_bytes())
        }

        fn avec_corps(mut self, type_contenu: &str, corps: &[u8]) -> Self {
            self.en_tetes
                .push(("Content-Type".to_owned(), type_contenu.to_owned()));
            self.corps = corps.to_vec();
            self
        }
    }

    fn texte(r: &ReponseRestconf) -> String {
        String::from_utf8_lossy(&r.corps).into_owned()
    }

    fn entete<'a>(r: &'a ReponseRestconf, nom: &str) -> Option<&'a str> {
        r.en_tetes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.as_str())
    }

    fn valeur_json(r: &ReponseRestconf) -> Value {
        serde_json::from_slice(&r.corps)
            .unwrap_or_else(|e| panic!("corps JSON invalide ({e}) : {}", texte(r)))
    }

    /// Le membre de `v` nommé `nom`, avec ou sans préfixe de module.
    fn membre<'a>(v: &'a Value, nom: &str) -> Option<&'a Value> {
        v.as_object()?
            .iter()
            .find(|(k, _)| k.as_str() == nom || k.rsplit(':').next() == Some(nom))
            .map(|(_, v)| v)
    }

    fn chaines(v: &Value, sortie: &mut Vec<String>) {
        match v {
            Value::String(s) => sortie.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| chaines(x, sortie)),
            Value::Object(o) => o.values().for_each(|x| chaines(x, sortie)),
            _ => {}
        }
    }

    /// Toutes les chaînes JSON du corps de la réponse.
    fn toutes_les_chaines(r: &ReponseRestconf) -> Vec<String> {
        let mut sortie = Vec::new();
        chaines(&valeur_json(r), &mut sortie);
        sortie
    }

    fn contient_chaine(r: &ReponseRestconf, voulue: &str) -> bool {
        toutes_les_chaines(r).iter().any(|s| s == voulue)
    }

    fn erreur_json(r: &ReponseRestconf) -> Value {
        let v = valeur_json(r);
        membre(&v, "errors")
            .and_then(|e| membre(e, "error"))
            .and_then(|e| e.as_array())
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or_else(|| panic!("pas de corps d'erreur : {}", texte(r)))
    }

    fn etiquette(r: &ReponseRestconf) -> String {
        erreur_json(r)
            .get("error-tag")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }

    fn exiger_statut(r: &ReponseRestconf, statut: u16) {
        assert_eq!(r.statut, statut, "corps : {}", texte(r));
    }

    fn exiger_erreur(r: &ReponseRestconf, statut: u16, tag: &str) {
        exiger_statut(r, statut);
        assert_eq!(
            entete(r, "Content-Type"),
            Some(JSON),
            "type de contenu de l'erreur"
        );
        assert_eq!(etiquette(r), tag, "error-tag ; corps : {}", texte(r));
    }

    fn methodes_permises(r: &ReponseRestconf) -> Vec<String> {
        entete(r, "Allow")
            .unwrap_or_default()
            .split(',')
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .collect()
    }

    fn id_en_tete(r: &ReponseRestconf) -> String {
        let id = entete(r, "Nos-Transaction-Id")
            .unwrap_or_else(|| panic!("Nos-Transaction-Id absent (statut {})", r.statut));
        assert_eq!(id.len(), 16, "16 chiffres hexadécimaux : {id}");
        assert!(
            id.bytes().all(|b| b.is_ascii_hexdigit()),
            "hexadécimal : {id}"
        );
        id.to_owned()
    }

    const BASE: &str = "/restconf/data";

    // ================================================================== URI (§3.5.3)

    // exigence: RFC8040-3.5.3-MUST-5, RFC8040-3.5.3-MUST-6, RFC8040-3.5.3-MUST-9
    #[tokio::test]
    async fn donnees_uri_cle_composee() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/item=a,b")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "ab"), "entrée (a,b) : {}", texte(&r));
        assert!(
            !contient_chaine(&r, "ba"),
            "pas l'entrée (b,a) : {}",
            texte(&r)
        );
        // L'ordre des clés est celui de `key` : (b,a) est une autre entrée.
        let r = banc.envoyer(get("/restconf/data/ex:top/item=b,a")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "ba"), "entrée (b,a) : {}", texte(&r));
        assert!(
            !contient_chaine(&r, "ab"),
            "pas l'entrée (a,b) : {}",
            texte(&r)
        );
        // Une entrée qui n'existe pas.
        let r = banc.envoyer(get("/restconf/data/ex:top/item=a,a")).await;
        exiger_erreur(&r, 404, "invalid-value");
    }

    // exigence: RFC8040-3.5.3-MUST-8
    #[tokio::test]
    async fn donnees_uri_virgule_encodee() {
        let banc = Banc::nouveau();
        // `a%2Cb` est UNE clé « a,b ».
        let r = banc
            .envoyer(get("/restconf/data/ex:top/simple=a%2Cb"))
            .await;
        exiger_statut(&r, 200);
        assert!(
            contient_chaine(&r, "virgule"),
            "entrée « a,b » : {}",
            texte(&r)
        );
        assert!(contient_chaine(&r, "a,b"), "clé décodée : {}", texte(&r));
        // `a,b` non encodée dans une liste à clé simple : deux valeurs de clé pour une clé.
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=a,b")).await;
        exiger_erreur(&r, 400, "invalid-value");
    }

    // exigence: RFC8040-3.5.3-MUST-7, NSO-NB-RCRESSOURCE-07
    #[tokio::test]
    async fn donnees_uri_barre_encodee() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(get("/restconf/data/ex:top/simple=a%2Fb"))
            .await;
        exiger_statut(&r, 200);
        assert!(
            contient_chaine(&r, "barre"),
            "entrée « a/b » : {}",
            texte(&r)
        );
        // Décodage unique : `x%2541` est la clé littérale « x%41 » ...
        let r = banc
            .envoyer(get("/restconf/data/ex:top/simple=x%2541"))
            .await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "pct"), "clé « x%41 » : {}", texte(&r));
        // ... et `x%41` est la clé « xA », qui n'existe pas.
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=x%41")).await;
        exiger_erreur(&r, 404, "invalid-value");
    }

    // exigence: RFC8040-3.5.3-MUST-9
    #[tokio::test]
    async fn donnees_uri_nombre_de_cles_incorrect() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/item=a")).await;
        exiger_erreur(&r, 400, "invalid-value");
        let r = banc.envoyer(get("/restconf/data/ex:top/item=a,b,c")).await;
        exiger_erreur(&r, 400, "invalid-value");
        assert_eq!(r.statut, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-1, NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn donnees_uri_module_sans_prefixe() {
        let banc = Banc::nouveau();
        // `bonus` vient du module `ex-aug` : le préfixe est obligatoire au changement de module.
        let r = banc.envoyer(get("/restconf/data/ex:top/bonus")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc
            .envoyer(get("/restconf/data/ex:top/ex-aug:bonus"))
            .await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "valeur-bonus"), "{}", texte(&r));
    }

    // exigence: RFC8040-3.5.3-MUST-1, NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn donnees_uri_premier_noeud_sans_prefixe() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/top")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc.envoyer(get("/restconf/data/top/simple=a")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc.envoyer(get("/restconf/data/devices")).await;
        exiger_erreur(&r, 400, "unknown-element");
        assert_eq!(r.statut, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-2, RFC8040-3.5.3-MUST-3, RFC8040-3.5.3-MUST-4
    #[tokio::test]
    async fn donnees_uri_leaf_list() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/tags=rouge")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "rouge"), "{}", texte(&r));
        // Caractère réservé codé en %xx.
        let r = banc.envoyer(get("/restconf/data/ex:top/tags=a%2Fb")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "a/b"), "{}", texte(&r));
        // Une entrée absente.
        let r = banc.envoyer(get("/restconf/data/ex:top/tags=vert")).await;
        exiger_erreur(&r, 404, "invalid-value");
    }

    // exigence: RFC8040-3.5.3.1-MUST-1
    #[tokio::test]
    async fn donnees_uri_identifiant_invalide() {
        let banc = Banc::nouveau();
        for uri in [
            "/restconf/data/ex:top/1abc",
            "/restconf/data/ex:top/-x",
            "/restconf/data/ex:top/a%20b",
            "/restconf/data/ex:top/%zz",
            "/restconf/data/:top",
            "/restconf/data/ex:",
        ] {
            let r = banc.envoyer(get(uri)).await;
            exiger_statut(&r, 400);
        }
        let r = banc.envoyer(get("/restconf/data/ex:top/1abc")).await;
        assert_eq!(r.statut, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-1
    #[tokio::test]
    async fn donnees_uri_module_inconnu() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/inconnu:top")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc
            .envoyer(get("/restconf/data/inconnu:top/simple=a"))
            .await;
        exiger_erreur(&r, 400, "unknown-element");
        assert_eq!(r.statut, 400);
    }

    // ================================================================== GET et HEAD (§4.3, §4.2)

    // exigence: RFC8040-4.3-MUST-1, RFC8040-4.3-MUST-4
    #[tokio::test]
    async fn get_datastore_json() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get(BASE)).await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(JSON));
        let v = valeur_json(&r);
        let objet = v
            .as_object()
            .unwrap_or_else(|| panic!("objet : {}", texte(&r)));
        assert_eq!(objet.len(), 1, "un seul membre : {}", texte(&r));
        let donnees = objet
            .get("ietf-restconf:data")
            .unwrap_or_else(|| panic!("ietf-restconf:data : {}", texte(&r)));
        let top = membre(donnees, "top").unwrap_or_else(|| panic!("ex:top : {}", texte(&r)));
        assert_eq!(membre(top, "nom").and_then(Value::as_str), Some("coeur"));
        let simples = membre(top, "simple").and_then(Value::as_array);
        assert_eq!(simples.map(Vec::len), Some(ENTREES_SIMPLE), "{}", texte(&r));
        // Le contenu par défaut est `all` : les données d'état sont servies avec la configuration.
        let compteur = membre(top, "etat").and_then(|e| membre(e, "compteur"));
        assert_eq!(compteur.and_then(Value::as_u64), Some(1), "{}", texte(&r));
    }

    // exigence: RFC8040-4.3-MUST-9
    #[tokio::test]
    async fn get_instance_absente_404() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=zzz")).await;
        exiger_erreur(&r, 404, "invalid-value");
        let r = banc.envoyer(get("/restconf/data/ex:autre")).await;
        exiger_erreur(&r, 404, "invalid-value");
        let r = banc
            .envoyer(get("/restconf/data/ex:top/simple=zzz/valeur"))
            .await;
        exiger_erreur(&r, 404, "invalid-value");
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-4.3-MUST-5, RFC8040-4.3-MUST-8
    #[tokio::test]
    async fn get_liste_plusieurs_entrees_xml_400() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(
                get("/restconf/data/ex:top/simple")
                    .sans_entete("Accept")
                    .entete("Accept", XML),
            )
            .await;
        exiger_statut(&r, 400);
        // Une seule entrée : le XML sait la servir.
        banc.coeur.ecrire_direct(|a| {
            for cle in ["b", "a,b", "a/b", "x%41"] {
                a.supprimer(&ch(&format!("/ex:top/simple[id='{cle}']")))
                    .unwrap_or_else(|e| panic!("supprimer {cle} : {e:?}"));
            }
        });
        let r = banc
            .envoyer(
                get("/restconf/data/ex:top/simple")
                    .sans_entete("Accept")
                    .entete("Accept", XML),
            )
            .await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(XML));
        assert!(texte(&r).contains("<valeur"), "{}", texte(&r));
    }

    // exigence: RFC8040-4.3-MUST-6
    #[tokio::test]
    async fn get_liste_plusieurs_entrees_json_tableau() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/simple")).await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(JSON));
        let v = valeur_json(&r);
        let tableau = membre(&v, "simple").and_then(Value::as_array);
        assert_eq!(tableau.map(Vec::len), Some(ENTREES_SIMPLE), "{}", texte(&r));
        let mut ids = Vec::new();
        for entree in tableau.map(Vec::as_slice).unwrap_or_default() {
            ids.push(
                membre(entree, "id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            );
        }
        ids.sort();
        assert_eq!(ids, ["a", "a,b", "a/b", "b", "x%41"], "{}", texte(&r));
    }

    // exigence: RFC8040-4.3-MUST-10
    #[tokio::test]
    async fn get_ressource_operation_405() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/operations/ex:reset")).await;
        exiger_erreur(&r, 405, "operation-not-supported");
        assert!(
            methodes_permises(&r).contains(&"POST".to_owned()),
            "Allow : {:?}",
            entete(&r, "Allow")
        );
    }

    // exigence: RFC8040-3.5.4-MUST-2, RFC8040-3.5.4-MUST-3
    #[tokio::test]
    async fn get_feuille_defaut_non_ecrite() {
        let banc = Banc::nouveau();
        // `niveau` n'a jamais été écrite : `GET` direct rend le défaut (5).
        let r = banc.envoyer(get("/restconf/data/ex:top/niveau")).await;
        exiger_statut(&r, 200);
        let v = valeur_json(&r);
        assert_eq!(
            membre(&v, "niveau").and_then(Value::as_u64),
            Some(5),
            "{}",
            texte(&r)
        );
        // Même en mode `trim` : la règle de la feuille cible prime sur le mode de base.
        let r = banc
            .envoyer(get("/restconf/data/ex:top/niveau?with-defaults=trim"))
            .await;
        exiger_statut(&r, 200);
        let v = valeur_json(&r);
        assert_eq!(
            membre(&v, "niveau").and_then(Value::as_u64),
            Some(5),
            "{}",
            texte(&r)
        );
        // Le mode de base est `explicit` : le défaut non écrit n'est pas dans le conteneur parent.
        let r = banc.envoyer(get("/restconf/data/ex:top")).await;
        exiger_statut(&r, 200);
        assert!(!texte(&r).contains("niveau"), "{}", texte(&r));
    }

    // exigence: RFC8040-4.2-MUST-1, RFC8040-4.2-MUST-3
    #[tokio::test]
    async fn head_comme_get_sans_corps() {
        let banc = Banc::nouveau();
        let uri = "/restconf/data/ex:top/simple=a";
        let g = banc.envoyer(get(uri)).await;
        let h = banc.envoyer(requete(MethodeHttp::Head, uri)).await;
        exiger_statut(&g, 200);
        assert_eq!(h.statut, g.statut);
        assert!(h.corps.is_empty(), "HEAD sans corps : {}", texte(&h));
        assert_eq!(entete(&h, "Content-Type"), entete(&g, "Content-Type"));
        assert!(entete(&h, "ETag").is_some(), "ETag de HEAD");
        assert_eq!(entete(&h, "ETag"), entete(&g, "ETag"));
        assert_eq!(entete(&h, "Last-Modified"), entete(&g, "Last-Modified"));
    }

    // exigence: RFC8040-4.2-MUST-3
    #[tokio::test]
    async fn head_absent_404() {
        let banc = Banc::nouveau();
        let h = banc
            .envoyer(requete(
                MethodeHttp::Head,
                "/restconf/data/ex:top/simple=zzz",
            ))
            .await;
        exiger_statut(&h, 404);
        assert!(h.corps.is_empty(), "HEAD sans corps : {}", texte(&h));
        assert!(entete(&h, "Cache-Control").is_some());
    }

    // exigence: RFC8040-4.3-MUST-2
    #[tokio::test]
    async fn get_uri_sans_racine_404() {
        let banc = Banc::nouveau();
        for uri in ["/", "/data/ex:top", "/ex:top", "/restconfx/data"] {
            let r = banc.envoyer(get(uri)).await;
            exiger_statut(&r, 404);
        }
        let r = banc.envoyer(get("/")).await;
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-4.2-MUST-2
    #[tokio::test]
    async fn head_uri_sans_racine_404() {
        let banc = Banc::nouveau();
        for uri in ["/", "/data/ex:top", "/ex:top"] {
            let r = banc.envoyer(requete(MethodeHttp::Head, uri)).await;
            exiger_statut(&r, 404);
            assert!(r.corps.is_empty(), "HEAD sans corps");
        }
    }

    // ================================================================== OPTIONS (§4.1)

    // exigence: RFC8040-4.1-MUST-1, RFC8040-4.1-MUST-2
    #[tokio::test]
    async fn options_allow_et_accept_patch() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(
                MethodeHttp::Options,
                "/restconf/data/ex:top/simple=a",
            ))
            .await;
        exiger_statut(&r, 200);
        let permises = methodes_permises(&r);
        for m in ["GET", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS"] {
            assert!(
                permises.contains(&m.to_owned()),
                "{m} absent de Allow : {permises:?}"
            );
        }
        let accept_patch = entete(&r, "Accept-Patch").unwrap_or_default();
        assert!(accept_patch.contains(JSON), "Accept-Patch : {accept_patch}");
        assert!(accept_patch.contains(XML), "Accept-Patch : {accept_patch}");
        // Le datastore aussi.
        let r = banc.envoyer(requete(MethodeHttp::Options, BASE)).await;
        exiger_statut(&r, 200);
        let permises = methodes_permises(&r);
        for m in ["GET", "HEAD", "POST", "PUT", "PATCH", "OPTIONS"] {
            assert!(
                permises.contains(&m.to_owned()),
                "{m} absent de Allow : {permises:?}"
            );
        }
        assert!(entete(&r, "Accept-Patch").is_some());
    }

    // exigence: RFC8040-4.1-MUST-1
    #[tokio::test]
    async fn options_operation_allow() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(
                MethodeHttp::Options,
                "/restconf/operations/ex:reset",
            ))
            .await;
        exiger_statut(&r, 200);
        let permises = methodes_permises(&r);
        assert!(permises.contains(&"POST".to_owned()), "{permises:?}");
        assert!(permises.contains(&"OPTIONS".to_owned()), "{permises:?}");
        assert!(!permises.contains(&"PUT".to_owned()), "{permises:?}");
        assert!(!permises.contains(&"PATCH".to_owned()), "{permises:?}");
        assert!(!permises.contains(&"DELETE".to_owned()), "{permises:?}");
    }

    // ================================================================== POST (§4.4.1)

    // exigence: RFC8040-4.4.1-MUST-3, RFC8040-5.4-MUST-1, NSO-NB-RCMETHODE-02, NSO-NB-RCMETHODE-03
    #[tokio::test]
    async fn post_creation_201_location() {
        let banc = Banc::nouveau();
        // Enfant d'un conteneur : une entrée de liste à clé simple.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"nouveau","valeur":"vn"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        let lieu = entete(&r, "Location").unwrap_or_default();
        assert!(
            lieu.ends_with("/restconf/data/ex:top/simple=nouveau"),
            "Location : {lieu}"
        );
        assert!(
            !texte(&r).contains("errors"),
            "pas d'informations d'erreur : {}",
            texte(&r)
        );
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='nouveau']/valeur").as_deref(),
            Some("vn")
        );
        // Clé composée : une seule clé dans l'URI, séparée par une virgule.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:item":[{"k1":"c","k2":"d","val":"cd"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        let lieu = entete(&r, "Location").unwrap_or_default();
        assert!(
            lieu.ends_with("/restconf/data/ex:top/item=c,d"),
            "Location : {lieu}"
        );
        // Caractères réservés de la clé : codés en %xx dans le `Location`.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"p,q/r","valeur":"v"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        let lieu = entete(&r, "Location").unwrap_or_default();
        assert!(
            lieu.ends_with("/restconf/data/ex:top/simple=p%2Cq%2Fr"),
            "Location : {lieu}"
        );
        assert!(existe(&banc.coeur.running(), "/ex:top/simple[id='p,q/r']"));
        // Enfant d'une entrée de liste : une feuille.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top/simple=b")
                    .avec_json(r#"{"ex:note":"nb"}"#),
            )
            .await;
        exiger_statut(&r, 201);
        let lieu = entete(&r, "Location").unwrap_or_default();
        assert!(
            lieu.ends_with("/restconf/data/ex:top/simple=b/note"),
            "Location : {lieu}"
        );
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='b']/note").as_deref(),
            Some("nb")
        );
    }

    // exigence: RFC8040-4.4.1-MUST-4, RFC8040-4.4.1-MUST-5
    #[tokio::test]
    async fn post_existant_409() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"a","valeur":"autre"}]}"#),
            )
            .await;
        exiger_erreur(&r, 409, "data-exists");
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va"),
            "l'entrée existante n'est pas modifiée"
        );
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucun commit");
        // Une feuille existante aussi.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:nom":"autre"}"#),
            )
            .await;
        exiger_erreur(&r, 409, "data-exists");
    }

    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn post_deux_instances_400() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        // Deux entrées d'une liste dans un seul corps.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"x1"},{"id":"x2"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "malformed-message");
        // Deux membres de premier niveau.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"x1"}],"ex:item":[{"k1":"x","k2":"y"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "malformed-message");
        assert!(!existe(&banc.coeur.running(), "/ex:top/simple[id='x1']"));
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucun commit");
    }

    // exigence: RFC8040-4.4-MUST-1
    #[tokio::test]
    async fn post_datastore_conteneur_racine() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(MethodeHttp::Post, BASE).avec_json(r#"{"ex:autre":{"x":"1"}}"#))
            .await;
        exiger_statut(&r, 201);
        let lieu = entete(&r, "Location").unwrap_or_default();
        assert!(
            lieu.ends_with("/restconf/data/ex:autre"),
            "Location : {lieu}"
        );
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:autre/x").as_deref(),
            Some("1")
        );
        // Le conteneur existe maintenant : un second `POST` échoue.
        let r = banc
            .envoyer(requete(MethodeHttp::Post, BASE).avec_json(r#"{"ex:autre":{"x":"2"}}"#))
            .await;
        exiger_erreur(&r, 409, "data-exists");
    }

    // ================================================================== PUT (§4.5)

    // exigence: RFC8040-4.5-MUST-1, NSO-NB-RCMETHODE-05
    #[tokio::test]
    async fn put_cree_201_remplace_204() {
        let banc = Banc::nouveau();
        let uri = "/restconf/data/ex:top/simple=n1";
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, uri)
                    .avec_json(r#"{"ex:simple":[{"id":"n1","valeur":"v","note":"n"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='n1']/note").as_deref(),
            Some("n")
        );
        // La ressource existe : remplacement, `204` sans corps ; la feuille absente du corps disparaît.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, uri)
                    .avec_json(r#"{"ex:simple":[{"id":"n1","valeur":"v2"}]}"#),
            )
            .await;
        exiger_statut(&r, 204);
        assert!(r.corps.is_empty(), "204 sans corps");
        let running = banc.coeur.running();
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='n1']/valeur").as_deref(),
            Some("v2")
        );
        assert!(
            !existe(&running, "/ex:top/simple[id='n1']/note"),
            "remplacement, pas fusion"
        );
        // Une feuille existante.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                    .avec_json(r#"{"ex:nom":"nouveau"}"#),
            )
            .await;
        exiger_statut(&r, 204);
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/nom").as_deref(),
            Some("nouveau")
        );
    }

    // exigence: RFC8040-4.5-MUST-2, RFC8040-4.5-MUST-3
    #[tokio::test]
    async fn put_sans_corps_400() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let uri = "/restconf/data/ex:top/simple=a";
        let r = banc.envoyer(requete(MethodeHttp::Put, uri)).await;
        exiger_statut(&r, 400);
        let r = banc
            .envoyer(requete(MethodeHttp::Put, uri).avec_json(""))
            .await;
        exiger_statut(&r, 400);
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
        assert!(existe(
            &banc.coeur.running(),
            "/ex:top/simple[id='a']/valeur"
        ));
    }

    // exigence: RFC8040-4.5-MUST-4
    #[tokio::test]
    async fn put_datastore_entier() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(MethodeHttp::Put, BASE).avec_json(
                r#"{"ietf-restconf:data":{"ex:top":{"nom":"seul"},"ex:autre":{"x":"1"}}}"#,
            ))
            .await;
        exiger_statut(&r, 204);
        let running = banc.coeur.running();
        assert_eq!(texte_de(&running, "/ex:top/nom").as_deref(), Some("seul"));
        assert_eq!(texte_de(&running, "/ex:autre/x").as_deref(), Some("1"));
        assert!(
            !existe(&running, "/ex:top/simple[id='a']"),
            "toute la config est remplacée"
        );
        assert!(!existe(&running, "/ex:top/item[k1='a'][k2='b']"));
        assert!(!existe(&running, "/ex:top/ex-aug:bonus"));
    }

    // exigence: RFC8040-4.5-MUST-7, RFC8040-4.5-MUST-8
    #[tokio::test]
    async fn put_cle_differente() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/simple=a")
                    .avec_json(r#"{"ex:simple":[{"id":"b","valeur":"x"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        let running = banc.coeur.running();
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='b']/valeur").as_deref(),
            Some("vb")
        );
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
        // Clé composée : un seul des deux composants change.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/item=a,b")
                    .avec_json(r#"{"ex:item":[{"k1":"a","k2":"z","val":"x"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
    }

    // exigence: RFC8040-4.5-MUST-6
    #[tokio::test]
    async fn put_leaf_list_autre_valeur() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/tags=rouge")
                    .avec_json(r#"{"ex:tags":["bleu"]}"#),
            )
            .await;
        exiger_statut(&r, 400);
        let running = banc.coeur.running();
        assert!(
            existe(&running, "/ex:top/tags[.='rouge']"),
            "valeur inchangée"
        );
        assert!(!existe(&running, "/ex:top/tags[.='bleu']"));
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
    }

    // ================================================================== PATCH (§4.6, §4.6.1)

    // exigence: RFC8040-4.6-MUST-1, NSO-NB-RCMETHODE-04
    #[tokio::test]
    async fn patch_fusion_204() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Patch, "/restconf/data/ex:top/simple=a")
                    .avec_json(r#"{"ex:simple":[{"id":"a","valeur":"nouveau"}]}"#),
            )
            .await;
        exiger_statut(&r, 204);
        assert!(r.corps.is_empty(), "204 sans corps");
        let running = banc.coeur.running();
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("nouveau")
        );
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='a']/note").as_deref(),
            Some("na"),
            "la feuille non envoyée est conservée (fusion)"
        );
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='b']/valeur").as_deref(),
            Some("vb")
        );
    }

    // exigence: RFC8040-4.6-MUST-2
    #[tokio::test]
    async fn patch_absent_404() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Patch, "/restconf/data/ex:top/simple=zzz")
                    .avec_json(r#"{"ex:simple":[{"id":"zzz","valeur":"v"}]}"#),
            )
            .await;
        exiger_erreur(&r, 404, "invalid-value");
        assert!(
            !existe(&banc.coeur.running(), "/ex:top/simple[id='zzz']"),
            "rien n'est créé"
        );
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucun commit");
    }

    // exigence: RFC8040-4.6.1-MUST-1, RFC8040-4.6.1-MUST-2, RFC8040-5.2-MUST-4
    #[tokio::test]
    async fn patch_sans_corps_et_mauvais_type() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let uri = "/restconf/data/ex:top/simple=a";
        let r = banc.envoyer(requete(MethodeHttp::Patch, uri)).await;
        exiger_statut(&r, 400);
        let r = banc
            .envoyer(requete(MethodeHttp::Patch, uri).avec_corps(
                "application/json",
                br#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#,
            ))
            .await;
        exiger_erreur(&r, 415, "invalid-value");
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
    }

    // exigence: RFC8040-4.6.1-MUST-4, RFC8040-4.6.1-MUST-5
    #[tokio::test]
    async fn patch_change_cle() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Patch, "/restconf/data/ex:top/simple=a")
                    .avec_json(r#"{"ex:simple":[{"id":"b","valeur":"x"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        let running = banc.coeur.running();
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        assert_eq!(
            texte_de(&running, "/ex:top/simple[id='b']/valeur").as_deref(),
            Some("vb")
        );
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
    }

    // exigence: RFC8040-4.6.1-MUST-3
    #[tokio::test]
    async fn patch_leaf_list() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Patch, "/restconf/data/ex:top/tags=rouge")
                    .avec_json(r#"{"ex:tags":["bleu"]}"#),
            )
            .await;
        exiger_statut(&r, 400);
        let running = banc.coeur.running();
        assert!(
            existe(&running, "/ex:top/tags[.='rouge']"),
            "valeur inchangée"
        );
        assert!(!existe(&running, "/ex:top/tags[.='bleu']"));
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
    }

    // ================================================================== DELETE (§4.7)

    // exigence: RFC8040-4.7-MUST-1, NSO-NB-RCMETHODE-06
    #[tokio::test]
    async fn delete_204() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(
                MethodeHttp::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await;
        exiger_statut(&r, 204);
        assert!(r.corps.is_empty(), "204 sans corps");
        let running = banc.coeur.running();
        assert!(!existe(&running, "/ex:top/simple[id='b']"));
        assert!(
            existe(&running, "/ex:top/simple[id='a']"),
            "les autres entrées restent"
        );
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=b")).await;
        exiger_erreur(&r, 404, "invalid-value");
        // Une entrée de leaf-list.
        let r = banc
            .envoyer(requete(
                MethodeHttp::Delete,
                "/restconf/data/ex:top/tags=rouge",
            ))
            .await;
        exiger_statut(&r, 204);
        let running = banc.coeur.running();
        assert!(!existe(&running, "/ex:top/tags[.='rouge']"));
        assert!(existe(&running, "/ex:top/tags[.='a/b']"));
    }

    // exigence: RFC8040-4.7-MUST-1
    #[tokio::test]
    async fn delete_absent_404() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(requete(
                MethodeHttp::Delete,
                "/restconf/data/ex:top/simple=zzz",
            ))
            .await;
        exiger_erreur(&r, 404, "invalid-value");
        let r = banc
            .envoyer(requete(MethodeHttp::Delete, "/restconf/data/ex:autre"))
            .await;
        exiger_erreur(&r, 404, "invalid-value");
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucun commit");
    }

    // exigence: RFC8040-4.7-MUST-2, RFC8040-4.7-MUST-3
    #[tokio::test]
    async fn delete_liste_sans_cle_400() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(requete(MethodeHttp::Delete, "/restconf/data/ex:top/simple"))
            .await;
        exiger_statut(&r, 400);
        let r = banc
            .envoyer(requete(MethodeHttp::Delete, "/restconf/data/ex:top/tags"))
            .await;
        exiger_statut(&r, 400);
        let running = banc.coeur.running();
        for cle in ["a", "b", "a,b", "a/b", "x%41"] {
            assert!(
                existe(&running, &format!("/ex:top/simple[id='{cle}']")),
                "{cle} supprimée"
            );
        }
        assert!(existe(&running, "/ex:top/tags[.='rouge']"));
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est supprimé");
    }

    // ================================================================== encodage et en-têtes (§5)

    // exigence: RFC8040-5.2-MUST-1, RFC8040-5.2-MUST-3, RFC8040-5.2-MUST-5
    #[tokio::test]
    async fn accept_xml_puis_406() {
        let banc = Banc::nouveau();
        let uri = "/restconf/data/ex:top/simple=a";
        let r = banc
            .envoyer(get(uri).sans_entete("Accept").entete("Accept", XML))
            .await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(XML));
        let t = texte(&r);
        assert!(t.trim_start().starts_with('<'), "XML : {t}");
        assert!(t.contains("<valeur") && t.contains("va"), "{t}");
        let r = banc.envoyer(get(uri)).await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(JSON));
        let r = banc
            .envoyer(get(uri).sans_entete("Accept").entete("Accept", "text/html"))
            .await;
        exiger_erreur_quelconque_type(&r, 406, "invalid-value");
    }

    /// Comme `exiger_erreur`, sans exiger le type de contenu JSON (le client n'a accepté aucun type
    /// servi : le serveur choisit entre les deux types `yang-data`).
    fn exiger_erreur_quelconque_type(r: &ReponseRestconf, statut: u16, tag: &str) {
        exiger_statut(r, statut);
        let type_contenu = entete(r, "Content-Type").unwrap_or_default();
        assert!(
            type_contenu == JSON || type_contenu == XML,
            "type de l'erreur : {type_contenu}"
        );
        let t = texte(r);
        assert!(t.contains(tag), "error-tag {tag} : {t}");
    }

    // exigence: RFC8040-5.2-MUST-2
    #[tokio::test]
    async fn corps_sans_content_type_400() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let mut r = requete(MethodeHttp::Put, "/restconf/data/ex:top/nom");
        r.corps = br#"{"ex:nom":"x"}"#.to_vec();
        let rep = banc.envoyer(r).await;
        exiger_erreur(&rep, 400, "malformed-message");
        let mut r = requete(MethodeHttp::Post, "/restconf/data/ex:top");
        r.corps = br#"{"ex:simple":[{"id":"x"}]}"#.to_vec();
        let rep = banc.envoyer(r).await;
        exiger_erreur(&rep, 400, "malformed-message");
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
    }

    // exigence: RFC8040-5.2-MUST-4
    #[tokio::test]
    async fn content_type_inconnu_415() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        for methode in [MethodeHttp::Put, MethodeHttp::Post, MethodeHttp::Patch] {
            let r = banc
                .envoyer(
                    requete(methode, "/restconf/data/ex:top/nom")
                        .avec_corps("application/x-foo", br#"{"ex:nom":"x"}"#),
                )
                .await;
            exiger_erreur(&r, 415, "invalid-value");
        }
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
    }

    // exigence: RFC8040-5.5-MUST-1
    #[tokio::test]
    async fn cache_control_partout() {
        let banc = Banc::nouveau();
        let mut reponses = vec![
            banc.envoyer(get("/restconf/data/ex:top/simple=a")).await,
            banc.envoyer(get(BASE)).await,
            banc.envoyer(get("/restconf/data/ex:top/simple=zzz")).await,
            banc.envoyer(get("/restconf/data/top")).await,
            banc.envoyer(get("/restconf/operations/ex:reset")).await,
            banc.envoyer(requete(MethodeHttp::Head, "/restconf/data/ex:top"))
                .await,
            banc.envoyer(requete(MethodeHttp::Options, "/restconf/data/ex:top"))
                .await,
            banc.envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            )
            .await,
            banc.envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            )
            .await,
            banc.envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                    .avec_json(r#"{"ex:nom":"z"}"#),
            )
            .await,
            banc.envoyer(
                requete(MethodeHttp::Patch, "/restconf/data/ex:top/simple=a")
                    .avec_json(r#"{"ex:simple":[{"id":"a","note":"z"}]}"#),
            )
            .await,
            banc.envoyer(requete(
                MethodeHttp::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await,
            banc.envoyer(requete(MethodeHttp::Put, "/restconf/data/ex:top/nom"))
                .await,
        ];
        reponses.push(
            banc.envoyer(
                get("/restconf/data/ex:top")
                    .sans_entete("Accept")
                    .entete("Accept", "text/html"),
            )
            .await,
        );
        let mut statuts: Vec<u16> = reponses.iter().map(|r| r.statut).collect();
        statuts.sort_unstable();
        for r in &reponses {
            let cache = entete(r, "Cache-Control");
            assert!(
                cache.is_some_and(|c| c.contains("no-cache") || c.contains("no-store")),
                "Cache-Control absent (statut {}) : {:?}",
                r.statut,
                cache
            );
        }
        assert!(
            statuts.iter().any(|s| *s >= 400),
            "des erreurs ont été testées : {statuts:?}"
        );
        assert!(
            statuts.iter().any(|s| *s < 300),
            "des succès ont été testés : {statuts:?}"
        );
    }

    // exigence: RFC8040-5.4-MUST-1
    #[tokio::test]
    async fn reponses_2xx_sans_erreurs() {
        let banc = Banc::nouveau();
        let reponses = vec![
            banc.envoyer(get("/restconf/data/ex:top")).await,
            banc.envoyer(get(BASE)).await,
            banc.envoyer(requete(MethodeHttp::Options, BASE)).await,
            banc.envoyer(requete(MethodeHttp::Head, "/restconf/data/ex:top"))
                .await,
            banc.envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            )
            .await,
            banc.envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                    .avec_json(r#"{"ex:nom":"z"}"#),
            )
            .await,
            banc.envoyer(
                requete(MethodeHttp::Patch, "/restconf/data/ex:top/simple=a")
                    .avec_json(r#"{"ex:simple":[{"id":"a","note":"z"}]}"#),
            )
            .await,
            banc.envoyer(requete(
                MethodeHttp::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await,
        ];
        for r in &reponses {
            assert!(
                (200..300).contains(&r.statut),
                "statut {} : {}",
                r.statut,
                texte(r)
            );
            assert!(
                !texte(r).contains("ietf-restconf:errors") && !texte(r).contains("<errors"),
                "pas d'informations d'erreur dans une réponse 2xx : {}",
                texte(r)
            );
        }
    }

    // ================================================================== erreurs (§7)

    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test]
    async fn erreur_corps_json() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=zzz")).await;
        exiger_statut(&r, 404);
        assert_eq!(entete(&r, "Content-Type"), Some(JSON));
        let v = valeur_json(&r);
        let objet = v
            .as_object()
            .unwrap_or_else(|| panic!("objet : {}", texte(&r)));
        assert_eq!(objet.len(), 1, "un seul membre : {}", texte(&r));
        let erreurs = objet
            .get("ietf-restconf:errors")
            .unwrap_or_else(|| panic!("ietf-restconf:errors : {}", texte(&r)));
        let liste = membre(erreurs, "error").and_then(Value::as_array);
        assert_eq!(liste.map(Vec::len), Some(1), "{}", texte(&r));
        let e = erreur_json(&r);
        assert_eq!(
            e.get("error-tag").and_then(Value::as_str),
            Some("invalid-value")
        );
        let genre = e
            .get("error-type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(
            ["transport", "rpc", "protocol", "application"].contains(&genre),
            "error-type : {genre}"
        );
        // Tous les champs d'une erreur riche.
        let riche = ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: EtiquetteErreur::LockDenied,
            chemin: Some("/ex:top/simple[id='a']".to_owned()),
            message: "verrou tenu".to_owned(),
            app_tag: Some("candidate-perime".to_owned()),
            info: vec![("session-id".to_owned(), "7".to_owned())],
        };
        let r = reponse_erreur(&riche, SituationHttp::Generale, FormatCorps::Json);
        exiger_statut(&r, 409);
        assert_eq!(entete(&r, "Content-Type"), Some(JSON));
        let e = erreur_json(&r);
        assert_eq!(
            e.get("error-type").and_then(Value::as_str),
            Some("application")
        );
        assert_eq!(
            e.get("error-tag").and_then(Value::as_str),
            Some("lock-denied")
        );
        assert_eq!(
            e.get("error-app-tag").and_then(Value::as_str),
            Some("candidate-perime")
        );
        assert_eq!(
            e.get("error-path").and_then(Value::as_str),
            Some("/ex:top/simple[id='a']")
        );
        assert_eq!(
            e.get("error-message").and_then(Value::as_str),
            Some("verrou tenu")
        );
        let info = e
            .get("error-info")
            .map(Value::to_string)
            .unwrap_or_default();
        assert!(
            info.contains("session-id") && info.contains('7'),
            "error-info : {info}"
        );
        // Le même au format XML.
        let r = reponse_erreur(&riche, SituationHttp::Generale, FormatCorps::Xml);
        exiger_statut(&r, 409);
        assert_eq!(entete(&r, "Content-Type"), Some(XML));
        let t = texte(&r);
        assert!(t.contains("<error-tag>lock-denied</error-tag>"), "{t}");
        assert!(t.contains("errors"), "{t}");
    }

    // exigence: RFC8040-7.1-MUST-2
    #[tokio::test]
    async fn erreur_sans_accept_type_fixe() {
        let banc = Banc::nouveau();
        let mut types = Vec::new();
        for uri in [
            "/restconf/data/ex:top/simple=zzz",
            "/restconf/data/top",
            "/restconf/data/ex:top/item=a",
            "/restconf/operations/ex:reset",
        ] {
            let r = banc.envoyer(get(uri).sans_entete("Accept")).await;
            assert!(r.statut >= 400, "erreur attendue pour {uri} : {}", r.statut);
            let type_contenu = entete(&r, "Content-Type").unwrap_or_default().to_owned();
            assert!(
                type_contenu == JSON || type_contenu == XML,
                "type de l'erreur pour {uri} : {type_contenu}"
            );
            types.push(type_contenu);
        }
        assert!(
            types.windows(2).all(|p| p[0] == p[1]),
            "toujours le même type : {types:?}"
        );
    }

    // exigence: RFC8040-7.1-MUST-1, BRIEF-TEST-1
    #[tokio::test]
    async fn table_error_tag_vers_statut() {
        let attendu: [(EtiquetteErreur, u16); 19] = [
            (EtiquetteErreur::InUse, 409),
            (EtiquetteErreur::InvalidValue, 400),
            (EtiquetteErreur::TooBig, 413),
            (EtiquetteErreur::MissingAttribute, 400),
            (EtiquetteErreur::BadAttribute, 400),
            (EtiquetteErreur::UnknownAttribute, 400),
            (EtiquetteErreur::MissingElement, 400),
            (EtiquetteErreur::BadElement, 400),
            (EtiquetteErreur::UnknownElement, 400),
            (EtiquetteErreur::UnknownNamespace, 400),
            (EtiquetteErreur::AccessDenied, 403),
            (EtiquetteErreur::LockDenied, 409),
            (EtiquetteErreur::ResourceDenied, 409),
            (EtiquetteErreur::RollbackFailed, 500),
            (EtiquetteErreur::DataExists, 409),
            (EtiquetteErreur::DataMissing, 409),
            (EtiquetteErreur::OperationNotSupported, 501),
            (EtiquetteErreur::OperationFailed, 500),
            (EtiquetteErreur::MalformedMessage, 400),
        ];
        assert_eq!(EtiquetteErreur::TOUTES.len(), 19);
        let erreur =
            |tag: EtiquetteErreur| protocole(TypeErreur::Application, tag, "message", Vec::new());
        for (tag, statut) in attendu {
            assert!(EtiquetteErreur::TOUTES.contains(&tag));
            let r = reponse_erreur(&erreur(tag), SituationHttp::Generale, FormatCorps::Json);
            assert_eq!(r.statut, statut, "statut de {}", tag.texte());
            assert_eq!(entete(&r, "Content-Type"), Some(JSON));
            assert_eq!(etiquette(&r), tag.texte());
        }
        // `partial-operation` (obsolète) se replie sur `operation-failed`.
        let repli = EtiquetteErreur::depuis_texte("partial-operation");
        assert_eq!(repli, Some(EtiquetteErreur::OperationFailed));
        // Les autres cas du tableau du contrat.
        let cas: [(EtiquetteErreur, SituationHttp, u16); 8] = [
            (
                EtiquetteErreur::InvalidValue,
                SituationHttp::RessourceCibleAbsente,
                404,
            ),
            (
                EtiquetteErreur::InvalidValue,
                SituationHttp::RepresentationNonServie,
                406,
            ),
            (
                EtiquetteErreur::InvalidValue,
                SituationHttp::TypeMediaNonSupporte,
                415,
            ),
            (
                EtiquetteErreur::TooBig,
                SituationHttp::ReponseTropGrosse,
                400,
            ),
            (
                EtiquetteErreur::AccessDenied,
                SituationHttp::NonAuthentifie,
                401,
            ),
            (
                EtiquetteErreur::OperationNotSupported,
                SituationHttp::MethodeRefusee,
                405,
            ),
            (
                EtiquetteErreur::OperationFailed,
                SituationHttp::PreconditionFausse,
                412,
            ),
            (
                EtiquetteErreur::DataExists,
                SituationHttp::RessourceCibleAbsente,
                409,
            ),
        ];
        for (tag, situation, statut) in cas {
            let r = reponse_erreur(&erreur(tag), situation, FormatCorps::Json);
            assert_eq!(r.statut, statut, "{} en {situation:?}", tag.texte());
            assert!(entete(&r, "Cache-Control").is_some());
            if statut == 401 {
                let auth = entete(&r, "WWW-Authenticate").unwrap_or_default();
                assert!(auth.contains("Basic"), "WWW-Authenticate : {auth}");
            }
            if statut == 405 {
                assert!(entete(&r, "Allow").is_some(), "Allow sur un 405");
            }
        }
    }

    // exigence: RFC7950-8.1-MUST-6
    #[tokio::test]
    async fn erreur_validation_ecriture_400() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/niveau")
                    .avec_json(r#"{"ex:niveau":99}"#),
            )
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        let chemin = erreur_json(&r)
            .get("error-path")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        assert!(
            chemin.contains("top") && chemin.ends_with("niveau"),
            "error-path : {chemin}"
        );
        assert!(
            !existe(&banc.coeur.running(), "/ex:top/niveau"),
            "rien n'est écrit"
        );
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucun commit");
        // Valeur dans la plage : acceptée (la plage n'est pas refusée en bloc).
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/niveau")
                    .avec_json(r#"{"ex:niveau":7}"#),
            )
            .await;
        assert!(
            r.statut == 201 || r.statut == 204,
            "statut {} : {}",
            r.statut,
            texte(&r)
        );
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/niveau").as_deref(),
            Some("7")
        );
    }

    // ================================================================== horodatage et ETag

    // exigence: RFC8040-3.4.1.2-MUST-1, RFC8040-3.4.1.2-MUST-2, RFC8040-3.4.1.2-MUST-3
    #[tokio::test]
    async fn etag_et_last_modified_datastore() {
        let banc = Banc::nouveau();
        let r1 = banc.envoyer(get(BASE)).await;
        exiger_statut(&r1, 200);
        let etag = entete(&r1, "ETag").unwrap_or_default().to_owned();
        assert!(
            etag.len() > 2 && etag.trim_start_matches("W/").starts_with('"') && etag.ends_with('"'),
            "ETag entre guillemets : {etag}"
        );
        let modifie = entete(&r1, "Last-Modified").unwrap_or_default().to_owned();
        assert!(modifie.ends_with(" GMT"), "date HTTP : {modifie}");
        // Rien n'a changé : mêmes valeurs.
        let r2 = banc.envoyer(get(BASE)).await;
        assert_eq!(entete(&r2, "ETag"), Some(etag.as_str()));
        assert_eq!(entete(&r2, "Last-Modified"), Some(modifie.as_str()));
        // Une écriture de configuration : l'ETag est tenu à jour et rendu dans la réponse de lecture.
        banc.coeur
            .ecrire_direct(|a| poser(a, "/ex:top/nom", "autre-nom"));
        let r3 = banc.envoyer(get(BASE)).await;
        let etag3 = entete(&r3, "ETag").unwrap_or_default().to_owned();
        assert!(
            !etag3.is_empty() && etag3 != etag,
            "ETag changé : {etag} -> {etag3}"
        );
        assert_ne!(entete(&r3, "Last-Modified"), Some(modifie.as_str()));
        // Le `ETag` d'une ressource est servi aussi.
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=a")).await;
        assert!(
            entete(&r, "ETag").is_some_and(|e| !e.is_empty()),
            "ETag de la ressource"
        );
    }

    // exigence: RFC8040-3.4.1.2-MUST-4, RFC8040-3.4.1.1-MUST-1, RFC8040-3.5.2-MUST-3
    #[tokio::test]
    async fn etag_ecriture_config_contre_etat() {
        let banc = Banc::nouveau();
        let avant = banc.envoyer(get(BASE)).await;
        let etag0 = entete(&avant, "ETag").unwrap_or_default().to_owned();
        let top0 = banc.envoyer(get("/restconf/data/ex:top")).await;
        let etag_top0 = entete(&top0, "ETag").unwrap_or_default().to_owned();
        assert!(!etag0.is_empty() && !etag_top0.is_empty());
        // Écriture de configuration par RESTCONF : l'ETag du datastore change.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                    .avec_json(r#"{"ex:nom":"nouveau"}"#),
            )
            .await;
        exiger_statut(&r, 204);
        let apres = banc.envoyer(get(BASE)).await;
        let etag1 = entete(&apres, "ETag").unwrap_or_default().to_owned();
        let modifie1 = entete(&apres, "Last-Modified")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(
            etag1, etag0,
            "l'ETag change après une écriture de configuration"
        );
        let top1 = banc.envoyer(get("/restconf/data/ex:top")).await;
        let etag_top1 = entete(&top1, "ETag").unwrap_or_default().to_owned();
        assert_ne!(etag_top1, etag_top0);
        // Seules les données d'état changent : ni ETag ni horodatage ne bougent, mais la donnée est lue.
        banc.coeur
            .modifier_etat(|a| poser(a, "/ex:top/etat/compteur", "42"));
        let etat = banc.envoyer(get(BASE)).await;
        assert_eq!(
            entete(&etat, "ETag"),
            Some(etag1.as_str()),
            "ETag insensible à l'état"
        );
        assert_eq!(entete(&etat, "Last-Modified"), Some(modifie1.as_str()));
        let top2 = banc.envoyer(get("/restconf/data/ex:top")).await;
        assert_eq!(
            entete(&top2, "ETag"),
            Some(etag_top1.as_str()),
            "ETag de la ressource"
        );
        let v = valeur_json(
            &banc
                .envoyer(get("/restconf/data/ex:top/etat/compteur"))
                .await,
        );
        assert_eq!(membre(&v, "compteur").and_then(Value::as_u64), Some(42));
    }

    // exigence: RFC8040-3.4.1.2-MUST-1
    #[tokio::test]
    async fn if_match_ancien_etag_412() {
        let banc = Banc::nouveau();
        let uri = "/restconf/data/ex:top/simple=a";
        let lu = banc.envoyer(get(uri)).await;
        let ancien = entete(&lu, "ETag").unwrap_or_default().to_owned();
        assert!(!ancien.is_empty());
        // Un autre client modifie la ressource : l'ETag lu est périmé.
        banc.coeur
            .ecrire_direct(|a| poser(a, "/ex:top/simple[id='a']/valeur", "changee-ailleurs"));
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, uri)
                    .entete("If-Match", &ancien)
                    .avec_json(r#"{"ex:simple":[{"id":"a","valeur":"mienne"}]}"#),
            )
            .await;
        exiger_erreur(&r, 412, "operation-failed");
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("changee-ailleurs"),
            "rien n'est écrit"
        );
        assert_eq!(banc.coeur.nombre_commits(), avant);
        // Avec l'ETag courant, l'écriture passe.
        let lu = banc.envoyer(get(uri)).await;
        let courant = entete(&lu, "ETag").unwrap_or_default().to_owned();
        assert_ne!(courant, ancien);
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, uri)
                    .entete("If-Match", &courant)
                    .avec_json(r#"{"ex:simple":[{"id":"a","valeur":"mienne"}]}"#),
            )
            .await;
        exiger_statut(&r, 204);
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("mienne")
        );
    }

    // exigence: RFC8040-3.4.1.1-MUST-1
    #[tokio::test]
    async fn if_unmodified_since_412() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        let uri = "/restconf/data/ex:top/simple=a";
        // Modifié après le 1er janvier 2000.
        for methode in [MethodeHttp::Put, MethodeHttp::Patch, MethodeHttp::Delete] {
            let mut r = requete(methode, uri)
                .entete("If-Unmodified-Since", "Sat, 01 Jan 2000 00:00:00 GMT");
            if methode != MethodeHttp::Delete {
                r = r.avec_json(r#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#);
            }
            let rep = banc.envoyer(r).await;
            exiger_erreur(&rep, 412, "operation-failed");
        }
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='a']/valeur").as_deref(),
            Some("va")
        );
        // Pas modifié depuis le 1er janvier 2100 : la précondition est vraie.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, uri)
                    .entete("If-Unmodified-Since", "Fri, 01 Jan 2100 00:00:00 GMT")
                    .avec_json(r#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#),
            )
            .await;
        exiger_statut(&r, 204);
    }

    // exigence: RFC8040-3.5.2-MUST-1, RFC8040-3.5.2-MUST-2
    #[tokio::test]
    async fn etag_ressource_descendant() {
        let banc = Banc::nouveau();
        let e0 = entete(&banc.envoyer(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        let d0 = entete(&banc.envoyer(get(BASE)).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert!(!e0.is_empty() && !d0.is_empty());
        // Un descendant de configuration change : l'ETag de l'ancêtre change (et celui du datastore).
        banc.coeur
            .ecrire_direct(|a| poser(a, "/ex:top/simple[id='a']/valeur", "autre"));
        let e1 = entete(&banc.envoyer(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        let f1 = entete(
            &banc.envoyer(get("/restconf/data/ex:top/simple=a")).await,
            "ETag",
        )
        .unwrap_or_default()
        .to_owned();
        let d1 = entete(&banc.envoyer(get(BASE)).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(e1, e0, "ETag de l'ancêtre");
        assert_ne!(d1, d0, "ETag du datastore");
        assert!(!f1.is_empty(), "ETag de la ressource modifiée");
        // Un descendant plus profond encore.
        banc.coeur
            .ecrire_direct(|a| poser(a, "/ex:top/item[k1='a'][k2='b']/val", "profond"));
        let e2 = entete(&banc.envoyer(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(e2, e1);
    }

    // exigence: RFC8040-3.5.1-MUST-1, RFC8040-3.5.1-MUST-2, RFC8040-3.5.1-MUST-4
    #[tokio::test]
    async fn last_modified_ressource() {
        let banc = Banc::nouveau();
        let date = |r: &ReponseRestconf| entete(r, "Last-Modified").unwrap_or_default().to_owned();
        let ds0 = date(&banc.envoyer(get(BASE)).await);
        assert!(ds0.ends_with(" GMT"), "date du datastore : {ds0}");
        // Un descendant de configuration change (commit suivant, une heure plus tard).
        banc.coeur
            .ecrire_direct(|a| poser(a, "/ex:top/simple[id='a']/valeur", "autre"));
        let ds1 = date(&banc.envoyer(get(BASE)).await);
        assert_ne!(ds1, ds0, "le datastore a été modifié");
        let top1 = date(&banc.envoyer(get("/restconf/data/ex:top")).await);
        let entree1 = date(&banc.envoyer(get("/restconf/data/ex:top/simple=a")).await);
        assert_eq!(top1, ds1, "ex:top : un descendant a changé");
        assert_eq!(entree1, ds1, "simple=a : sa feuille a changé");
        // Une ressource intacte : son propre horodatage ou celui du datastore.
        let nom = date(&banc.envoyer(get("/restconf/data/ex:top/nom")).await);
        assert!(nom == ds0 || nom == ds1, "ex:top/nom : {nom}");
        // Seule une donnée d'état change : aucun horodatage ne bouge.
        banc.coeur
            .modifier_etat(|a| poser(a, "/ex:top/etat/compteur", "9"));
        assert_eq!(date(&banc.envoyer(get(BASE)).await), ds1);
        assert_eq!(
            date(&banc.envoyer(get("/restconf/data/ex:top")).await),
            top1
        );
        assert_eq!(
            date(&banc.envoyer(get("/restconf/data/ex:top/simple=a")).await),
            entree1
        );
    }

    // ================================================================== coexistence avec NETCONF

    // exigence: RFC8040-1.4-MUST-1
    #[tokio::test]
    async fn ecriture_visible_dans_running() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/simple=n1")
                    .avec_json(r#"{"ex:simple":[{"id":"n1","valeur":"v"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        // Validée et committée aussitôt dans `running`.
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/simple[id='n1']/valeur").as_deref(),
            Some("v")
        );
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=n1")).await;
        exiger_statut(&r, 200);
        // Un plan, puis son application, sans jamais passer par `candidate`.
        let appels: Vec<String> = banc
            .coeur
            .appels()
            .into_iter()
            .filter(|a| a.contains("plan") || a.contains("candidate"))
            .collect();
        assert_eq!(
            appels,
            ["preparer_plan", "appliquer_plan"],
            "appels du cœur"
        );
        assert_eq!(
            banc.coeur.nombre_commits(),
            2,
            "une seule transaction de plus"
        );
    }

    // exigence: RFC8040-1.4-MUST-4, RFC8040-3.4.1-MUST-1
    #[tokio::test]
    async fn ecriture_refusee_verrou_netconf() {
        let banc = Banc::nouveau();
        banc.coeur.poser_verrou_direct(7);
        let avant = banc.coeur.nombre_commits();
        let ecritures = [
            requete(MethodeHttp::Put, "/restconf/data/ex:top/nom").avec_json(r#"{"ex:nom":"x"}"#),
            requete(MethodeHttp::Post, "/restconf/data/ex:top")
                .avec_json(r#"{"ex:simple":[{"id":"n"}]}"#),
            requete(MethodeHttp::Patch, "/restconf/data/ex:top/simple=a")
                .avec_json(r#"{"ex:simple":[{"id":"a","note":"x"}]}"#),
            requete(MethodeHttp::Delete, "/restconf/data/ex:top/simple=b"),
        ];
        for e in ecritures {
            let r = banc.envoyer(e).await;
            exiger_statut(&r, 409);
            let tag = etiquette(&r);
            assert!(tag == "in-use" || tag == "lock-denied", "error-tag : {tag}");
        }
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucune écriture");
        let running = banc.coeur.running();
        assert_eq!(texte_de(&running, "/ex:top/nom").as_deref(), Some("coeur"));
        assert!(existe(&running, "/ex:top/simple[id='b']"));
        // La lecture reste possible.
        let r = banc.envoyer(get("/restconf/data/ex:top/nom")).await;
        exiger_statut(&r, 200);
    }

    // exigence: RFC8040-1.4-MUST-2
    #[tokio::test]
    async fn ecriture_refusee_commit_confirme_persist() {
        let banc = Banc::nouveau();
        banc.coeur.fixer_confirmation(Some(EtatConfirmationNord {
            persist: Some("jeton-1".to_owned()),
            secondes_restantes: 120,
            utilisateur: "netconf".to_owned(),
        }));
        let avant = banc.coeur.nombre_commits();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                    .avec_json(r#"{"ex:nom":"x"}"#),
            )
            .await;
        exiger_erreur(&r, 409, "in-use");
        let r = banc
            .envoyer(requete(
                MethodeHttp::Delete,
                "/restconf/data/ex:top/simple=b",
            ))
            .await;
        exiger_statut(&r, 409);
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucune écriture");
        assert_eq!(
            texte_de(&banc.coeur.running(), "/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Le commit est confirmé : l'écriture est de nouveau permise.
        banc.coeur.fixer_confirmation(None);
        let r = banc
            .envoyer(
                requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                    .avec_json(r#"{"ex:nom":"x"}"#),
            )
            .await;
        exiger_statut(&r, 204);
        // Cet état n'existe pas pour une confirmation sans `persist` de la même identité : voir NETCONF.
        let _ = ConfirmeNord {
            delai: Duration::from_secs(1),
            persist: None,
        };
    }

    // exigence: BRIEF-SIG-3, BRIEF-SIG-4
    #[tokio::test]
    async fn ecriture_une_transaction_avec_auteur() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/data/ex:top")
                    .avec_json(r#"{"ex:simple":[{"id":"nouveau","valeur":"vn"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        // Une transaction M4, avec l'identité de l'utilisateur.
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 1);
        let appliques = banc.coeur.appliques();
        assert_eq!(appliques.len(), 1);
        assert_eq!(appliques[0].identite.nom, "alice");
        assert_eq!(appliques[0].identite.porte, Porte::Restconf);
        // L'historique (M3) contient l'auteur et la transaction.
        let historique = banc
            .contexte
            .coeur
            .historique(&identite(), 5)
            .await
            .unwrap_or_else(|e| panic!("historique : {e}"));
        assert_eq!(historique.len(), 2, "commit initial et celui de RESTCONF");
        assert_eq!(historique[0].auteur, "alice");
        assert!(
            historique[0]
                .message
                .contains(&format!("[transaction {}]", appliques[0].transaction)),
            "message : {}",
            historique[0].message
        );
        assert_eq!(historique[1].auteur, "systeme");
    }

    // ================================================================== équipements sous ncs:devices

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn equipement_ecriture_plan_egal_envoye() {
        let banc = Banc::avec_simulateur().await;
        let sim1 = id_equipement("sim1");
        let avant = banc.coeur.copie_equipement("sim1");
        let version = banc.coeur.version_equipement("sim1");
        let running_avant = banc.coeur.running();
        let r = banc
            .envoyer(
                requete(
                    MethodeHttp::Put,
                    "/restconf/data/ncs:devices/device=sim1/config/ex:top/item=a,b",
                )
                .avec_json(r#"{"ex:item":[{"k1":"a","k2":"b","val":"v1"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        // Le plan que `plan` aurait montré pour la même modification, calculé à part.
        let mut voulue = avant.clone();
        poser(&mut voulue, "/ex:top/item[k1='a'][k2='b']/val", "v1");
        let stockee = ConfigStockee {
            empreinte_schema: avant.empreinte_schema(),
            arbre: avant,
            version: NumeroCommit(version),
        };
        let attendu: Plan = calculer_plan(&sim1, &stockee, &voulue, &reglages_test())
            .unwrap_or_else(|e| panic!("plan attendu : {e}"));
        assert!(!attendu.charge.is_empty());
        // Une seule transaction M4, pour `sim1` seul, avec le plan préparé tel quel.
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 1);
        let appliques = banc.coeur.appliques();
        assert_eq!(appliques.len(), 1);
        assert_eq!(appliques[0].equipements, std::slice::from_ref(&sim1));
        assert_eq!(appliques[0].charge, attendu.charge, "la charge du plan");
        assert_eq!(
            appliques[0].empreinte, attendu.empreinte,
            "l'empreinte du plan"
        );
        // Les octets reçus par le simulateur sont ceux du plan.
        let charge = String::from_utf8_lossy(&attendu.charge).into_owned();
        let sim = banc
            .sim
            .as_ref()
            .unwrap_or_else(|| panic!("simulateur absent"));
        let recus: Vec<MessageJournal> = sim
            .journal()
            .into_iter()
            .filter(|m| m.sens == Sens::Recu && m.xml.contains("edit-config"))
            .collect();
        assert_eq!(recus.len(), 1, "un seul edit-config reçu : {recus:?}");
        assert!(
            recus[0].xml.contains(&charge),
            "charge {charge} absente de {}",
            recus[0].xml
        );
        // Seul l'équipement est touché.
        assert_eq!(
            banc.coeur.running().taille(),
            running_avant.taille(),
            "le serveur est inchangé"
        );
        assert!(existe(
            &banc.coeur.copie_equipement("sim1"),
            "/ex:top/item[k1='a'][k2='b']"
        ));
        banc.arreter().await;
    }

    // exigence: NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn equipement_lecture_copie_et_erreurs() {
        let banc = Banc::nouveau();
        let base = "/restconf/data/ncs:devices/device=sim1/config";
        // La copie enregistrée de sim1, lue avec le schéma de sim1.
        let r = banc.envoyer(get(&format!("{base}/ex:top/simple=a"))).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "copie-sim1"), "{}", texte(&r));
        assert!(
            !contient_chaine(&r, "va"),
            "pas la valeur du serveur : {}",
            texte(&r)
        );
        let r = banc.envoyer(get(&format!("{base}/ex:top/materiel"))).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "routeur"), "{}", texte(&r));
        // Équipement inconnu.
        let r = banc
            .envoyer(get(
                "/restconf/data/ncs:devices/device=inconnu/config/ex:top/simple=a",
            ))
            .await;
        exiger_erreur(&r, 404, "invalid-value");
        // Équipement jamais synchronisé.
        let r = banc
            .envoyer(get(
                "/restconf/data/ncs:devices/device=sim2/config/ex:top/simple=a",
            ))
            .await;
        exiger_erreur(&r, 409, "operation-failed");
        let message = erreur_json(&r)
            .get("error-message")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_lowercase();
        assert!(
            message.contains("jamais synchronisé"),
            "message : {message}"
        );
    }

    // exigence: NSO-NB-RCRESSOURCE-06
    #[tokio::test]
    async fn equipement_prefixe_module_absent() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(get(
                "/restconf/data/ncs:devices/device=sim1/config/top/simple=a",
            ))
            .await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc
            .envoyer(
                requete(
                    MethodeHttp::Put,
                    "/restconf/data/ncs:devices/device=sim1/config/top/simple=a",
                )
                .avec_json(r#"{"ex:simple":[{"id":"a","valeur":"x"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "unknown-element");
        assert_eq!(
            banc.coeur.nombre_appels("appliquer_plan"),
            0,
            "rien n'est appliqué"
        );
    }

    // exigence: BRIEF-SIG-4
    #[tokio::test]
    async fn ecriture_en_tete_transaction_id() {
        let banc = Banc::nouveau();
        let ecritures: [(MethodeHttp, &str, Option<&str>, u16); 4] = [
            (
                MethodeHttp::Post,
                "/restconf/data/ex:top",
                Some(r#"{"ex:simple":[{"id":"z1","valeur":"z"}]}"#),
                201,
            ),
            (
                MethodeHttp::Put,
                "/restconf/data/ex:top/nom",
                Some(r#"{"ex:nom":"n2"}"#),
                204,
            ),
            (
                MethodeHttp::Patch,
                "/restconf/data/ex:top/simple=a",
                Some(r#"{"ex:simple":[{"id":"a","note":"nouvelle"}]}"#),
                204,
            ),
            (
                MethodeHttp::Delete,
                "/restconf/data/ex:top/simple=b",
                None,
                204,
            ),
        ];
        for (n, (methode, uri, corps, statut)) in ecritures.into_iter().enumerate() {
            let mut requete_ecriture = requete(methode, uri);
            if let Some(corps) = corps {
                requete_ecriture = requete_ecriture.avec_json(corps);
            }
            let r = banc.envoyer(requete_ecriture).await;
            exiger_statut(&r, statut);
            let id = id_en_tete(&r);
            let appliques = banc.coeur.appliques();
            assert_eq!(appliques.len(), n + 1);
            let dernier = &appliques[n];
            assert_eq!(
                id,
                dernier.transaction.to_string(),
                "en-tête et transaction M4"
            );
            assert_eq!(
                dernier.message,
                format!("restconf {methode:?} {uri}").to_uppercase_methode()
            );
            // Le même identifiant dans le message du commit de l'historique.
            let commit = banc.coeur.historique_recent(1);
            assert_eq!(commit[0].auteur, "alice");
            assert!(
                commit[0].message.starts_with(&dernier.message),
                "message du commit : {}",
                commit[0].message
            );
            assert!(
                commit[0].message.ends_with(&format!("[transaction {id}]")),
                "message du commit : {}",
                commit[0].message
            );
        }
    }

    /// `restconf Post /restconf/...` -> `restconf POST /restconf/...` (le message de commit porte la
    /// méthode en majuscules).
    trait MethodeEnMajuscules {
        fn to_uppercase_methode(&self) -> String;
    }

    impl MethodeEnMajuscules for String {
        fn to_uppercase_methode(&self) -> String {
            let mut parties = self.splitn(3, ' ');
            let porte = parties.next().unwrap_or_default();
            let methode = parties.next().unwrap_or_default().to_uppercase();
            let uri = parties.next().unwrap_or_default();
            format!("{porte} {methode} {uri}")
        }
    }

    // ================================================================== robustesse (BRIEF-TEST-7)

    fn segment_quelconque() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-zA-Z0-9%=,:._-]{0,12}",
            Just("%ff".to_owned()),
            Just("%c3%28".to_owned()),
            Just("%00".to_owned()),
            Just("%".to_owned()),
            Just("=".to_owned()),
            Just(",,".to_owned()),
        ]
    }

    /// Un segment qui ne peut jamais être un identifiant YANG (commence par un chiffre, `-`, `.`, `=`
    /// ou `,`).
    fn segment_invalide() -> impl Strategy<Value = String> {
        ("[0-9=,.-]", "[a-z0-9%=,._-]{0,12}").prop_map(|(a, b)| format!("{a}{b}"))
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn uri_aleatoires_sans_panique(
            avant in proptest::collection::vec(segment_quelconque(), 0..4),
            mauvais in segment_invalide(),
            apres in proptest::collection::vec(segment_quelconque(), 0..3),
            methode in prop_oneof![
                Just(MethodeHttp::Get),
                Just(MethodeHttp::Head),
                Just(MethodeHttp::Delete),
                Just(MethodeHttp::Options),
            ],
        ) {
            let mut uri = String::from("/restconf/data");
            for s in avant.iter().chain(std::iter::once(&mauvais)).chain(apres.iter()) {
                uri.push('/');
                uri.push_str(s);
            }
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime : {e}"));
            let banc = Banc::nouveau();
            let r = runtime.block_on(banc.envoyer(requete(methode, &uri)));
            prop_assert!((400..500).contains(&r.statut), "statut {} pour {uri}", r.statut);
            prop_assert!(banc.coeur.nombre_commits() == 1, "rien n'est écrit pour {uri}");
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn corps_aleatoires_sans_panique(
            octets in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            xml in proptest::prelude::any::<bool>(),
            methode in prop_oneof![Just(MethodeHttp::Put), Just(MethodeHttp::Post), Just(MethodeHttp::Patch)],
        ) {
            // Un octet de contrôle en tête : jamais du JSON ni du XML valide.
            let mut corps = vec![0x01u8];
            corps.extend(octets);
            let type_contenu = if xml { XML } else { JSON };
            let uri = if methode == MethodeHttp::Post {
                "/restconf/data/ex:top"
            } else {
                "/restconf/data/ex:top/nom"
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime : {e}"));
            let banc = Banc::nouveau();
            let r = runtime.block_on(banc.envoyer(requete(methode, uri).avec_corps(type_contenu, &corps)));
            prop_assert!(r.statut == 400 || r.statut == 415, "statut {}", r.statut);
            prop_assert!(banc.coeur.nombre_commits() == 1, "la config est inchangée");
            prop_assert!(texte_de(&banc.coeur.running(), "/ex:top/nom").as_deref() == Some("coeur"));
        }
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn uri_de_100000_caracteres() {
        let banc = Banc::nouveau();
        let uri = format!("/restconf/data/ex:top/{}", "a".repeat(100_000));
        for methode in [MethodeHttp::Get, MethodeHttp::Head, MethodeHttp::Delete] {
            let r = banc.envoyer(requete(methode, &uri)).await;
            assert!(
                r.statut == 414 || r.statut == 400,
                "statut {} pour {methode:?}",
                r.statut
            );
            assert!(
                r.corps.len() < 64 * 1024,
                "réponse bornée : {} octets",
                r.corps.len()
            );
        }
        assert_eq!(banc.coeur.nombre_commits(), 1, "rien n'est écrit");
    }
}
