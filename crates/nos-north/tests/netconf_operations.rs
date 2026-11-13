//! Tests d'acceptation verrouillés (WP416T) : serveur NETCONF de `nos-north`, J4 : opérations, filtres,
//! datastores, verrous, `candidate`, commit confirmé, `with-defaults`, surveillance (RFC 6022).
//!
//! Écrits contre le CONTRAT WP402 (§2 façade `Coeur`, §4 serveur NETCONF) et la spec WP416T, sans lire
//! d'implémentation. La plupart des cas appellent `OperationsNetconf::traiter_rpc` avec une `<rpc>` XML et
//! lisent la réponse XML ; les cas qui dépendent de la fermeture d'une session (verrous, `kill-session`,
//! commit confirmé) passent par le serveur SSH (`demarrer_serveur_ssh`) et le client de `nos-testkit`.
//!
//! # Banc
//!
//! - Le cœur des tests (`CoeurTest`) implémente `Coeur` en mémoire : `running` et `candidate` (arbre du
//!   serveur et copie de deux équipements `sim1` et `sim2`), données d'état, verrous, commit confirmé avec
//!   une **horloge simulée** (`avancer`), refus d'un équipement (`refuser_equipement`). La validation est
//!   celle de `nos-data` (`must`, plages) et le plan celui de `nos_txn::plan::calculer_plan`.
//! - Les équipements sont des copies en mémoire dans le cœur de test : la porte NETCONF ne parle jamais à
//!   un équipement (c'est le cœur qui le fait), donc le simulateur de `nos-testkit` n'apporterait rien ici ;
//!   le cœur de test enregistre ce que `appliquer_plan` reçoit (message, charge, empreinte).
//! - Un `Edition` est appliqué par le cœur avec l'opération par défaut `merge` (contrat de
//!   `CibleModification::Edition`) : `default-operation` `none` ou `replace` est donc à la charge de la
//!   porte (par `CibleModification::Voulue`).
//!
//! # Choix d'interprétation (détail dans `agentwork/reports/wp416t.md`)
//!
//! - W-08 : le contrat WP402 refuse `stop-on-error` et `continue-on-error` (`operation-not-supported`),
//!   la spec WP416T dit « toujours tout ou rien » : le test accepte les deux réponses, et exige dans tous
//!   les cas une erreur et aucun changement quand un des deux équipements refuse.
//! - L-02 et P-05 : le cœur de test refuse avec `in-use` (spec) ; le test accepte `in-use` ou `lock-denied`
//!   (le contrat écrit `lock-denied`).
//! - V-01 : la liste des capacités du contrat (12 entrées) n'a pas l'URI de module de
//!   `ietf-netconf-with-defaults` : le module est vérifié par `get` de `/netconf-state/schemas` et par
//!   `get-schema`.
//! - Y-05 : le retour arrière « au démarrage » est une affaire du cœur ; le test vérifie l'arrêt du serveur
//!   SSH (sessions fermées, commit sans `persist` annulé) et que le commit avec `persist` survit à l'arrêt.
//! - G-07 : une donnée YANG n'a pas d'attribut XML : un filtre qui exige un attribut ne retient rien.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::future::ready;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
    use std::time::Duration;

    use nos_connect::profil::ReglagesEffectifs;
    use nos_data::arbre::{ArbreDonnees, IdDatastore};
    use nos_data::chemin::{CheminDonnees, Predicat};
    use nos_data::defauts::ModeDefauts;
    use nos_data::erreurs::{ErreurDonnees, ErreurValidation, GenreValidation, RapportValidation};
    use nos_data::fusion::{OperationParDefaut, Suppression, appliquer_edition};
    use nos_data::validation::{OptionsValidationComplete, Portee, valider_complet};
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::netconf_serveur::operations::{
        OperationsNetconf, analyser_rpc, capacites_annoncees, reponse_erreur,
    };
    use nos_north::netconf_serveur::session::{
        AlgorithmesSsh, CleHote, ConfigSsh, InfoSession, ServeurSsh, SousSysteme, TraitementRpc,
        demarrer_serveur_ssh,
    };
    use nos_north::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ConfirmeNord, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, NumeroCommit};
    use nos_testkit::client_netconf::{
        ClientNetconf, ErreurClient, ParametresConnexion, PolitiqueCleHote, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan, calculer_plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::collection::vec as vec_de;
    use proptest::prelude::{ProptestConfig, Strategy, prop_assert, prop_assert_eq, proptest};
    use proptest::sample::select;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_WD_MODULE: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-with-defaults";
    const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
    const NS_EX: &str = "urn:nos:ex416";
    const NS_NCS: &str = "urn:nos:ncs416";
    const NS_EQ: &str = "urn:nos:eq416";

    const MOT_DE_PASSE: &str = "mdp-test-wp416t";
    const URI_WITH_DEFAULTS: &str = "urn:ietf:params:netconf:capability:with-defaults:1.0?basic-mode=explicit&also-supported=report-all,trim,report-all-tagged";

    // ------------------------------------------------------------------ modèles YANG d'exemple (écrits par le projet)

    /// Module du « serveur » : container, leaf à `default` et à plage, leaf-list `ordered-by user`, list,
    /// `must` avec `error-app-tag`, nœuds `config false`.
    const EX_YANG: &str = r#"module ex {
  yang-version 1.1;
  namespace "urn:nos:ex416";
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
    leaf a { type uint8; }
    leaf b {
      type uint8;
      must "not(../a) or . >= ../a" {
        error-message "b doit etre superieur ou egal a a";
        error-app-tag "b-trop-petit";
      }
    }
    list item {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf desc { type string; }
    }
    container groupe {
      list membre {
        key "id";
        leaf id { type string; }
        leaf val { type string; }
      }
    }
    container etat {
      config false;
      leaf compteur { type uint32; }
      leaf mode {
        type string;
        default "auto";
      }
    }
  }
}
"#;

    /// Mini-modèle `ncs` : les équipements sont montés sous `devices/device/config`.
    const NCS_YANG: &str = r#"module ncs {
  yang-version 1.1;
  namespace "urn:nos:ncs416";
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

    /// Schéma d'un équipement.
    const EQ_YANG: &str = r#"module eq {
  yang-version 1.1;
  namespace "urn:nos:eq416";
  prefix eq;
  revision 2025-01-10;
  container interfaces {
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu {
        type uint16 { range "68..9000"; }
      }
      leaf description { type string; }
    }
  }
}
"#;

    struct Schemas {
        serveur: Arc<ContexteYang>,
        equipement: Arc<ContexteYang>,
    }

    fn schemas() -> &'static Schemas {
        static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
        SCHEMAS.get_or_init(|| {
            let serveur = ConstructeurContexte::nouveau()
                .ajouter_module_texte(EX_YANG, FormatSource::Yang)
                .and_then(|c| c.ajouter_module_texte(NCS_YANG, FormatSource::Yang))
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}"));
            let equipement = ConstructeurContexte::nouveau()
                .ajouter_module_texte(EQ_YANG, FormatSource::Yang)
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

    /// Valeurs des enfants nommés `nom` sous `parent` (liste de feuilles), dans l'ordre de l'arbre.
    fn valeurs_enfants(arbre: &ArbreDonnees, parent: &str, nom: &str) -> Vec<String> {
        arbre.obtenir(&ch(parent)).map_or_else(Vec::new, |p| {
            p.enfants()
                .into_iter()
                .filter(|e| e.nom() == nom)
                .filter_map(|e| e.valeur().map(|v| v.canonique()))
                .collect()
        })
    }

    /// Valeurs de la feuille clé `cle` des entrées `liste` sous `parent`, dans l'ordre.
    fn cles_entrees(arbre: &ArbreDonnees, parent: &str, liste: &str, cle: &str) -> Vec<String> {
        arbre.obtenir(&ch(parent)).map_or_else(Vec::new, |p| {
            p.enfants()
                .into_iter()
                .filter(|e| e.nom() == liste)
                .filter_map(|e| {
                    e.enfants()
                        .into_iter()
                        .find(|c| c.nom() == cle)
                        .and_then(|c| c.valeur().map(|v| v.canonique()))
                })
                .collect()
        })
    }

    /// Contenu initial de `running` du serveur.
    fn peupler_serveur(a: &mut ArbreDonnees) {
        poser(a, "/ex:top/nom", "coeur");
        creer_noeud(a, "/ex:top/tags[.='rouge']");
        creer_noeud(a, "/ex:top/tags[.='vert']");
        poser(a, "/ex:top/a", "1");
        poser(a, "/ex:top/b", "2");
        poser(a, "/ex:top/item[name='eth0']/mtu", "1500");
        poser(a, "/ex:top/item[name='eth0']/desc", "uplink");
        poser(a, "/ex:top/item[name='eth1']/mtu", "9000");
        poser(a, "/ex:top/item[name='eth1']/desc", "peer");
        poser(a, "/ex:top/item[name='eth2']/mtu", "1500");
        poser(a, "/ex:top/item[name='eth2']/desc", "autre");
        poser(a, "/ex:top/groupe/membre[id='m1']/val", "v1");
        poser(a, "/ex:top/groupe/membre[id='m2']/val", "v2");
        creer_noeud(a, "/ncs:devices/device[name='sim1']");
        creer_noeud(a, "/ncs:devices/device[name='sim2']");
    }

    fn peupler_etat(a: &mut ArbreDonnees) {
        poser(a, "/ex:top/etat/compteur", "42");
        poser(a, "/ex:top/etat/mode", "auto");
    }

    fn peupler_equipement(a: &mut ArbreDonnees) {
        poser(a, "/eq:interfaces/interface[name='eth0']/mtu", "1500");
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

    fn protocole(
        type_erreur: TypeErreur,
        etiquette: EtiquetteErreur,
        message: &str,
        app_tag: Option<&str>,
        info: Vec<(String, String)>,
    ) -> ErreurNord {
        ErreurNord::Protocole {
            type_erreur,
            etiquette,
            chemin: None,
            message: message.to_owned(),
            app_tag: app_tag.map(str::to_owned),
            info,
        }
    }

    fn en_cours_par(session: u32) -> Vec<(String, String)> {
        vec![("session-id".to_owned(), session.to_string())]
    }

    /// La configuration d'un datastore : arbre du serveur et copie de chaque équipement.
    #[derive(Clone)]
    struct Jeu {
        serveur: ArbreDonnees,
        equipements: BTreeMap<IdEquipement, ArbreDonnees>,
    }

    /// Un commit confirmé en attente.
    struct Confirmation {
        persist: Option<String>,
        echeance: u64,
        session: Option<u32>,
        utilisateur: String,
        avant: Jeu,
    }

    /// Un plan préparé par la porte (ce que `appliquer_plan` doit retrouver).
    struct Prepare {
        empreinte: EmpreintePlan,
        voulue: Jeu,
        depuis_candidate: bool,
    }

    /// Un commit appliqué (ce que `appliquer_plan` a reçu).
    #[derive(Clone)]
    struct Applique {
        message: String,
        equipements: Vec<IdEquipement>,
        charge: Vec<u8>,
        confirme: Option<ConfirmeNord>,
        empreinte: EmpreintePlan,
        transaction: IdTransaction,
    }

    struct EtatCoeur {
        running: Jeu,
        candidate: Jeu,
        version_running: u64,
        base_candidate: u64,
        /// Session qui a modifié `candidate` depuis la dernière synchronisation.
        candidate_modifie_par: Option<u32>,
        etat: ArbreDonnees,
        verrous: BTreeMap<&'static str, VerrouNord>,
        confirmation: Option<Confirmation>,
        maintenant: u64,
        refuses: BTreeSet<IdEquipement>,
        transaction_en_cours: bool,
        dernier: Option<Prepare>,
        appels: Vec<String>,
        appliques: Vec<Applique>,
        retours: usize,
    }

    struct CoeurTest {
        schema_serveur: Arc<ContexteYang>,
        etat: Mutex<EtatCoeur>,
    }

    /// Extrait du `chemin` de `arbre` (ancêtres compris). `None` : le nœud n'existe pas.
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

    /// Validation complète (`must`, plages) ; `Tout` parce que `forme_complete` ajoute les défauts
    /// `config false` de l'arbre.
    fn options_validation() -> OptionsValidationComplete {
        OptionsValidationComplete {
            portee: Portee::Tout,
            ..OptionsValidationComplete::default()
        }
    }

    fn valider_arbre(arbre: &ArbreDonnees) -> Res<()> {
        valider_complet(arbre, &options_validation())
            .map_err(|r| ErreurNord::Donnees(Box::new(ErreurDonnees::Validation(r))))
    }

    fn valider_jeu(jeu: &Jeu) -> Res<()> {
        valider_arbre(&jeu.serveur)?;
        for arbre in jeu.equipements.values() {
            valider_arbre(arbre)?;
        }
        Ok(())
    }

    /// Applique des modifications à un jeu (sans valider).
    fn appliquer_modifications(jeu: &mut Jeu, modifications: Vec<ModificationNord>) -> Res<()> {
        for m in modifications {
            let arbre = match &m.equipement {
                None => &mut jeu.serveur,
                Some(id) => match jeu.equipements.get_mut(id) {
                    Some(a) => a,
                    None => {
                        return Err(ErreurNord::Transaction(Box::new(
                            ErreurTxn::EquipementInconnu {
                                equipement: id.clone(),
                            },
                        )));
                    }
                },
            };
            match m.cible {
                CibleModification::Voulue(voulue) => *arbre = voulue,
                CibleModification::Edition(edition) => {
                    appliquer_edition(arbre, &edition, OperationParDefaut::Fusion)
                        .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                }
            }
        }
        Ok(())
    }

    fn calculer(
        id: &IdEquipement,
        base: &ArbreDonnees,
        voulue: &ArbreDonnees,
        version: u64,
    ) -> Res<Plan> {
        let stockee = ConfigStockee {
            empreinte_schema: base.empreinte_schema(),
            arbre: base.clone(),
            version: NumeroCommit(version),
        };
        calculer_plan(id, &stockee, voulue, &reglages_test())
            .map_err(|e| ErreurNord::Transaction(Box::new(e)))
    }

    /// Les écritures sont refusées si une **autre** session tient le verrou de `running` (et de
    /// `candidate` si `candidate_aussi`).
    fn verifier_ecriture(etat: &EtatCoeur, identite: &Identite, candidate_aussi: bool) -> Res<()> {
        let mut noms = vec!["running"];
        if candidate_aussi {
            noms.push("candidate");
        }
        for nom in noms {
            if let Some(v) = etat.verrous.get(nom)
                && identite.session != Some(v.session)
            {
                return Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::InUse,
                    "le datastore est verrouillé par une autre session",
                    None,
                    en_cours_par(v.session),
                ));
            }
        }
        Ok(())
    }

    fn retour_arriere(etat: &mut EtatCoeur) {
        if let Some(c) = etat.confirmation.take() {
            etat.running = c.avant;
            etat.version_running += 1;
            etat.retours += 1;
            if etat.candidate_modifie_par.is_none() {
                etat.candidate = etat.running.clone();
                etat.base_candidate = etat.version_running;
            }
        }
    }

    impl CoeurTest {
        fn nouveau() -> CoeurTest {
            let s = schemas();
            let mut serveur = ArbreDonnees::nouveau(Arc::clone(&s.serveur));
            peupler_serveur(&mut serveur);
            let mut equipements = BTreeMap::new();
            for nom in ["sim1", "sim2"] {
                let mut copie = ArbreDonnees::nouveau(Arc::clone(&s.equipement));
                peupler_equipement(&mut copie);
                equipements.insert(id_equipement(nom), copie);
            }
            let jeu = Jeu {
                serveur,
                equipements,
            };
            let mut etat_donnees = ArbreDonnees::nouveau(Arc::clone(&s.serveur));
            peupler_etat(&mut etat_donnees);
            CoeurTest {
                schema_serveur: Arc::clone(&s.serveur),
                etat: Mutex::new(EtatCoeur {
                    running: jeu.clone(),
                    candidate: jeu,
                    version_running: 1,
                    base_candidate: 1,
                    candidate_modifie_par: None,
                    etat: etat_donnees,
                    verrous: BTreeMap::new(),
                    confirmation: None,
                    maintenant: 0,
                    refuses: BTreeSet::new(),
                    transaction_en_cours: false,
                    dernier: None,
                    appels: Vec::new(),
                    appliques: Vec::new(),
                    retours: 0,
                }),
            }
        }

        fn verrouiller(&self) -> MutexGuard<'_, EtatCoeur> {
            self.etat.lock().unwrap_or_else(|e| e.into_inner())
        }

        // ---- ce que les tests inspectent ou provoquent, hors du trait

        fn running_serveur(&self) -> ArbreDonnees {
            self.verrouiller().running.serveur.clone()
        }

        fn candidate_serveur(&self) -> ArbreDonnees {
            self.verrouiller().candidate.serveur.clone()
        }

        fn valeur_running(&self, chemin: &str) -> Option<String> {
            texte_de(&self.verrouiller().running.serveur, chemin)
        }

        fn valeur_candidate(&self, chemin: &str) -> Option<String> {
            texte_de(&self.verrouiller().candidate.serveur, chemin)
        }

        fn mtu_equipement(&self, nom: &str) -> Option<String> {
            let etat = self.verrouiller();
            etat.running
                .equipements
                .get(&id_equipement(nom))
                .and_then(|a| texte_de(a, "/eq:interfaces/interface[name='eth0']/mtu"))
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

        fn retours(&self) -> usize {
            self.verrouiller().retours
        }

        fn verrou(&self, datastore: Datastore) -> Option<VerrouNord> {
            self.verrouiller().verrous.get(datastore.nom()).cloned()
        }

        fn confirmation_en_attente(&self) -> bool {
            self.verrouiller().confirmation.is_some()
        }

        /// Un client a écrit `valeur` dans `running` (hors NETCONF) : un commit de plus.
        fn poser_running(&self, chemin: &str, valeur: &str) {
            let mut etat = self.verrouiller();
            poser(&mut etat.running.serveur, chemin, valeur);
            etat.version_running += 1;
            if etat.candidate_modifie_par.is_none() {
                etat.candidate = etat.running.clone();
                etat.base_candidate = etat.version_running;
            }
        }

        /// Le temps passe de `secondes` : un commit confirmé échu est annulé.
        fn avancer(&self, secondes: u64) {
            let mut etat = self.verrouiller();
            etat.maintenant += secondes;
            let maintenant = etat.maintenant;
            if etat
                .confirmation
                .as_ref()
                .is_some_and(|c| c.echeance <= maintenant)
            {
                retour_arriere(&mut etat);
            }
        }

        /// Redémarrage du serveur (le cœur reprend son stockage) : un commit confirmé non confirmé est
        /// annulé au démarrage (RFC 6241 §8.4.1).
        fn redemarrer(&self) {
            let mut etat = self.verrouiller();
            etat.verrous.clear();
            retour_arriere(&mut etat);
        }

        fn refuser_equipement(&self, nom: &str) {
            self.verrouiller().refuses.insert(id_equipement(nom));
        }

        fn simuler_transaction_en_cours(&self, en_cours: bool) {
            self.verrouiller().transaction_en_cours = en_cours;
        }

        // ---- écriture

        fn preparer_jeu(
            etat: &mut EtatCoeur,
            voulue: Jeu,
            depuis_candidate: bool,
        ) -> Res<PlanNord> {
            valider_jeu(&voulue)?;
            let version = etat.version_running;
            let mut plans: Vec<(Option<IdEquipement>, Plan)> = Vec::new();
            plans.push((
                None,
                calculer(
                    &id_equipement("serveur"),
                    &etat.running.serveur,
                    &voulue.serveur,
                    version,
                )?,
            ));
            for (id, arbre) in &voulue.equipements {
                let Some(base) = etat.running.equipements.get(id) else {
                    return Err(ErreurNord::Transaction(Box::new(
                        ErreurTxn::EquipementInconnu {
                            equipement: id.clone(),
                        },
                    )));
                };
                plans.push((Some(id.clone()), calculer(id, base, arbre, version)?));
            }
            let vide = plans.iter().all(|(_, p)| p.est_vide());
            let equipements: Vec<IdEquipement> = plans
                .iter()
                .filter(|(id, p)| id.is_some() && !p.est_vide())
                .filter_map(|(id, _)| id.clone())
                .collect();
            let choisi = plans.iter().position(|(_, p)| !p.est_vide()).unwrap_or(0);
            let (_, plan) = plans.swap_remove(choisi);
            let empreinte = plan.empreinte;
            etat.dernier = Some(Prepare {
                empreinte,
                voulue,
                depuis_candidate,
            });
            Ok(PlanNord {
                plan,
                empreinte,
                equipements,
                vide,
            })
        }

        fn preparer(
            &self,
            identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> Res<PlanNord> {
            let mut etat = self.verrouiller();
            etat.appels.push("preparer_plan".to_owned());
            verifier_ecriture(&etat, identite, false)?;
            let mut voulue = etat.running.clone();
            appliquer_modifications(&mut voulue, modifications)?;
            Self::preparer_jeu(&mut etat, voulue, false)
        }

        fn preparer_candidate(&self, identite: &Identite) -> Res<PlanNord> {
            let mut etat = self.verrouiller();
            etat.appels.push("preparer_plan_candidate".to_owned());
            verifier_ecriture(&etat, identite, true)?;
            if etat.base_candidate != etat.version_running {
                return Err(protocole(
                    TypeErreur::Application,
                    EtiquetteErreur::OperationFailed,
                    "running a changé depuis la synchronisation de candidate",
                    Some("candidate-perime"),
                    Vec::new(),
                ));
            }
            let voulue = etat.candidate.clone();
            Self::preparer_jeu(&mut etat, voulue, true)
        }

        fn appliquer(
            &self,
            identite: &Identite,
            plan: &PlanNord,
            options: &OptionsCommitNord,
        ) -> Res<ResultatCommitNord> {
            let mut etat = self.verrouiller();
            etat.appels.push("appliquer_plan".to_owned());
            let Some(prepare) = etat.dernier.take() else {
                return usage("appliquer_plan sans preparer_plan");
            };
            verifier_ecriture(&etat, identite, prepare.depuis_candidate)?;
            if prepare.empreinte != plan.empreinte {
                return usage("le plan appliqué n'est pas celui qui a été préparé");
            }
            if options.sans_effet {
                return Ok(ResultatCommitNord {
                    transaction: plan.plan.id,
                    version: None,
                    plan_texte: Some(plan.plan.afficher()),
                });
            }
            if plan.vide {
                return Ok(ResultatCommitNord {
                    transaction: plan.plan.id,
                    version: None,
                    plan_texte: None,
                });
            }
            if let Some(refuse) = plan
                .equipements
                .iter()
                .find(|id| etat.refuses.contains(*id))
            {
                return Err(protocole(
                    TypeErreur::Application,
                    EtiquetteErreur::OperationFailed,
                    &format!("l'équipement {refuse} a refusé la modification"),
                    None,
                    Vec::new(),
                ));
            }
            let avant = etat
                .confirmation
                .as_ref()
                .map_or_else(|| etat.running.clone(), |c| c.avant.clone());
            etat.running = prepare.voulue;
            etat.version_running += 1;
            if prepare.depuis_candidate {
                etat.candidate = etat.running.clone();
                etat.base_candidate = etat.version_running;
                etat.candidate_modifie_par = None;
            } else if etat.candidate_modifie_par.is_none() {
                etat.candidate = etat.running.clone();
                etat.base_candidate = etat.version_running;
            }
            if let Some(confirme) = &options.confirme {
                etat.confirmation = Some(Confirmation {
                    persist: confirme.persist.clone(),
                    echeance: etat.maintenant + confirme.delai.as_secs(),
                    session: identite.session,
                    utilisateur: identite.nom.clone(),
                    avant,
                });
            }
            etat.appliques.push(Applique {
                message: options.message.clone(),
                equipements: plan.equipements.clone(),
                charge: plan.plan.charge.clone(),
                confirme: options.confirme.clone(),
                empreinte: plan.empreinte,
                transaction: plan.plan.id,
            });
            let numero = NumeroCommit(etat.version_running);
            Ok(ResultatCommitNord {
                transaction: plan.plan.id,
                version: Some(numero),
                plan_texte: None,
            })
        }

        fn confirmer_ou_annuler(
            &self,
            identite: &Identite,
            persist_id: Option<&str>,
            annuler: bool,
        ) -> Res<()> {
            let mut etat = self.verrouiller();
            let Some(confirmation) = etat.confirmation.as_ref() else {
                return Err(protocole(
                    TypeErreur::Application,
                    EtiquetteErreur::OperationFailed,
                    "aucun commit confirmé en attente",
                    None,
                    Vec::new(),
                ));
            };
            match (&confirmation.persist, persist_id) {
                (Some(attendu), Some(recu)) if attendu == recu => {}
                (Some(_), _) => {
                    return Err(protocole(
                        TypeErreur::Protocol,
                        EtiquetteErreur::InvalidValue,
                        "persist-id incorrect",
                        None,
                        Vec::new(),
                    ));
                }
                (None, Some(_)) => {
                    return Err(protocole(
                        TypeErreur::Protocol,
                        EtiquetteErreur::InvalidValue,
                        "le commit confirmé n'a pas de persist",
                        None,
                        Vec::new(),
                    ));
                }
                (None, None) => {
                    if confirmation.session != identite.session {
                        return Err(protocole(
                            TypeErreur::Application,
                            EtiquetteErreur::OperationFailed,
                            "seule la session du commit confirmé peut le confirmer",
                            None,
                            Vec::new(),
                        ));
                    }
                }
            }
            if annuler {
                retour_arriere(&mut etat);
            } else {
                etat.confirmation = None;
            }
            Ok(())
        }
    }

    // ------------------------------------------------------------------ le trait Coeur

    impl Coeur for CoeurTest {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            Arc::clone(&self.schema_serveur)
        }

        fn schema_equipement(&self, id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            let resultat = if self.verrouiller().running.equipements.contains_key(id) {
                Ok(Arc::clone(&schemas().equipement))
            } else {
                Err(ErreurNord::Transaction(Box::new(
                    ErreurTxn::EquipementInconnu {
                        equipement: id.clone(),
                    },
                )))
            };
            Box::pin(ready(resultat))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            let ids = self
                .verrouiller()
                .running
                .equipements
                .keys()
                .cloned()
                .collect();
            Box::pin(ready(Ok(ids)))
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            datastore: Datastore,
            cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let etat = self.verrouiller();
            let jeu = match datastore {
                Datastore::Running => &etat.running,
                Datastore::Candidate => &etat.candidate,
            };
            let resultat = match cible {
                CibleNord::Serveur(chemin) => Ok(extraire_chemin(&jeu.serveur, chemin)),
                CibleNord::Equipement { id, chemin } => match jeu.equipements.get(id) {
                    Some(a) => Ok(extraire_chemin(a, chemin)),
                    None => Err(ErreurNord::Transaction(Box::new(
                        ErreurTxn::EquipementInconnu {
                            equipement: id.clone(),
                        },
                    ))),
                },
            };
            Box::pin(ready(resultat))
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

        fn preparer_plan_candidate(&self, identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            Box::pin(ready(self.preparer_candidate(identite)))
        }

        fn appliquer_plan(
            &self,
            identite: &Identite,
            plan: &PlanNord,
            options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            Box::pin(ready(self.appliquer(identite, plan, options)))
        }

        fn modifier_candidate(
            &self,
            identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            let mut etat = self.verrouiller();
            etat.appels.push("modifier_candidate".to_owned());
            if let Some(v) = etat.verrous.get("candidate")
                && identite.session != Some(v.session)
            {
                return Box::pin(ready(Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::InUse,
                    "candidate est verrouillé par une autre session",
                    None,
                    en_cours_par(v.session),
                ))));
            }
            let mut copie = etat.candidate.clone();
            let resultat = appliquer_modifications(&mut copie, modifications);
            if resultat.is_ok() {
                etat.candidate = copie;
                etat.candidate_modifie_par = Some(identite.session.unwrap_or(0));
            }
            Box::pin(ready(resultat))
        }

        fn valider(&self, _identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut etat = self.verrouiller();
            etat.appels.push(format!("valider {}", datastore.nom()));
            let resultat = match datastore {
                Datastore::Running => valider_jeu(&etat.running),
                Datastore::Candidate => valider_jeu(&etat.candidate),
            };
            Box::pin(ready(resultat))
        }

        fn annuler_candidate(&self, identite: &Identite) -> FuturCoeur<'_, ()> {
            let mut etat = self.verrouiller();
            etat.appels.push("annuler_candidate".to_owned());
            if let Some(v) = etat.verrous.get("candidate")
                && identite.session != Some(v.session)
            {
                return Box::pin(ready(Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::InUse,
                    "candidate est verrouillé par une autre session",
                    None,
                    en_cours_par(v.session),
                ))));
            }
            etat.candidate = etat.running.clone();
            etat.base_candidate = etat.version_running;
            etat.candidate_modifie_par = None;
            Box::pin(ready(Ok(())))
        }

        fn poser_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let Some(session) = identite.session else {
                return Box::pin(ready(usage("session exigée")));
            };
            let mut etat = self.verrouiller();
            etat.appels
                .push(format!("poser_verrou {}", datastore.nom()));
            if etat.transaction_en_cours {
                return Box::pin(ready(Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::LockDenied,
                    "une transaction est en cours",
                    None,
                    en_cours_par(0),
                ))));
            }
            if let Some(v) = etat.verrous.get(datastore.nom()) {
                return Box::pin(ready(Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::LockDenied,
                    "verrou déjà tenu",
                    None,
                    en_cours_par(v.session),
                ))));
            }
            if datastore == Datastore::Candidate
                && etat.candidate_modifie_par.is_some_and(|s| s != session)
            {
                return Box::pin(ready(Err(protocole(
                    TypeErreur::Protocol,
                    EtiquetteErreur::LockDenied,
                    "candidate contient des changements d'une autre session",
                    None,
                    en_cours_par(0),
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
            etat.appels
                .push(format!("liberer_verrou {}", datastore.nom()));
            let tenu = etat
                .verrous
                .get(datastore.nom())
                .is_some_and(|v| Some(v.session) == identite.session);
            if tenu {
                etat.verrous.remove(datastore.nom());
                return Box::pin(ready(Ok(())));
            }
            Box::pin(ready(Err(protocole(
                TypeErreur::Protocol,
                EtiquetteErreur::OperationFailed,
                "verrou non tenu par cette session",
                None,
                Vec::new(),
            ))))
        }

        fn session_terminee(&self, session: u32) -> FuturCoeur<'_, ()> {
            let mut etat = self.verrouiller();
            etat.appels.push("session_terminee".to_owned());
            etat.verrous.retain(|_, v| v.session != session);
            if etat
                .confirmation
                .as_ref()
                .is_some_and(|c| c.session == Some(session) && c.persist.is_none())
            {
                retour_arriere(&mut etat);
            }
            Box::pin(ready(Ok(())))
        }

        fn tenant_verrou(&self, datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            Box::pin(ready(Ok(self.verrou(datastore))))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            let etat = self.verrouiller();
            let c = etat.confirmation.as_ref().map(|c| EtatConfirmationNord {
                persist: c.persist.clone(),
                secondes_restantes: c.echeance.saturating_sub(etat.maintenant),
                utilisateur: c.utilisateur.clone(),
            });
            Box::pin(ready(Ok(c)))
        }

        fn confirmer(&self, identite: &Identite, persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            Box::pin(ready(
                self.confirmer_ou_annuler(identite, persist_id, false),
            ))
        }

        fn annuler_confirmation(
            &self,
            identite: &Identite,
            persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            Box::pin(ready(self.confirmer_ou_annuler(identite, persist_id, true)))
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            _entree: nos_data::codec_json::ArbreOperation,
        ) -> FuturCoeur<'_, Option<nos_data::codec_json::ArbreOperation>> {
            Box::pin(ready(usage("hors périmètre")))
        }

        fn source_module(&self, nom: &str, revision: Option<&str>) -> FuturCoeur<'_, String> {
            let inconnu = || {
                protocole(
                    TypeErreur::Application,
                    EtiquetteErreur::InvalidValue,
                    "module non servi",
                    None,
                    Vec::new(),
                )
            };
            let resultat = if nom == "ex" {
                if revision.is_none_or(|r| r == "2025-01-10") {
                    Ok(EX_YANG.to_owned())
                } else {
                    Err(inconnu())
                }
            } else if nom.starts_with("ietf-") {
                Ok(format!("module {nom} {{ }}\n"))
            } else {
                Err(inconnu())
            };
            Box::pin(ready(resultat))
        }

        fn historique(
            &self,
            _identite: &Identite,
            _limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            Box::pin(ready(Ok(Vec::new())))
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

    /// Authentificateur de test : un seul mot de passe pour tous les noms.
    struct AuthentificateurTest;

    impl Authentificateur for AuthentificateurTest {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            if mot_de_passe == MOT_DE_PASSE {
                Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
            } else {
                Err(ErreurNord::Authentification {
                    raison: "refusé".to_owned(),
                })
            }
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

    // ------------------------------------------------------------------ lecture du XML des réponses

    /// Un élément XML lu : nom local, espace de noms résolu, attributs (espace, nom local, valeur), texte
    /// direct et enfants.
    #[derive(Debug, Clone, Default)]
    struct Noeud {
        nom: String,
        espace: String,
        attributs: Vec<(String, String, String)>,
        texte: String,
        enfants: Vec<Noeud>,
    }

    impl Noeud {
        fn enfant(&self, nom: &str) -> Option<&Noeud> {
            self.enfants.iter().find(|e| e.nom == nom)
        }

        fn enfants_nommes(&self, nom: &str) -> Vec<&Noeud> {
            self.enfants.iter().filter(|e| e.nom == nom).collect()
        }

        fn texte_net(&self) -> String {
            self.texte.trim().to_owned()
        }

        /// Texte de l'enfant `nom`.
        fn texte_de(&self, nom: &str) -> Option<String> {
            self.enfant(nom).map(Noeud::texte_net)
        }

        /// Tous les descendants (profondeur d'abord) de nom local `nom`.
        fn descendants(&self, nom: &str) -> Vec<&Noeud> {
            let mut trouves = Vec::new();
            for e in &self.enfants {
                if e.nom == nom {
                    trouves.push(e);
                }
                trouves.extend(e.descendants(nom));
            }
            trouves
        }

        fn attribut(&self, espace: &str, nom: &str) -> Option<&str> {
            self.attributs
                .iter()
                .find(|(e, n, _)| e == espace && n == nom)
                .map(|(_, _, v)| v.as_str())
        }

        /// Noms locaux des enfants, dans l'ordre.
        fn noms_enfants(&self) -> Vec<String> {
            self.enfants.iter().map(|e| e.nom.clone()).collect()
        }
    }

    fn decoder_entites(s: &str) -> String {
        let mut sortie = String::new();
        let mut reste = s;
        while let Some(p) = reste.find('&') {
            sortie.push_str(&reste[..p]);
            let apres = &reste[p + 1..];
            let remplacement = apres.find(';').and_then(|q| {
                let ent = &apres[..q];
                let c = match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => ent
                        .strip_prefix("#x")
                        .and_then(|h| u32::from_str_radix(h, 16).ok())
                        .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                c.map(|c| (c, q))
            });
            match remplacement {
                Some((c, q)) => {
                    sortie.push(c);
                    reste = &apres[q + 1..];
                }
                None => {
                    sortie.push('&');
                    reste = apres;
                }
            }
        }
        sortie.push_str(reste);
        sortie
    }

    fn scinder_nom(qualifie: &str) -> (&str, &str) {
        match qualifie.split_once(':') {
            Some((p, l)) => (p, l),
            None => ("", qualifie),
        }
    }

    fn resoudre(portees: &[Vec<(String, String)>], prefixe: &str) -> String {
        for portee in portees.iter().rev() {
            if let Some((_, uri)) = portee.iter().find(|(p, _)| p == prefixe) {
                return uri.clone();
            }
        }
        String::new()
    }

    /// Fin (`>`) de la balise qui commence à `reste[0]`, hors guillemets.
    fn fin_de_balise(reste: &str) -> Option<usize> {
        let mut guillemet: Option<char> = None;
        for (i, c) in reste.char_indices() {
            match guillemet {
                Some(g) if c == g => guillemet = None,
                Some(_) => {}
                None if c == '"' || c == '\'' => guillemet = Some(c),
                None if c == '>' => return Some(i),
                None => {}
            }
        }
        None
    }

    /// Lit les attributs d'une balise : `(nom qualifié, valeur)`.
    fn lire_attributs(mut s: &str) -> Result<Vec<(String, String)>, String> {
        let mut attrs = Vec::new();
        loop {
            s = s.trim_start();
            if s.is_empty() {
                return Ok(attrs);
            }
            let egal = s
                .find('=')
                .ok_or_else(|| format!("attribut sans « = » : {s}"))?;
            let nom = s[..egal].trim().to_owned();
            let apres = s[egal + 1..].trim_start();
            let guillemet = apres
                .chars()
                .next()
                .filter(|c| *c == '"' || *c == '\'')
                .ok_or_else(|| format!("valeur d'attribut sans guillemet : {s}"))?;
            let corps = &apres[1..];
            let fin = corps
                .find(guillemet)
                .ok_or_else(|| format!("valeur d'attribut non fermée : {s}"))?;
            attrs.push((nom, decoder_entites(&corps[..fin])));
            s = &corps[fin + 1..];
        }
    }

    /// Un lecteur XML minimal (les réponses du serveur sont du XML bien formé).
    fn analyser_xml(texte: &str) -> Result<Noeud, String> {
        let mut pile: Vec<Noeud> = Vec::new();
        let mut portees: Vec<Vec<(String, String)>> = Vec::new();
        let mut qualifies: Vec<String> = Vec::new();
        let mut racine: Option<Noeud> = None;
        let mut i = 0usize;
        while i < texte.len() {
            let reste = &texte[i..];
            if reste.starts_with("<?") {
                let fin = reste.find("?>").ok_or("instruction non fermée")?;
                i += fin + 2;
            } else if reste.starts_with("<!--") {
                let fin = reste.find("-->").ok_or("commentaire non fermé")?;
                i += fin + 3;
            } else if reste.starts_with("<![CDATA[") {
                let fin = reste.find("]]>").ok_or("CDATA non fermé")?;
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(&reste[9..fin]);
                }
                i += fin + 3;
            } else if reste.starts_with("</") {
                let fin = reste.find('>').ok_or("balise fermante non terminée")?;
                let nom = reste[2..fin].trim();
                let attendu = qualifies.pop().ok_or("fermeture orpheline")?;
                if attendu != nom {
                    return Err(format!("balise fermante {nom} pour {attendu}"));
                }
                portees.pop();
                let noeud = pile.pop().ok_or("fermeture orpheline")?;
                match pile.last_mut() {
                    Some(parent) => parent.enfants.push(noeud),
                    None => racine = Some(noeud),
                }
                i += fin + 1;
            } else if reste.starts_with('<') {
                let fin = fin_de_balise(reste).ok_or("balise non terminée")?;
                let mut contenu = &reste[1..fin];
                let auto = contenu.ends_with('/');
                if auto {
                    contenu = &contenu[..contenu.len() - 1];
                }
                let (qualifie, attrs_texte) = match contenu.find(|c: char| c.is_whitespace()) {
                    Some(p) => (&contenu[..p], &contenu[p..]),
                    None => (contenu, ""),
                };
                let attrs = lire_attributs(attrs_texte)?;
                let mut portee = Vec::new();
                let mut bruts = Vec::new();
                for (n, v) in attrs {
                    if n == "xmlns" {
                        portee.push((String::new(), v));
                    } else if let Some(p) = n.strip_prefix("xmlns:") {
                        portee.push((p.to_owned(), v));
                    } else {
                        bruts.push((n, v));
                    }
                }
                portees.push(portee);
                let (prefixe, local) = scinder_nom(qualifie);
                let mut noeud = Noeud {
                    nom: local.to_owned(),
                    espace: resoudre(&portees, prefixe),
                    ..Noeud::default()
                };
                for (n, v) in bruts {
                    let (p, l) = scinder_nom(&n);
                    let espace = if p.is_empty() {
                        String::new()
                    } else {
                        resoudre(&portees, p)
                    };
                    noeud.attributs.push((espace, l.to_owned(), v));
                }
                if auto {
                    portees.pop();
                    match pile.last_mut() {
                        Some(parent) => parent.enfants.push(noeud),
                        None => racine = Some(noeud),
                    }
                } else {
                    qualifies.push(qualifie.to_owned());
                    pile.push(noeud);
                }
                i += fin + 1;
            } else {
                let fin = reste.find('<').map_or(texte.len(), |p| i + p);
                if let Some(n) = pile.last_mut() {
                    n.texte.push_str(&decoder_entites(&texte[i..fin]));
                }
                i = fin;
            }
        }
        if !pile.is_empty() {
            return Err("élément non fermé".to_owned());
        }
        racine.ok_or_else(|| "aucun élément".to_owned())
    }

    /// Une réponse du serveur lue.
    struct Rep {
        brut: String,
        racine: Noeud,
    }

    impl Rep {
        fn depuis_texte(brut: &str) -> Rep {
            let racine = analyser_xml(brut)
                .unwrap_or_else(|e| panic!("réponse XML illisible ({e}) : {brut}"));
            Rep {
                brut: brut.to_owned(),
                racine,
            }
        }

        fn erreurs(&self) -> Vec<&Noeud> {
            self.racine.enfants_nommes("rpc-error")
        }

        fn est_ok(&self) -> bool {
            self.racine.nom == "rpc-reply"
                && self.racine.enfant("ok").is_some()
                && self.erreurs().is_empty()
        }

        fn donnees(&self) -> Option<&Noeud> {
            self.racine.enfant("data")
        }

        fn tag(&self) -> Option<String> {
            self.erreurs().first().and_then(|e| e.texte_de("error-tag"))
        }

        fn app_tag(&self) -> Option<String> {
            self.erreurs()
                .first()
                .and_then(|e| e.texte_de("error-app-tag"))
        }
    }

    fn attend_ok(r: &Rep) {
        assert!(r.est_ok(), "réponse <ok/> attendue : {}", r.brut);
    }

    fn attend_erreur(r: &Rep, tags: &[&str]) {
        let tag = r.tag();
        assert!(
            tag.as_deref().is_some_and(|t| tags.contains(&t)),
            "rpc-error {tags:?} attendue : {}",
            r.brut
        );
        assert!(
            r.donnees().is_none(),
            "aucune donnée avec une erreur : {}",
            r.brut
        );
    }

    fn attend_une_erreur(r: &Rep) {
        assert!(!r.erreurs().is_empty(), "rpc-error attendue : {}", r.brut);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
    }

    /// Le `<data>` de la réponse, ou échec du test.
    fn donnees_de(r: &Rep) -> &Noeud {
        r.donnees()
            .unwrap_or_else(|| panic!("<data> attendu : {}", r.brut))
    }

    /// L'élément `top` du serveur dans `<data>`.
    fn top_de(r: &Rep) -> &Noeud {
        donnees_de(r)
            .enfant("top")
            .unwrap_or_else(|| panic!("<top> attendu : {}", r.brut))
    }

    // ------------------------------------------------------------------ le banc

    struct Banc {
        coeur: Arc<CoeurTest>,
        contexte: Arc<ContextePortes>,
        ops: Arc<OperationsNetconf>,
    }

    static MESSAGES: AtomicU64 = AtomicU64::new(1);

    fn adresse_test() -> IpAddr {
        IpAddr::from([192, 0, 2, 7])
    }

    impl Banc {
        fn nouveau() -> Banc {
            let coeur = Arc::new(CoeurTest::nouveau());
            let contexte = Arc::new(ContextePortes::nouveau(
                Arc::clone(&coeur) as Arc<dyn Coeur>,
                Arc::new(AuthentificateurTest),
                LimitesPortes::default(),
            ));
            let ops = Arc::new(OperationsNetconf::nouvelles(Arc::clone(&contexte)));
            Banc {
                coeur,
                contexte,
                ops,
            }
        }

        /// Une session fabriquée (hors registre) : numéro `id`.
        fn session(&self, id: u32, nom: &str) -> InfoSession {
            InfoSession {
                id,
                identite: Identite::nouvelle(
                    nom,
                    Methode::MotDePasse,
                    adresse_test(),
                    Porte::Netconf,
                )
                .avec_session(id),
                ouverte_le: Horodatage(1_800_000_000_000),
                rpc_recus: 0,
                rpc_en_erreur: 0,
            }
        }

        /// Une session ouverte dans le registre du contexte.
        fn session_registre(&self, nom: &str) -> InfoSession {
            let identite =
                Identite::nouvelle(nom, Methode::MotDePasse, adresse_test(), Porte::Netconf);
            self.contexte
                .sessions
                .ouvrir(&identite, Horodatage(1_800_000_000_000))
                .unwrap_or_else(|e| panic!("ouverture de session : {e:?}"))
                .info
        }

        /// Envoie `<rpc>` avec `contenu` et lit la réponse.
        async fn rpc(&self, session: &InfoSession, contenu: &str) -> Rep {
            let id = MESSAGES.fetch_add(1, Ordering::SeqCst);
            let message = format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{contenu}</rpc>");
            let r = self.ops.traiter_rpc(message.as_bytes(), session).await;
            let texte = String::from_utf8_lossy(&r.xml).into_owned();
            let rep = Rep::depuis_texte(&texte);
            assert_eq!(
                rep.racine.attribut("", "message-id"),
                Some(id.to_string().as_str()),
                "le rpc-reply recopie le message-id : {texte}"
            );
            rep
        }
    }

    // ------------------------------------------------------------------ le banc SSH

    struct BancSsh {
        banc: Banc,
        serveur: ServeurSsh,
        dossier: PathBuf,
    }

    static DOSSIERS: AtomicU64 = AtomicU64::new(0);

    fn ecrire_cle_hote() -> (PathBuf, PathBuf) {
        let dossier = std::env::temp_dir().join(format!(
            "nos-wp416t-{}-{}",
            std::process::id(),
            DOSSIERS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dossier).unwrap_or_else(|e| panic!("dossier de clé : {e}"));
        let paire = Ed25519Keypair::from_seed(&[7_u8; 32]);
        let cle = PrivateKey::new(KeypairData::Ed25519(paire), "wp416t")
            .unwrap_or_else(|e| panic!("clé d'hôte : {e}"));
        let texte = cle
            .to_openssh(LineEnding::LF)
            .unwrap_or_else(|e| panic!("clé d'hôte au format OpenSSH : {e}"));
        let chemin = dossier.join("hote_ed25519");
        std::fs::write(&chemin, texte.as_bytes()).unwrap_or_else(|e| panic!("écriture : {e}"));
        (dossier, chemin)
    }

    impl BancSsh {
        async fn demarrer() -> BancSsh {
            let banc = Banc::nouveau();
            let (dossier, chemin) = ecrire_cle_hote();
            let mut config = ConfigSsh::nouvelle(
                ([127, 0, 0, 1], 0).into(),
                vec![CleHote {
                    algorithme: "ssh-ed25519".to_owned(),
                    chemin,
                }],
            );
            config.algorithmes = AlgorithmesSsh::par_defaut()
                .restreindre(None, None, Some(&["ssh-ed25519".to_owned()]), None)
                .unwrap_or_else(|e| panic!("algorithmes : {e:?}"));
            let traitement: Arc<dyn TraitementRpc> =
                Arc::clone(&banc.ops) as Arc<dyn TraitementRpc>;
            let serveur = demarrer_serveur_ssh(
                &config,
                Arc::new(AuthentificateurTest),
                SousSysteme::Netconf(traitement),
                Arc::clone(&banc.contexte.sessions),
                &banc.contexte.limites,
            )
            .await
            .unwrap_or_else(|e| panic!("démarrage du serveur SSH : {e:?}"));
            BancSsh {
                banc,
                serveur,
                dossier,
            }
        }

        fn port(&self) -> u16 {
            self.serveur.adresse_locale().port()
        }

        async fn connecter(&self, utilisateur: &str) -> SessionNetconf {
            ClientNetconf::connecter(ParametresConnexion {
                hote: "127.0.0.1".to_owned(),
                port: self.port(),
                utilisateur: utilisateur.to_owned(),
                secret: Secret::MotDePasse(MOT_DE_PASSE.to_owned()),
                cle_hote: PolitiqueCleHote::AccepterTout,
                delai: Duration::from_secs(10),
                versions: vec![VersionBase::V1_0, VersionBase::V1_1],
            })
            .await
            .unwrap_or_else(|e| panic!("connexion NETCONF de {utilisateur} : {e:?}"))
        }

        async fn arreter(self) {
            self.serveur.arreter().await;
            let _ = std::fs::remove_dir_all(&self.dossier);
        }
    }

    async fn rpc_ssh(s: &mut SessionNetconf, contenu: &str) -> Rep {
        let r = s
            .rpc(contenu)
            .await
            .unwrap_or_else(|e| panic!("échange NETCONF : {e:?}"));
        Rep::depuis_texte(&r.brut)
    }

    async fn rpc_ssh_resultat(s: &mut SessionNetconf, contenu: &str) -> Result<Rep, ErreurClient> {
        s.rpc(contenu).await.map(|r| Rep::depuis_texte(&r.brut))
    }

    /// Attend (au plus `max`) que `condition` soit vraie.
    async fn attendre(max: Duration, condition: impl Fn() -> bool) -> bool {
        let debut = std::time::Instant::now();
        while debut.elapsed() < max {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        condition()
    }

    // ------------------------------------------------------------------ constructeurs de requêtes

    fn get_config(source: &str, filtre: &str) -> String {
        format!("<get-config><source><{source}/></source>{filtre}</get-config>")
    }

    fn filtre_top(interieur: &str) -> String {
        format!("<filter type=\"subtree\"><top xmlns=\"{NS_EX}\">{interieur}</top></filter>")
    }

    fn edit_config(cible: &str, options: &str, contenu: &str) -> String {
        format!(
            "<edit-config><target><{cible}/></target>{options}<config xmlns:nc=\"{NS_BASE}\" xmlns:yang=\"{NS_YANG}\" xmlns:wd=\"{NS_WD}\">{contenu}</config></edit-config>"
        )
    }

    fn edit_top(cible: &str, options: &str, interieur: &str) -> String {
        edit_config(
            cible,
            options,
            &format!("<top xmlns=\"{NS_EX}\">{interieur}</top>"),
        )
    }

    fn edit_device(cible: &str, options: &str, appareils: &[(&str, u32)]) -> String {
        let mut corps = format!("<devices xmlns=\"{NS_NCS}\">");
        for (nom, mtu) in appareils {
            corps.push_str(&format!(
                "<device><name>{nom}</name><config><interfaces xmlns=\"{NS_EQ}\"><interface><name>eth0</name><mtu>{mtu}</mtu></interface></interfaces></config></device>"
            ));
        }
        corps.push_str("</devices>");
        edit_config(cible, options, &corps)
    }

    fn lock(ds: &str) -> String {
        format!("<lock><target><{ds}/></target></lock>")
    }

    fn unlock(ds: &str) -> String {
        format!("<unlock><target><{ds}/></target></unlock>")
    }

    fn with_defaults(mode: &str) -> String {
        format!("<with-defaults xmlns=\"{NS_WD_MODULE}\">{mode}</with-defaults>")
    }

    fn get_monitoring(sous_arbre: &str) -> String {
        format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\">{sous_arbre}</netconf-state></filter></get>"
        )
    }

    // ================================================================== E : erreurs (§4.3)

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn erreur_rpc_error_complet() {
        // Partie 1 : la fonction pure écrit tous les champs et recopie tous les attributs du <rpc>.
        let attributs = vec![
            ("message-id".to_owned(), "7".to_owned()),
            ("xmlns".to_owned(), NS_BASE.to_owned()),
            ("xmlns:x".to_owned(), "urn:autre".to_owned()),
            ("x:attr".to_owned(), "v".to_owned()),
        ];
        let e = ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: EtiquetteErreur::DataMissing,
            chemin: Some("/ex:top/item[name='x']".to_owned()),
            message: "absent".to_owned(),
            app_tag: Some("mon-tag".to_owned()),
            info: vec![("bad-element".to_owned(), "item".to_owned())],
        };
        let xml = reponse_erreur(&attributs, &e);
        let rep = Rep::depuis_texte(&xml);
        assert_eq!(rep.racine.nom, "rpc-reply", "{xml}");
        assert_eq!(rep.racine.espace, NS_BASE, "{xml}");
        assert_eq!(rep.racine.attribut("", "message-id"), Some("7"), "{xml}");
        assert_eq!(rep.racine.attribut("urn:autre", "attr"), Some("v"), "{xml}");
        let erreurs = rep.erreurs();
        assert_eq!(erreurs.len(), 1, "{xml}");
        let err = erreurs[0];
        assert_eq!(err.texte_de("error-type").as_deref(), Some("application"));
        assert_eq!(err.texte_de("error-tag").as_deref(), Some("data-missing"));
        assert_eq!(err.texte_de("error-severity").as_deref(), Some("error"));
        assert_eq!(err.texte_de("error-app-tag").as_deref(), Some("mon-tag"));
        assert_eq!(
            err.texte_de("error-path").as_deref(),
            Some("/ex:top/item[name='x']")
        );
        assert_eq!(err.texte_de("error-message").as_deref(), Some("absent"));
        let info = err.enfant("error-info");
        assert_eq!(
            info.and_then(|i| i.texte_de("bad-element")).as_deref(),
            Some("item"),
            "{xml}"
        );
        assert!(rep.racine.enfant("ok").is_none(), "{xml}");

        // Partie 2 : un message illisible donne un rpc-error, pas un silence ni une panique.
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .ops
            .traiter_rpc(b"<rpc message-id=\"3\"><get-config", &a)
            .await;
        let rep = Rep::depuis_texte(&String::from_utf8_lossy(&r.xml));
        let err = rep.erreurs();
        assert_eq!(err.len(), 1, "{}", rep.brut);
        assert_eq!(
            rep.tag().as_deref(),
            Some("malformed-message"),
            "{}",
            rep.brut
        );
        assert_eq!(
            err[0].texte_de("error-severity").as_deref(),
            Some("error"),
            "{}",
            rep.brut
        );
        assert!(
            err[0].texte_de("error-type").is_some_and(|t| [
                "transport",
                "rpc",
                "protocol",
                "application"
            ]
            .contains(&t.as_str())),
            "{}",
            rep.brut
        );

        // Un <rpc> sans message-id : missing-attribute (contrat de `analyser_rpc`).
        let r = banc
            .ops
            .traiter_rpc(
                format!("<rpc xmlns=\"{NS_BASE}\"><get/></rpc>").as_bytes(),
                &a,
            )
            .await;
        let rep = Rep::depuis_texte(&String::from_utf8_lossy(&r.xml));
        assert_eq!(
            rep.tag().as_deref(),
            Some("missing-attribute"),
            "{}",
            rep.brut
        );
        // La fonction pure rend la même erreur.
        let direct = analyser_rpc(format!("<rpc xmlns=\"{NS_BASE}\"><get/></rpc>").as_bytes());
        assert!(
            matches!(
                direct,
                Err(ErreurNord::Protocole {
                    etiquette: EtiquetteErreur::MissingAttribute,
                    ..
                })
            ),
            "{direct:?}"
        );
    }

    // exigence: RFC6241-4.3-MUST-3
    #[tokio::test]
    async fn erreur_app_tag_du_modele_prioritaire() {
        // Partie 1 : un rapport de validation dont le `must` porte un error-app-tag du modèle.
        let rapport = RapportValidation {
            erreurs: vec![ErreurValidation {
                chemin: ch("/ex:top/b"),
                genre: GenreValidation::MustViolation {
                    expression: "not(../a) or . >= ../a".to_owned(),
                    message_modele: Some("b doit etre superieur ou egal a a".to_owned()),
                    etiquette_app_modele: Some("b-trop-petit".to_owned()),
                },
                message: "must violé".to_owned(),
            }],
        };
        let e = ErreurNord::Donnees(Box::new(ErreurDonnees::Validation(rapport)));
        let attributs = vec![("message-id".to_owned(), "9".to_owned())];
        let xml = reponse_erreur(&attributs, &e);
        let rep = Rep::depuis_texte(&xml);
        assert_eq!(rep.tag().as_deref(), Some("operation-failed"), "{xml}");
        assert_eq!(rep.app_tag().as_deref(), Some("b-trop-petit"), "{xml}");
        assert!(
            !xml.contains("must-violation"),
            "le tag du modèle prime : {xml}"
        );

        // Partie 2 : de bout en bout, un edit-config qui viole ce `must`.
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, &edit_top("running", "", "<b>0</b>")).await;
        assert_eq!(r.app_tag().as_deref(), Some("b-trop-petit"), "{}", r.brut);
        assert_eq!(banc.coeur.valeur_running("/ex:top/b").as_deref(), Some("2"));
    }

    // ================================================================== G : lecture et filtrage

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn get_config_running_sans_etat() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, &get_config("running", "")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert_eq!(top.espace, NS_EX, "{}", r.brut);
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"));
        let items = top.enfants_nommes("item");
        assert_eq!(items.len(), 3, "{}", r.brut);
        let tags: Vec<String> = top
            .enfants_nommes("tags")
            .iter()
            .map(|t| t.texte_net())
            .collect();
        assert_eq!(
            tags,
            vec!["rouge", "vert"],
            "ordre de la leaf-list : {}",
            r.brut
        );
        assert!(
            top.enfant("etat").is_none(),
            "pas de config false : {}",
            r.brut
        );
        assert!(
            donnees_de(&r).descendants("compteur").is_empty(),
            "{}",
            r.brut
        );
        assert!(!r.brut.contains("<ok"), "{}", r.brut);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn get_config_et_etat() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, "<get/>").await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"), "{}", r.brut);
        let etat = top
            .enfant("etat")
            .unwrap_or_else(|| panic!("l'état doit être rendu par get : {}", r.brut));
        assert_eq!(
            etat.texte_de("compteur").as_deref(),
            Some("42"),
            "{}",
            r.brut
        );
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn get_config_source_non_annoncee() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, &get_config("startup", "")).await;
        attend_erreur(&r, &["invalid-value"]);
        // `candidate` est annoncé : la lecture réussit.
        let r = banc
            .rpc(&a, &get_config("candidate", &filtre_top("<nom/>")))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        assert_eq!(top_de(&r).texte_de("nom").as_deref(), Some("coeur"));
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn filtre_sous_arbre_selection() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(&a, &get_config("running", &filtre_top("<nom/>")))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert_eq!(
            top.noms_enfants(),
            vec!["nom"],
            "seul le nœud choisi : {}",
            r.brut
        );
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"));
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[tokio::test]
    async fn filtre_vide_aucune_donnee() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(&a, &get_config("running", "<filter type=\"subtree\"/>"))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let data = donnees_de(&r);
        assert!(
            data.enfants.is_empty(),
            "filtre vide : aucune donnée : {}",
            r.brut
        );
    }

    // exigence: RFC6241-6.2.1-MUST-2
    #[tokio::test]
    async fn filtre_sans_espace_de_noms() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = "<filter type=\"subtree\"><top xmlns=\"\"><nom/></top></filter>";
        let r = banc.rpc(&a, &get_config("running", filtre)).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert_eq!(top.espace, NS_EX, "le module qui définit top : {}", r.brut);
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"));
    }

    // exigence: RFC6241-6.2.2-MUST-1
    #[tokio::test]
    async fn filtre_correspondance_attribut() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Une donnée YANG n'a aucun attribut XML : un filtre qui en exige un ne retient aucune entrée.
        let r = banc
            .rpc(
                &a,
                &get_config("running", &filtre_top("<item foo=\"bar\"/>")),
            )
            .await;
        assert!(
            r.racine.descendants("item").is_empty(),
            "aucune entrée ne porte l'attribut : {}",
            r.brut
        );
        // Sans l'attribut, les trois entrées sont rendues (le témoin que le filtre est bien lu).
        let r = banc
            .rpc(&a, &get_config("running", &filtre_top("<item/>")))
            .await;
        assert_eq!(r.racine.descendants("item").len(), 3, "{}", r.brut);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn filtre_correspondance_contenu() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Contenu = clé : seule l'entrée eth0, avec le frère demandé (mtu) et pas desc.
        let r = banc
            .rpc(
                &a,
                &get_config(
                    "running",
                    &filtre_top("<item><name>eth0</name><mtu/></item>"),
                ),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let items = top_de(&r).enfants_nommes("item");
        assert_eq!(items.len(), 1, "{}", r.brut);
        assert_eq!(items[0].texte_de("name").as_deref(), Some("eth0"));
        assert_eq!(items[0].texte_de("mtu").as_deref(), Some("1500"));
        assert!(items[0].enfant("desc").is_none(), "{}", r.brut);

        // Contenu sur une feuille qui n'est pas la clé : les entrées eth0 et eth2.
        let r = banc
            .rpc(
                &a,
                &get_config(
                    "running",
                    &filtre_top("<item><mtu>1500</mtu><desc/></item>"),
                ),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let descs: Vec<String> = top_de(&r)
            .enfants_nommes("item")
            .iter()
            .filter_map(|i| i.texte_de("desc"))
            .collect();
        assert_eq!(descs, vec!["uplink", "autre"], "{}", r.brut);
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[tokio::test]
    async fn filtre_contenu_avec_enfants() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // `item` porte du texte ET un élément enfant : ce n'est pas un nœud de correspondance mais un
        // nœud conteneur : les trois entrées sont rendues avec leur mtu.
        let r = banc
            .rpc(
                &a,
                &get_config("running", &filtre_top("<item>eth0<mtu/></item>")),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let mtus: Vec<String> = top_de(&r)
            .enfants_nommes("item")
            .iter()
            .filter_map(|i| i.texte_de("mtu"))
            .collect();
        assert_eq!(mtus, vec!["1500", "9000", "1500"], "{}", r.brut);
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[tokio::test]
    async fn filtre_contenu_espaces_seuls() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // « nom » ne contient que des espaces : nœud de sélection, pas une correspondance de contenu.
        let r = banc
            .rpc(&a, &get_config("running", &filtre_top("<nom>   </nom>")))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        assert_eq!(
            top_de(&r).texte_de("nom").as_deref(),
            Some("coeur"),
            "{}",
            r.brut
        );
    }

    // exigence: RFC6241-8.9.5.1-MUST-1
    #[tokio::test]
    async fn xpath_sans_select() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(&a, &get_config("running", "<filter type=\"xpath\"/>"))
            .await;
        attend_erreur(&r, &["missing-attribute"]);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-8.9.5.1-MUST-2
    #[tokio::test]
    async fn xpath_filtre_non_vide() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EX}\"><top xmlns=\"{NS_EX}\"/></filter>"
        );
        let r = banc.rpc(&a, &get_config("running", &filtre)).await;
        attend_erreur(&r, &["invalid-value", "bad-element"]);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-8.9.1-MUST-1, RFC6241-8.9.5.1-MUST-3
    #[tokio::test]
    async fn xpath_resultat_non_ensemble() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        for expression in ["count(/ex:top/ex:item)", "string(/ex:top/ex:nom)", "1 + 1"] {
            let filtre =
                format!("<filter type=\"xpath\" select=\"{expression}\" xmlns:ex=\"{NS_EX}\"/>");
            let r = banc.rpc(&a, &get_config("running", &filtre)).await;
            attend_erreur(&r, &["invalid-value"]);
        }
        // Un ensemble de nœuds est accepté (le témoin).
        let filtre =
            format!("<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EX}\"/>");
        let r = banc.rpc(&a, &get_config("running", &filtre)).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
    }

    // exigence: RFC6241-8.9.5.1-MUST-4, RFC6241-8.9.5.1-MUST-5, RFC6241-8.9.5.1-MUST-6
    #[tokio::test]
    async fn xpath_ancetres_et_cles() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:item[ex:name='eth1']/ex:mtu\" xmlns:ex=\"{NS_EX}\"/>"
        );
        let r = banc.rpc(&a, &get_config("running", &filtre)).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        // Les ancêtres sont encodés d'abord : <data><top><item>...
        let top = top_de(&r);
        assert_eq!(
            top.noms_enfants(),
            vec!["item"],
            "un seul sous-arbre : {}",
            r.brut
        );
        let items = top.enfants_nommes("item");
        assert_eq!(items.len(), 1, "{}", r.brut);
        // La clé qui identifie l'entrée est encodée aussi, bien que non sélectionnée.
        assert_eq!(
            items[0].texte_de("name").as_deref(),
            Some("eth1"),
            "{}",
            r.brut
        );
        assert_eq!(
            items[0].texte_de("mtu").as_deref(),
            Some("9000"),
            "{}",
            r.brut
        );
        assert!(items[0].enfant("desc").is_none(), "{}", r.brut);
    }

    // ------------------------------------------------------------------ filtres aléatoires

    fn noms_filtre() -> impl Strategy<Value = &'static str> {
        select(vec![
            "top", "nom", "item", "name", "mtu", "desc", "tags", "groupe", "inconnu", "niveau",
        ])
    }

    fn textes_filtre() -> impl Strategy<Value = &'static str> {
        select(vec!["", "eth0", "   ", "x", "1500", "coeur"])
    }

    fn espaces_filtre() -> impl Strategy<Value = &'static str> {
        select(vec![
            "",
            " xmlns=\"urn:nos:ex416\"",
            " xmlns=\"\"",
            " xmlns=\"urn:autre\"",
            " attr=\"v\"",
        ])
    }

    fn noeud_filtre() -> impl Strategy<Value = String> {
        let feuille = (noms_filtre(), textes_filtre(), espaces_filtre()).prop_map(|(n, t, e)| {
            if t.is_empty() {
                format!("<{n}{e}/>")
            } else {
                format!("<{n}{e}>{t}</{n}>")
            }
        });
        feuille.prop_recursive(3, 12, 3, |interne| {
            (noms_filtre(), vec_de(interne, 0..3), espaces_filtre())
                .prop_map(|(n, enfants, e)| format!("<{n}{e}>{}</{n}>", enfants.concat()))
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn filtre_aleatoires_sans_panique(noeud in noeud_filtre(), avec_get in proptest::bool::ANY) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap_or_else(|e| panic!("runtime : {e}"));
            let reponse = runtime.block_on(async {
                let banc = Banc::nouveau();
                let a = banc.session(101, "alice");
                let filtre = format!("<filter type=\"subtree\">{noeud}</filter>");
                let contenu = if avec_get {
                    format!("<get>{filtre}</get>")
                } else {
                    get_config("running", &filtre)
                };
                let id = MESSAGES.fetch_add(1, Ordering::SeqCst);
                let message = format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{contenu}</rpc>");
                let r = banc.ops.traiter_rpc(message.as_bytes(), &a).await;
                String::from_utf8_lossy(&r.xml).into_owned()
            });
            let lue = analyser_xml(&reponse);
            prop_assert!(lue.is_ok(), "réponse illisible : {}", reponse);
            let racine = lue.unwrap_or_default();
            prop_assert_eq!(racine.nom.as_str(), "rpc-reply");
            let a_data = racine.enfant("data").is_some();
            let a_erreur = racine.enfant("rpc-error").is_some();
            prop_assert!(a_data || a_erreur, "ni données ni erreur : {}", reponse);
        }
    }

    // ================================================================== W : édition (§7.2, §8.2, §8.5)

    // exigence: RFC6241-7.2-MUST-2, BRIEF-SIG-1
    #[tokio::test]
    async fn edit_config_merge_atteint_l_equipement() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Équipement : la valeur change dans la copie, une seule transaction, le plan appliqué est celui
        // qui a été préparé (le cœur de test refuse un autre plan).
        let r = banc
            .rpc(&a, &edit_device("running", "", &[("sim1", 9000)]))
            .await;
        attend_ok(&r);
        assert_eq!(banc.coeur.mtu_equipement("sim1").as_deref(), Some("9000"));
        assert_eq!(banc.coeur.mtu_equipement("sim2").as_deref(), Some("1500"));
        let appliques = banc.coeur.appliques();
        assert_eq!(appliques.len(), 1, "une transaction M4");
        assert_eq!(appliques[0].equipements, vec![id_equipement("sim1")]);
        assert!(
            !appliques[0].charge.is_empty(),
            "la charge reçue par l'équipement"
        );
        assert!(
            appliques[0].message.starts_with("netconf edit-config"),
            "message du commit : {}",
            appliques[0].message
        );
        let _ = (appliques[0].empreinte, appliques[0].transaction);
        // Serveur : le merge change la valeur de running, sans toucher candidate.
        let r = banc
            .rpc(&a, &edit_top("running", "", "<nom>neuf</nom>"))
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("neuf")
        );
        assert_eq!(
            banc.coeur.valeur_candidate("/ex:top/nom").as_deref(),
            Some("neuf"),
            "candidate propre suit running dans le cœur de test"
        );
        assert_eq!(banc.coeur.nombre_appels("modifier_candidate"), 0);
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 2);
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_create_sur_existant() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<nom nc:operation=\"create\">z</nom>"),
            )
            .await;
        attend_erreur(&r, &["data-exists"]);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Sur un nœud absent, `create` réussit (le témoin).
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"create\"><name>eth9</name><mtu>1280</mtu></item>",
                ),
            )
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur
                .valeur_running("/ex:top/item[name='eth9']/mtu")
                .as_deref(),
            Some("1280")
        );
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_delete_et_remove_absents() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"delete\"><name>eth9</name></item>",
                ),
            )
            .await;
        attend_erreur(&r, &["data-missing"]);
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"remove\"><name>eth9</name></item>",
                ),
            )
            .await;
        attend_ok(&r);
        // `delete` d'une entrée présente réussit : eth2 disparaît.
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<item nc:operation=\"delete\"><name>eth2</name></item>",
                ),
            )
            .await;
        attend_ok(&r);
        let arbre = banc.coeur.running_serveur();
        assert_eq!(
            cles_entrees(&arbre, "/ex:top", "item", "name"),
            vec!["eth0", "eth1"]
        );
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_replace_liste() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<groupe nc:operation=\"replace\"><membre><id>m3</id><val>v3</val></membre></groupe>",
                ),
            )
            .await;
        attend_ok(&r);
        let arbre = banc.coeur.running_serveur();
        assert_eq!(
            cles_entrees(&arbre, "/ex:top/groupe", "membre", "id"),
            vec!["m3"],
            "les entrées non envoyées disparaissent"
        );
        // Le reste de `top` n'est pas touché.
        assert_eq!(texte_de(&arbre, "/ex:top/nom").as_deref(), Some("coeur"));
        assert_eq!(cles_entrees(&arbre, "/ex:top", "item", "name").len(), 3);
    }

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_namespace_inconnu_et_valeur_invalide() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_config(
                    "running",
                    "",
                    "<top xmlns=\"urn:nos:inconnu\"><nom>x</nom></top>",
                ),
            )
            .await;
        attend_erreur(&r, &["unknown-namespace"]);
        let r = banc
            .rpc(&a, &edit_top("running", "", "<niveau>99</niveau>"))
            .await;
        attend_erreur(&r, &["invalid-value"]);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(banc.coeur.valeur_running("/ex:top/niveau").is_none());
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
    }

    // exigence: RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn edit_config_default_operation_none() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let none = "<default-operation>none</default-operation>";
        // Nœud absent, sans attribut operation : rien n'est créé, data-missing.
        let r = banc
            .rpc(&a, &edit_top("running", none, "<niveau>7</niveau>"))
            .await;
        attend_erreur(&r, &["data-missing"]);
        assert!(banc.coeur.valeur_running("/ex:top/niveau").is_none());
        // Avec une opération explicite, l'édition passe (le témoin).
        let r = banc
            .rpc(
                &a,
                &edit_top("running", none, "<nom nc:operation=\"merge\">neuf</nom>"),
            )
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("neuf")
        );
    }

    // exigence: NSO-NB-NCCAPA-05
    #[tokio::test]
    async fn edit_config_test_only() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let test = "<test-option>test-only</test-option>";
        let r = banc
            .rpc(&a, &edit_top("running", test, "<nom>temporaire</nom>"))
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur"),
            "test-only n'écrit rien"
        );
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
        // Une édition invalide est refusée par le test.
        let r = banc.rpc(&a, &edit_top("running", test, "<b>0</b>")).await;
        attend_une_erreur(&r);
        assert_eq!(banc.coeur.valeur_running("/ex:top/b").as_deref(), Some("2"));
        // Sans test-only la même édition valide est écrite (le témoin).
        let r = banc
            .rpc(&a, &edit_top("running", "", "<nom>temporaire</nom>"))
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("temporaire")
        );
    }

    // exigence: NSO-NB-NCCAPA-03
    #[tokio::test]
    async fn edit_config_error_option_tout_ou_rien() {
        // Deux équipements touchés, `sim2` refuse : aucun ne change, quelle que soit l'option d'erreur
        // (le contrat WP402 refuse `stop-on-error` et `continue-on-error` ; la spec WP416T veut du tout
        // ou rien : dans les deux cas, une erreur et aucun changement).
        for option in [
            "",
            "<error-option>rollback-on-error</error-option>",
            "<error-option>stop-on-error</error-option>",
            "<error-option>continue-on-error</error-option>",
        ] {
            let banc = Banc::nouveau();
            banc.coeur.refuser_equipement("sim2");
            let a = banc.session(101, "alice");
            let r = banc
                .rpc(
                    &a,
                    &edit_device("running", option, &[("sim1", 9000), ("sim2", 9000)]),
                )
                .await;
            attend_une_erreur(&r);
            assert_eq!(
                banc.coeur.mtu_equipement("sim1").as_deref(),
                Some("1500"),
                "sim1 inchangé (option « {option} ») : {}",
                r.brut
            );
            assert_eq!(banc.coeur.mtu_equipement("sim2").as_deref(), Some("1500"));
            assert!(banc.coeur.appliques().is_empty(), "option « {option} »");
        }
        // Sans refus, les deux équipements changent ensemble dans une seule transaction (rollback-on-error
        // est accepté par le contrat).
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_device(
                    "running",
                    "<error-option>rollback-on-error</error-option>",
                    &[("sim1", 9000), ("sim2", 8000)],
                ),
            )
            .await;
        attend_ok(&r);
        assert_eq!(banc.coeur.mtu_equipement("sim1").as_deref(), Some("9000"));
        assert_eq!(banc.coeur.mtu_equipement("sim2").as_deref(), Some("8000"));
        assert_eq!(
            banc.coeur.appliques().len(),
            1,
            "une transaction pour les deux"
        );
    }

    // exigence: RFC7950-7.7.9-MUST-1
    #[tokio::test]
    async fn edit_config_insert_first_leaf_list() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<tags yang:insert=\"first\">bleu</tags>"),
            )
            .await;
        attend_ok(&r);
        let arbre = banc.coeur.running_serveur();
        assert_eq!(
            valeurs_enfants(&arbre, "/ex:top", "tags"),
            vec!["bleu", "rouge", "vert"],
            "insert=first place l'entrée en tête"
        );
        // `last` la place en queue.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<tags yang:insert=\"last\">noir</tags>"),
            )
            .await;
        attend_ok(&r);
        let arbre = banc.coeur.running_serveur();
        assert_eq!(
            valeurs_enfants(&arbre, "/ex:top", "tags"),
            vec!["bleu", "rouge", "vert", "noir"]
        );
    }

    // exigence: RFC8342-5.1.3-MUST-1, RFC7950-8.1-MUST-11
    #[tokio::test]
    async fn edit_config_violation_must_refusee() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // b doit être >= a (1) : b = 0 viole le `must`.
        let r = banc.rpc(&a, &edit_top("running", "", "<b>0</b>")).await;
        attend_erreur(&r, &["operation-failed", "invalid-value"]);
        // running reste valide et inchangé.
        assert_eq!(banc.coeur.valeur_running("/ex:top/b").as_deref(), Some("2"));
        assert!(valider_complet(&banc.coeur.running_serveur(), &options_validation()).is_ok());
        assert!(banc.coeur.appliques().is_empty());
    }

    // ================================================================== K : copie et suppression

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn copy_config_candidate_vers_running() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let r = banc
            .rpc(
                &a,
                "<copy-config><target><running/></target><source><candidate/></source></copy-config>",
            )
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("cand")
        );
        // running est égal à candidate pour le reste de la configuration.
        assert_eq!(
            cles_entrees(&banc.coeur.running_serveur(), "/ex:top", "item", "name"),
            cles_entrees(&banc.coeur.candidate_serveur(), "/ex:top", "item", "name")
        );
        let r = banc
            .rpc(&a, &get_config("running", &filtre_top("<nom/>")))
            .await;
        assert_eq!(
            top_de(&r).texte_de("nom").as_deref(),
            Some("cand"),
            "{}",
            r.brut
        );
    }

    // exigence: RFC6241-7.3-MUST-1
    #[tokio::test]
    async fn copy_config_meme_source_et_cible() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        for ds in ["running", "candidate"] {
            let r = banc
                .rpc(
                    &a,
                    &format!(
                        "<copy-config><target><{ds}/></target><source><{ds}/></source></copy-config>"
                    ),
                )
                .await;
            attend_erreur(&r, &["invalid-value"]);
        }
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
    }

    // exigence: NSO-NB-NCEXT-01
    #[tokio::test]
    async fn delete_config_refuse() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        for ds in ["running", "candidate"] {
            let r = banc
                .rpc(
                    &a,
                    &format!("<delete-config><target><{ds}/></target></delete-config>"),
                )
                .await;
            attend_erreur(&r, &["operation-not-supported"]);
        }
        // Rien n'est supprimé.
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(
            banc.coeur.valeur_candidate("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
    }

    // ================================================================== L : verrous

    // exigence: RFC6241-7.5-MUST-1, RFC6241-7.5-MUST-5
    #[tokio::test]
    async fn lock_refuse_si_deja_tenu() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        let r = banc.rpc(&a, &lock("running")).await;
        attend_ok(&r);
        let r = banc.rpc(&b, &lock("running")).await;
        attend_erreur(&r, &["lock-denied"]);
        let info = r.erreurs()[0]
            .enfant("error-info")
            .unwrap_or_else(|| panic!("error-info attendu : {}", r.brut));
        assert_eq!(
            info.texte_de("session-id").as_deref(),
            Some("101"),
            "{}",
            r.brut
        );
        assert!(!r.brut.contains("<ok"), "{}", r.brut);
    }

    // exigence: RFC6241-7.5-MUST-2, RFC6241-7.5-MUST-3
    #[tokio::test]
    async fn lock_bloque_les_autres_ecritures() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        attend_ok(&banc.rpc(&a, &lock("running")).await);
        // Une autre session NETCONF ne peut pas écrire.
        let r = banc
            .rpc(&b, &edit_top("running", "", "<nom>pirate</nom>"))
            .await;
        attend_erreur(&r, &["in-use", "lock-denied"]);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Le verrou est celui du cœur, partagé avec les autres portes : une écriture par la CLI ou
        // RESTCONF (identité sans la session de A) est refusée aussi.
        let verrou = banc.coeur.verrou(Datastore::Running);
        assert_eq!(verrou.map(|v| v.session), Some(101));
        let restconf = Identite::nouvelle(
            "carole",
            Methode::MotDePasse,
            adresse_test(),
            Porte::Restconf,
        );
        let refus = banc.coeur.preparer_plan(&restconf, Vec::new()).await;
        assert!(
            matches!(
                refus,
                Err(ErreurNord::Protocole {
                    etiquette: EtiquetteErreur::InUse | EtiquetteErreur::LockDenied,
                    ..
                })
            ),
            "{refus:?}"
        );
        // La session A qui tient le verrou écrit normalement.
        attend_ok(
            &banc
                .rpc(&a, &edit_top("running", "", "<nom>alice</nom>"))
                .await,
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("alice")
        );
    }

    // exigence: RFC6241-7.5-MUST-4
    #[tokio::test]
    async fn lock_candidate_modifie_refuse() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        // candidate est propre : le verrou passe (le témoin), puis est rendu.
        attend_ok(&banc.rpc(&b, &lock("candidate")).await);
        attend_ok(&banc.rpc(&b, &unlock("candidate")).await);
        // A modifie candidate : le verrou de B est refusé.
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        let r = banc.rpc(&b, &lock("candidate")).await;
        attend_erreur(&r, &["lock-denied"]);
        assert!(banc.coeur.verrou(Datastore::Candidate).is_none());
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn unlock_ok_et_non_tenu() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        attend_ok(&banc.rpc(&a, &lock("running")).await);
        // Un autre ne peut pas rendre le verrou de A.
        let r = banc.rpc(&b, &unlock("running")).await;
        attend_une_erreur(&r);
        assert_eq!(
            banc.coeur.verrou(Datastore::Running).map(|v| v.session),
            Some(101)
        );
        attend_ok(&banc.rpc(&a, &unlock("running")).await);
        assert!(banc.coeur.verrou(Datastore::Running).is_none());
        // Verrou non tenu : operation-failed.
        let r = banc.rpc(&a, &unlock("running")).await;
        attend_erreur(&r, &["operation-failed"]);
    }

    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_libere_a_la_fin_de_session() {
        let ssh = BancSsh::demarrer().await;
        // Fermeture propre : close-session.
        let mut a = ssh.connecter("alice").await;
        let id_a = a.id_session();
        attend_ok(&rpc_ssh(&mut a, &lock("running")).await);
        assert_eq!(
            ssh.banc.coeur.verrou(Datastore::Running).map(|v| v.session),
            Some(id_a)
        );
        let r = a.close_session().await;
        assert!(r.is_ok(), "{r:?}");
        let coeur = Arc::clone(&ssh.banc.coeur);
        assert!(
            attendre(Duration::from_secs(5), || coeur
                .verrou(Datastore::Running)
                .is_none())
            .await,
            "le verrou est libéré à la fermeture de la session"
        );
        // Coupure : la connexion tombe sans close-session.
        let mut b = ssh.connecter("bob").await;
        attend_ok(&rpc_ssh(&mut b, &lock("candidate")).await);
        assert!(ssh.banc.coeur.verrou(Datastore::Candidate).is_some());
        drop(b);
        let coeur = Arc::clone(&ssh.banc.coeur);
        assert!(
            attendre(Duration::from_secs(10), || coeur
                .verrou(Datastore::Candidate)
                .is_none())
            .await,
            "le verrou est libéré à la coupure"
        );
        assert!(
            attendre(Duration::from_secs(5), || ssh
                .banc
                .contexte
                .sessions
                .nombre()
                == 0)
            .await,
            "les sessions fermées quittent le registre"
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn lock_pendant_une_transaction_en_cours() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Une écriture d'une autre porte est en cours : le lock est refusé, jamais posé au milieu.
        banc.coeur.simuler_transaction_en_cours(true);
        let r = banc.rpc(&a, &lock("running")).await;
        attend_erreur(&r, &["lock-denied"]);
        assert!(banc.coeur.verrou(Datastore::Running).is_none());
        // La transaction finie, le lock passe.
        banc.coeur.simuler_transaction_en_cours(false);
        attend_ok(&banc.rpc(&a, &lock("running")).await);
        assert!(banc.coeur.verrou(Datastore::Running).is_some());
    }

    // ================================================================== X : sessions

    // exigence: BRIEF-TEST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kill_session_ok() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        let id_b = b.id_session();
        assert_ne!(a.id_session(), id_b);
        attend_ok(&rpc_ssh(&mut b, &lock("running")).await);
        let r = rpc_ssh(
            &mut a,
            &format!("<kill-session><session-id>{id_b}</session-id></kill-session>"),
        )
        .await;
        attend_ok(&r);
        // La session B est fermée : son prochain échange échoue.
        let suite = rpc_ssh_resultat(&mut b, "<get/>").await;
        assert!(suite.is_err(), "la session tuée est fermée");
        // Ses verrous sont libérés et elle quitte le registre.
        let coeur = Arc::clone(&ssh.banc.coeur);
        assert!(
            attendre(Duration::from_secs(5), || coeur
                .verrou(Datastore::Running)
                .is_none())
            .await,
            "verrous de la session tuée libérés"
        );
        assert!(
            attendre(Duration::from_secs(5), || {
                ssh.banc
                    .contexte
                    .sessions
                    .lister()
                    .iter()
                    .all(|s| s.id != id_b)
            })
            .await
        );
        // A reste utilisable.
        attend_ok(&rpc_ssh(&mut a, &lock("running")).await);
        ssh.arreter().await;
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn kill_session_soi_meme() {
        let banc = Banc::nouveau();
        let a = banc.session_registre("alice");
        let r = banc
            .rpc(
                &a,
                &format!(
                    "<kill-session><session-id>{}</session-id></kill-session>",
                    a.id
                ),
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        // Une session inconnue : invalid-value aussi.
        let r = banc
            .rpc(
                &a,
                "<kill-session><session-id>424242</session-id></kill-session>",
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        // Rien n'est tué.
        assert!(banc.contexte.sessions.lister().iter().any(|s| s.id == a.id));
    }

    // exigence: RFC6241-7.9-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn kill_session_pendant_commit_confirme() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        let id_b = b.id_session();
        attend_ok(&rpc_ssh(&mut b, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        let r = rpc_ssh(
            &mut b,
            "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
        )
        .await;
        attend_ok(&r);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        attend_ok(
            &rpc_ssh(
                &mut a,
                &format!("<kill-session><session-id>{id_b}</session-id></kill-session>"),
            )
            .await,
        );
        let coeur = Arc::clone(&ssh.banc.coeur);
        assert!(
            attendre(Duration::from_secs(5), || {
                coeur.valeur_running("/ex:top/nom").as_deref() == Some("coeur")
            })
            .await,
            "la config d'avant est restaurée"
        );
        assert!(!ssh.banc.coeur.confirmation_en_attente());
        ssh.arreter().await;
    }

    // ================================================================== P : candidate et commit

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn candidate_edit_puis_lecture() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        let r = banc
            .rpc(&a, &get_config("candidate", &filtre_top("<nom/>")))
            .await;
        assert_eq!(
            top_de(&r).texte_de("nom").as_deref(),
            Some("cand"),
            "{}",
            r.brut
        );
        let r = banc
            .rpc(&a, &get_config("running", &filtre_top("<nom/>")))
            .await;
        assert_eq!(
            top_de(&r).texte_de("nom").as_deref(),
            Some("coeur"),
            "{}",
            r.brut
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(banc.coeur.nombre_appels("appliquer_plan"), 0);
    }

    // exigence: RFC6241-8.3.1-MUST-1
    #[tokio::test]
    async fn candidate_partage_entre_sessions() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>de-a</nom>"))
                .await,
        );
        attend_ok(
            &banc
                .rpc(&b, &edit_top("candidate", "", "<niveau>8</niveau>"))
                .await,
        );
        for s in [&a, &b] {
            let r = banc
                .rpc(s, &get_config("candidate", &filtre_top("<nom/><niveau/>")))
                .await;
            let top = top_de(&r);
            assert_eq!(top.texte_de("nom").as_deref(), Some("de-a"), "{}", r.brut);
            assert_eq!(top.texte_de("niveau").as_deref(), Some("8"), "{}", r.brut);
        }
    }

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn commit_reussi() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        attend_ok(
            &banc
                .rpc(&a, &edit_device("candidate", "", &[("sim1", 9000)]))
                .await,
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        attend_ok(&banc.rpc(&a, "<commit/>").await);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("cand")
        );
        assert_eq!(banc.coeur.mtu_equipement("sim1").as_deref(), Some("9000"));
        let appliques = banc.coeur.appliques();
        assert_eq!(appliques.len(), 1, "un commit, une transaction");
        assert!(
            appliques[0].message.starts_with("netconf commit"),
            "{}",
            appliques[0].message
        );
        let r = banc
            .rpc(&a, &get_config("running", &filtre_top("<nom/>")))
            .await;
        assert_eq!(
            top_de(&r).texte_de("nom").as_deref(),
            Some("cand"),
            "{}",
            r.brut
        );
    }

    // exigence: RFC6241-8.3.4.1-MUST-1
    #[tokio::test]
    async fn commit_echec_equipement() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        banc.coeur.refuser_equipement("sim2");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        attend_ok(
            &banc
                .rpc(
                    &a,
                    &edit_device("candidate", "", &[("sim1", 9000), ("sim2", 9000)]),
                )
                .await,
        );
        let r = banc.rpc(&a, "<commit/>").await;
        attend_une_erreur(&r);
        // running et les équipements sont inchangés.
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(banc.coeur.mtu_equipement("sim1").as_deref(), Some("1500"));
        assert_eq!(banc.coeur.mtu_equipement("sim2").as_deref(), Some("1500"));
        assert!(banc.coeur.appliques().is_empty());
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[tokio::test]
    async fn commit_verrou_autre_session() {
        for ds in ["running", "candidate"] {
            let banc = Banc::nouveau();
            let a = banc.session(101, "alice");
            let b = banc.session(102, "bob");
            attend_ok(
                &banc
                    .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                    .await,
            );
            // B ne peut pas verrouiller un candidate modifié : on verrouille running ou on fait
            // verrouiller candidate par B avant la modification d'A.
            if ds == "candidate" {
                attend_ok(&banc.rpc(&a, "<discard-changes/>").await);
                attend_ok(&banc.rpc(&b, &lock("candidate")).await);
                // A écrit dans le cœur de test : candidate verrouillé par B, la modification est refusée,
                // donc on prépare l'état par la modification du cœur avant le verrou.
                banc.coeur.poser_running("/ex:top/niveau", "6");
            } else {
                attend_ok(&banc.rpc(&b, &lock("running")).await);
            }
            let r = banc.rpc(&a, "<commit/>").await;
            attend_erreur(&r, &["in-use", "lock-denied"]);
            assert_eq!(
                banc.coeur.nombre_appels("appliquer_plan"),
                0,
                "verrou sur {ds}"
            );
        }
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn discard_changes() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        assert_eq!(
            banc.coeur.valeur_candidate("/ex:top/nom").as_deref(),
            Some("cand")
        );
        attend_ok(&banc.rpc(&a, "<discard-changes/>").await);
        assert_eq!(
            banc.coeur.valeur_candidate("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let r = banc
            .rpc(&a, &get_config("candidate", &filtre_top("<nom/>")))
            .await;
        assert_eq!(
            top_de(&r).texte_de("nom").as_deref(),
            Some("coeur"),
            "{}",
            r.brut
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
    }

    // exigence: NSO-NB-NCCAPA-05
    #[tokio::test]
    async fn validate_candidate() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // candidate valide : <ok/>.
        attend_ok(
            &banc
                .rpc(&a, "<validate><source><candidate/></source></validate>")
                .await,
        );
        // candidate qui viole le `must` : rpc-error.
        attend_ok(&banc.rpc(&a, &edit_top("candidate", "", "<b>0</b>")).await);
        let r = banc
            .rpc(&a, "<validate><source><candidate/></source></validate>")
            .await;
        attend_une_erreur(&r);
        assert_eq!(r.app_tag().as_deref(), Some("b-trop-petit"), "{}", r.brut);
        // Corrigé, il redevient valide.
        attend_ok(&banc.rpc(&a, &edit_top("candidate", "", "<b>3</b>")).await);
        attend_ok(
            &banc
                .rpc(&a, "<validate><source><candidate/></source></validate>")
                .await,
        );
        // Rien n'a été écrit dans running.
        assert_eq!(banc.coeur.valeur_running("/ex:top/b").as_deref(), Some("2"));
        assert!(banc.coeur.appliques().is_empty());
    }

    // ================================================================== Y : commit confirmé

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn commit_confirme_retour_apres_delai() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>essai</nom>"))
                .await,
        );
        attend_ok(
            &banc
                .rpc(&a, &edit_device("candidate", "", &[("sim1", 9000)]))
                .await,
        );
        let r = banc
            .rpc(
                &a,
                "<commit><confirmed/><confirm-timeout>2</confirm-timeout></commit>",
            )
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert_eq!(banc.coeur.mtu_equipement("sim1").as_deref(), Some("9000"));
        let appliques = banc.coeur.appliques();
        assert_eq!(
            appliques[0].confirme.as_ref().map(|c| c.delai),
            Some(Duration::from_secs(2))
        );
        // Une seconde après : pas trop tôt (échéance à 2 s).
        banc.coeur.avancer(1);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert!(banc.coeur.confirmation_en_attente());
        // Trois secondes en tout : l'échéance est passée, tout revient à l'état d'avant.
        banc.coeur.avancer(2);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(banc.coeur.mtu_equipement("sim1").as_deref(), Some("1500"));
        assert!(!banc.coeur.confirmation_en_attente());
        assert_eq!(banc.coeur.retours(), 1);
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirme_sans_persist_meme_session() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        attend_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>",
            )
            .await,
        );
        // Une autre session ne confirme pas.
        let r = rpc_ssh(&mut b, "<commit/>").await;
        attend_une_erreur(&r);
        assert!(ssh.banc.coeur.confirmation_en_attente());
        // La même session confirme.
        attend_ok(&rpc_ssh(&mut a, "<commit/>").await);
        assert!(!ssh.banc.coeur.confirmation_en_attente());
        // Le délai passe : rien n'est annulé.
        ssh.banc.coeur.avancer(1000);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        assert_eq!(ssh.banc.coeur.retours(), 0);
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirme_persist_id() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        attend_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>60</confirm-timeout><persist>abc</persist></commit>",
            )
            .await,
        );
        // Un mauvais persist-id est refusé et le commit reste en attente.
        let r = rpc_ssh(&mut b, "<commit><persist-id>zzz</persist-id></commit>").await;
        attend_erreur(&r, &["invalid-value"]);
        assert!(ssh.banc.coeur.confirmation_en_attente());
        // Sans persist-id : refusé aussi (le commit a un persist).
        let r = rpc_ssh(&mut b, "<commit/>").await;
        attend_une_erreur(&r);
        assert!(ssh.banc.coeur.confirmation_en_attente());
        // Le bon persist-id, depuis une autre session : confirmé.
        attend_ok(&rpc_ssh(&mut b, "<commit><persist-id>abc</persist-id></commit>").await);
        assert!(!ssh.banc.coeur.confirmation_en_attente());
        ssh.banc.coeur.avancer(1000);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.4.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirme_session_fermee() {
        let ssh = BancSsh::demarrer().await;
        // Sans persist : la fermeture de la session restaure la config.
        let mut a = ssh.connecter("alice").await;
        attend_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
            )
            .await,
        );
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        let r = a.close_session().await;
        assert!(r.is_ok(), "{r:?}");
        let coeur = Arc::clone(&ssh.banc.coeur);
        assert!(
            attendre(Duration::from_secs(5), || {
                coeur.valeur_running("/ex:top/nom").as_deref() == Some("coeur")
            })
            .await,
            "config restaurée à la fermeture de la session"
        );
        // Avec persist : rien n'est restauré tant que le délai court.
        let mut c = ssh.connecter("carole").await;
        attend_ok(&rpc_ssh(&mut c, &edit_top("candidate", "", "<nom>durable</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut c,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>p1</persist></commit>",
            )
            .await,
        );
        let r = c.close_session().await;
        assert!(r.is_ok(), "{r:?}");
        let coeur = Arc::clone(&ssh.banc.coeur);
        assert!(
            attendre(Duration::from_secs(5), || coeur
                .nombre_appels("session_terminee")
                >= 2)
            .await,
            "la fin de session est signalée au cœur"
        );
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("durable")
        );
        assert!(ssh.banc.coeur.confirmation_en_attente());
        // Le délai échu, le retour arrière a lieu.
        ssh.banc.coeur.avancer(601);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.4.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn commit_confirme_redemarrage() {
        // Sans persist : l'arrêt du serveur ferme les sessions, le commit non confirmé est annulé.
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        attend_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
            )
            .await,
        );
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        let coeur = Arc::clone(&ssh.banc.coeur);
        let dossier = ssh.dossier.clone();
        ssh.serveur.arreter().await;
        assert!(
            attendre(Duration::from_secs(5), || {
                coeur.valeur_running("/ex:top/nom").as_deref() == Some("coeur")
            })
            .await,
            "arrêt du serveur : config restaurée"
        );
        let _ = std::fs::remove_dir_all(&dossier);

        // Avec persist : le commit survit à l'arrêt du serveur et le redémarrage (reprise du stockage
        // par le cœur) le restaure.
        let ssh = BancSsh::demarrer().await;
        let mut c = ssh.connecter("carole").await;
        attend_ok(&rpc_ssh(&mut c, &edit_top("candidate", "", "<nom>durable</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut c,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>r1</persist></commit>",
            )
            .await,
        );
        let coeur = Arc::clone(&ssh.banc.coeur);
        let dossier = ssh.dossier.clone();
        ssh.serveur.arreter().await;
        assert!(
            coeur.confirmation_en_attente(),
            "le persist survit à l'arrêt"
        );
        assert_eq!(
            coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("durable")
        );
        coeur.redemarrer();
        assert_eq!(
            coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        let _ = std::fs::remove_dir_all(&dossier);
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_commit_sans_persist_id() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        attend_ok(&rpc_ssh(&mut a, &edit_top("candidate", "", "<nom>essai</nom>")).await);
        attend_ok(
            &rpc_ssh(
                &mut a,
                "<commit><confirmed/><confirm-timeout>600</confirm-timeout></commit>",
            )
            .await,
        );
        // Une autre session ne peut pas annuler.
        let r = rpc_ssh(&mut b, "<cancel-commit/>").await;
        attend_une_erreur(&r);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        // La même session annule : restauration.
        attend_ok(&rpc_ssh(&mut a, "<cancel-commit/>").await);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(!ssh.banc.coeur.confirmation_en_attente());
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[tokio::test]
    async fn cancel_commit_persist_id_faux() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>essai</nom>"))
                .await,
        );
        attend_ok(
            &banc
                .rpc(
                    &a,
                    "<commit><confirmed/><confirm-timeout>600</confirm-timeout><persist>abc</persist></commit>",
                )
                .await,
        );
        let r = banc
            .rpc(
                &b,
                "<cancel-commit><persist-id>zzz</persist-id></cancel-commit>",
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        assert!(banc.coeur.confirmation_en_attente());
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("essai")
        );
        // Le bon persist-id, depuis une autre session : annulé.
        attend_ok(
            &banc
                .rpc(
                    &b,
                    "<cancel-commit><persist-id>abc</persist-id></cancel-commit>",
                )
                .await,
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn commit_confirme_delai_par_defaut_600_s() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>essai</nom>"))
                .await,
        );
        attend_ok(&banc.rpc(&a, "<commit><confirmed/></commit>").await);
        // La valeur lue dans l'état du commit en attente, sans attendre.
        let etat = banc
            .coeur
            .etat_confirmation()
            .await
            .unwrap_or_else(|e| panic!("état de confirmation : {e:?}"))
            .unwrap_or_else(|| panic!("un commit confirmé est en attente"));
        assert_eq!(etat.secondes_restantes, 600);
        assert_eq!(etat.persist, None);
        assert_eq!(etat.utilisateur, "alice");
        let appliques = banc.coeur.appliques();
        assert_eq!(
            appliques[0].confirme,
            Some(ConfirmeNord {
                delai: Duration::from_secs(600),
                persist: None
            })
        );
        // Un confirm-timeout explicite est transmis tel quel.
        banc.coeur.avancer(1000);
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>autre</nom>"))
                .await,
        );
        attend_ok(
            &banc
                .rpc(
                    &a,
                    "<commit><confirmed/><confirm-timeout>45</confirm-timeout></commit>",
                )
                .await,
        );
        let etat = banc
            .coeur
            .etat_confirmation()
            .await
            .unwrap_or_else(|e| panic!("état de confirmation : {e:?}"))
            .unwrap_or_else(|| panic!("un commit confirmé est en attente"));
        assert_eq!(etat.secondes_restantes, 45);
    }

    // ================================================================== V : with-defaults (RFC 6243)

    // exigence: RFC6243-4.1-MUST-1, RFC6243-4.1-MUST-2, RFC6243-4.3-MUST-1, RFC6243-4.3-MUST-2, RFC6243-5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn defaults_capacite_dans_le_hello() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        // Le hello du serveur : l'URI de capacité exacte, avec le paramètre `basic-mode`.
        let capacites = a.capacites_serveur().to_vec();
        assert!(
            capacites.iter().any(|c| c == URI_WITH_DEFAULTS),
            "capacité with-defaults dans le hello : {capacites:?}"
        );
        assert!(
            URI_WITH_DEFAULTS.contains("basic-mode=explicit"),
            "un seul mode de base annoncé"
        );
        // Les capacités du contrat sont toutes annoncées, dans le hello aussi.
        for attendue in capacites_annoncees("x")
            .iter()
            .filter(|c| !c.contains("content-id="))
        {
            assert!(
                capacites.iter().any(|c| c == attendue),
                "{attendue} absente du hello"
            );
        }
        // Le module `ietf-netconf-with-defaults` est annoncé (liste des schémas) et implémenté (servi).
        let r = rpc_ssh(&mut a, &get_monitoring("<schemas/>")).await;
        let schemas = schemas_annonces(&r);
        assert!(
            schemas
                .iter()
                .any(|(id, _)| id == "ietf-netconf-with-defaults"),
            "module with-defaults dans les schémas : {schemas:?}"
        );
        let r = rpc_ssh(
            &mut a,
            &format!(
                "<get-schema xmlns=\"{NS_MONITORING}\"><identifier>ietf-netconf-with-defaults</identifier><format>yang</format></get-schema>"
            ),
        )
        .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        assert!(
            donnees_de(&r).texte.contains("ietf-netconf-with-defaults"),
            "{}",
            r.brut
        );
        ssh.arreter().await;
    }

    /// Les paires (identifiant, version) du `get` de `/netconf-state/schemas`.
    fn schemas_annonces(r: &Rep) -> Vec<(String, String)> {
        donnees_de(r)
            .descendants("schema")
            .iter()
            .filter_map(|s| {
                Some((
                    s.texte_de("identifier")?,
                    s.texte_de("version").unwrap_or_default(),
                ))
            })
            .collect()
    }

    // exigence: RFC6243-2-MUST-1, RFC6243-4.5.1-MUST-3
    #[tokio::test]
    async fn defaults_sans_parametre_mode_de_base() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = filtre_top("<nom/><niveau/>");
        // Mode de base explicit : `niveau` jamais écrit n'est pas rapporté.
        let r = banc.rpc(&a, &get_config("running", &filtre)).await;
        assert!(top_de(&r).enfant("niveau").is_none(), "{}", r.brut);
        // Même réponse avec `explicit` demandé : c'est le mode de base.
        let explicite = format!(
            "<get-config><source><running/></source>{filtre}{}</get-config>",
            with_defaults("explicit")
        );
        let r2 = banc.rpc(&a, &explicite).await;
        assert!(r2.erreurs().is_empty(), "{}", r2.brut);
        assert!(top_de(&r2).enfant("niveau").is_none(), "{}", r2.brut);
        assert_eq!(top_de(&r2).texte_de("nom").as_deref(), Some("coeur"));
        // Écrit par le client à son défaut, il est rapporté sans paramètre.
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc.rpc(&a, &get_config("running", &filtre)).await;
        assert_eq!(
            top_de(&r).texte_de("niveau").as_deref(),
            Some("5"),
            "{}",
            r.brut
        );
    }

    fn get_config_defauts(mode: &str, filtre: &str) -> String {
        format!(
            "<get-config><source><running/></source>{filtre}{}</get-config>",
            with_defaults(mode)
        )
    }

    // exigence: RFC6243-3-MUST-1, RFC6243-3.1-MUST-1, RFC6243-4.5.1-MUST-1
    #[tokio::test]
    async fn defaults_report_all() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &get_config_defauts("report-all", &filtre_top("<nom/><niveau/>")),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert_eq!(
            top.texte_de("niveau").as_deref(),
            Some("5"),
            "tous les nœuds : {}",
            r.brut
        );
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"));
        assert!(
            donnees_de(&r)
                .descendants("niveau")
                .iter()
                .all(|n| n.attribut(NS_WD, "default").is_none()),
            "pas de marque en report-all : {}",
            r.brut
        );
        // Le paramètre est accepté pour chaque mode pris en charge.
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            let r = banc
                .rpc(&a, &get_config_defauts(mode, &filtre_top("<nom/>")))
                .await;
            assert!(r.erreurs().is_empty(), "mode {mode} : {}", r.brut);
        }
    }

    // exigence: RFC6243-3.2-MUST-1, RFC6243-3.2-MUST-2
    #[tokio::test]
    async fn defaults_trim() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Un nœud écrit par le client à son défaut n'est pas rapporté en trim.
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc
            .rpc(
                &a,
                &get_config_defauts("trim", &filtre_top("<nom/><niveau/>")),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert!(
            top.enfant("niveau").is_none(),
            "aucun nœud égal à son défaut : {}",
            r.brut
        );
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"));
        // Une valeur différente du défaut est rapportée.
        banc.coeur.poser_running("/ex:top/niveau", "8");
        let r = banc
            .rpc(&a, &get_config_defauts("trim", &filtre_top("<niveau/>")))
            .await;
        assert_eq!(
            top_de(&r).texte_de("niveau").as_deref(),
            Some("8"),
            "{}",
            r.brut
        );
        // Donnée d'état égale à son défaut : absente en trim, présente en explicit.
        let r = banc
            .rpc(
                &a,
                &format!(
                    "<get>{}{}</get>",
                    filtre_top("<etat/>"),
                    with_defaults("trim")
                ),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let etat = top_de(&r).enfant("etat");
        assert!(
            etat.is_some_and(|e| e.enfant("mode").is_none()),
            "état au défaut retiré : {}",
            r.brut
        );
        assert_eq!(
            etat.and_then(|e| e.texte_de("compteur")).as_deref(),
            Some("42"),
            "{}",
            r.brut
        );
    }

    // exigence: RFC6243-2.3-MUST-1, RFC6243-2.3.1-MUST-1, RFC6243-2.3.1-MUST-2, RFC6243-2.3.2-MUST-1, RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-3.3-MUST-3
    #[tokio::test]
    async fn defaults_explicit() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = filtre_top("<niveau/>");
        // Mis par le serveur (jamais écrit) : pas rapporté.
        let r = banc.rpc(&a, &get_config_defauts("explicit", &filtre)).await;
        assert!(top_de(&r).enfant("niveau").is_none(), "{}", r.brut);
        // Écrit par le client à son défaut : rapporté.
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc.rpc(&a, &get_config_defauts("explicit", &filtre)).await;
        assert_eq!(
            top_de(&r).texte_de("niveau").as_deref(),
            Some("5"),
            "{}",
            r.brut
        );
        // Donnée d'état à son défaut : rapportée.
        let r = banc
            .rpc(
                &a,
                &format!(
                    "<get>{}{}</get>",
                    filtre_top("<etat/>"),
                    with_defaults("explicit")
                ),
            )
            .await;
        let etat = top_de(&r)
            .enfant("etat")
            .unwrap_or_else(|| panic!("état attendu : {}", r.brut));
        assert_eq!(etat.texte_de("mode").as_deref(), Some("auto"), "{}", r.brut);
    }

    // exigence: RFC6243-3.4-MUST-1, RFC6243-3.4-MUST-2, RFC6243-4.1-MUST-3
    #[tokio::test]
    async fn defaults_report_all_tagged() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = filtre_top("<niveau/>");
        // Mis par le serveur à son défaut : porte default="true" dans l'espace de noms du module.
        let r = banc
            .rpc(&a, &get_config_defauts("report-all-tagged", &filtre))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let niveau = top_de(&r)
            .enfant("niveau")
            .unwrap_or_else(|| panic!("niveau attendu : {}", r.brut));
        assert_eq!(niveau.texte_net(), "5", "{}", r.brut);
        let marque = niveau.attribut(NS_WD, "default");
        assert!(
            matches!(marque, Some("true" | "1")),
            "default=\"true\" attendu ({marque:?}) : {}",
            r.brut
        );
        // Écrit par le client : pas de marque.
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc
            .rpc(&a, &get_config_defauts("report-all-tagged", &filtre))
            .await;
        let niveau = top_de(&r)
            .enfant("niveau")
            .unwrap_or_else(|| panic!("niveau attendu : {}", r.brut));
        assert_eq!(niveau.attribut(NS_WD, "default"), None, "{}", r.brut);
        // L'attribut est accepté en entrée.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
    }

    // exigence: RFC6243-4.5.1-MUST-2
    #[tokio::test]
    async fn defaults_valeur_non_prise_en_charge() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        for valeur in ["bogus", "Trim", "report_all", ""] {
            let r = banc
                .rpc(&a, &get_config_defauts(valeur, &filtre_top("<nom/>")))
                .await;
            attend_erreur(&r, &["invalid-value"]);
            let r = banc
                .rpc(
                    &a,
                    &format!(
                        "<get>{}{}</get>",
                        filtre_top("<nom/>"),
                        with_defaults(valeur)
                    ),
                )
                .await;
            attend_erreur(&r, &["invalid-value"]);
        }
        let r = banc
            .rpc(&a, &get_config_defauts("bogus", &filtre_top("<nom/>")))
            .await;
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-1
    #[tokio::test]
    async fn defaults_explicit_create_ecrit_par_le_client() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"create\">5</niveau>"),
            )
            .await;
        attend_erreur(&r, &["data-exists"]);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-2
    #[tokio::test]
    async fn defaults_explicit_create_mis_par_le_serveur() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // `niveau` n'a jamais été écrit : il n'existe que par le défaut du serveur.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"create\">5</niveau>"),
            )
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
            Some("5")
        );
    }

    // exigence: RFC6243-2.3.3-MUST-3
    #[tokio::test]
    async fn defaults_explicit_delete_ecrit_par_le_client() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"delete\"/>"),
            )
            .await;
        attend_ok(&r);
        assert!(banc.coeur.valeur_running("/ex:top/niveau").is_none());
    }

    // exigence: RFC6243-2.3.3-MUST-4
    #[tokio::test]
    async fn defaults_explicit_delete_mis_par_le_serveur() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau nc:operation=\"delete\"/>"),
            )
            .await;
        attend_erreur(&r, &["data-missing"]);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6243-2.3.3-MUST-5, RFC6243-4.5.1-MUST-6, RFC6243-4.5.2-MUST-4
    #[tokio::test]
    async fn defaults_attribut_default_true() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        banc.coeur.poser_running("/ex:top/niveau", "8");
        // `report-all-tagged` est annoncé : l'attribut est accepté ; le nœud revient à son défaut.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        attend_ok(&r);
        let r = banc
            .rpc(
                &a,
                &get_config_defauts("report-all", &filtre_top("<niveau/>")),
            )
            .await;
        assert_eq!(
            top_de(&r).texte_de("niveau").as_deref(),
            Some("5"),
            "{}",
            r.brut
        );
        assert_ne!(
            banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
            Some("8")
        );
    }

    // exigence: RFC6243-2.3.3-MUST-6, RFC6243-2.3.3-MUST-7, RFC6243-2.3.3-MUST-8, RFC6243-4.5.1-MUST-7, RFC6243-4.5.1-MUST-8, RFC6243-4.5.1-MUST-9, RFC6243-4.5.2-MUST-5, RFC6243-4.5.2-MUST-6, RFC6243-4.5.2-MUST-7
    #[tokio::test]
    async fn defaults_attribut_default_valeur_egale_ou_non() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Valeur égale au défaut : accepté.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">5</niveau>"),
            )
            .await;
        attend_ok(&r);
        // Valeur différente du défaut (7 au lieu de 5) : invalid-value.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"true\">7</niveau>"),
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        // `default` avec delete : invalid-value.
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<niveau nc:operation=\"delete\" wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-8, RFC6243-4.5.2-MUST-9, RFC6243-4.5.2-MUST-10
    #[tokio::test]
    async fn defaults_attribut_default_operation_effective() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // L'opération effective doit être create, merge ou replace : `remove` et `none` sont refusés.
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<niveau nc:operation=\"remove\" wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "<default-operation>none</default-operation>",
                    "<niveau wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        attend_erreur(&r, &["invalid-value"]);
        // Les trois opérations permises passent.
        for operation in ["merge", "replace", "create"] {
            let banc = Banc::nouveau();
            let a = banc.session(101, "alice");
            let r = banc
                .rpc(
                    &a,
                    &edit_top(
                        "running",
                        "",
                        &format!(
                            "<niveau nc:operation=\"{operation}\" wd:default=\"true\">5</niveau>"
                        ),
                    ),
                )
                .await;
            attend_ok(&r);
        }
        // Un `create` avec `default` reste un `create` : le nœud déjà présent est une erreur.
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let r = banc
            .rpc(
                &a,
                &edit_top(
                    "running",
                    "",
                    "<niveau nc:operation=\"create\" wd:default=\"true\">5</niveau>",
                ),
            )
            .await;
        attend_erreur(&r, &["data-exists"]);
        assert!(!r.est_ok(), "pas de <ok/> avec une erreur : {}", r.brut);
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6243-4.5.2-MUST-1, RFC6243-4.5.2-MUST-2, RFC6243-4.5.2-MUST-3
    #[tokio::test]
    async fn defaults_create_existant_et_ecriture_du_defaut() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // `create` d'un nœud existant : erreur.
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<nom nc:operation=\"create\">x</nom>"),
            )
            .await;
        attend_erreur(&r, &["data-exists"]);
        // Écrire la valeur par défaut d'un nœud est accepté ; en mode de base explicit elle est gardée.
        let r = banc
            .rpc(&a, &edit_top("running", "", "<niveau>5</niveau>"))
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
            Some("5")
        );
        let r = banc
            .rpc(
                &a,
                &get_config_defauts("explicit", &filtre_top("<niveau/>")),
            )
            .await;
        assert_eq!(
            top_de(&r).texte_de("niveau").as_deref(),
            Some("5"),
            "{}",
            r.brut
        );
    }

    // exigence: RFC6243-6-MUST-1
    #[tokio::test]
    async fn defaults_attribut_true_et_un() {
        for lexical in ["true", "1"] {
            let banc = Banc::nouveau();
            let a = banc.session(101, "alice");
            banc.coeur.poser_running("/ex:top/niveau", "8");
            let r = banc
                .rpc(
                    &a,
                    &edit_top(
                        "running",
                        "",
                        &format!("<niveau wd:default=\"{lexical}\">5</niveau>"),
                    ),
                )
                .await;
            attend_ok(&r);
            assert_ne!(
                banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
                Some("8"),
                "default=\"{lexical}\" remet le défaut"
            );
        }
        // Une valeur qui n'est pas un booléen XML est refusée.
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(
                &a,
                &edit_top("running", "", "<niveau wd:default=\"peut-etre\">5</niveau>"),
            )
            .await;
        attend_une_erreur(&r);
    }

    // exigence: RFC6243-4.5.1-MUST-4, RFC6243-4.5.1-MUST-5
    #[tokio::test]
    async fn defaults_copy_config_ignore_le_parametre() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // candidate porte un nœud écrit par le client à son défaut.
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<niveau>5</niveau>"))
                .await,
        );
        let r = banc
            .rpc(
                &a,
                &format!(
                    "<copy-config><target><running/></target><source><candidate/></source>{}</copy-config>",
                    with_defaults("trim")
                ),
            )
            .await;
        attend_ok(&r);
        // Le paramètre est ignoré : le mode de base (explicit) garde le nœud écrit à son défaut.
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
            Some("5"),
            "trim n'est pas appliqué à une copie"
        );
        // Une valeur non prise en charge est ignorée de même (le paramètre n'est pas lu).
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<niveau>6</niveau>"))
                .await,
        );
        let r = banc
            .rpc(
                &a,
                &format!(
                    "<copy-config><target><running/></target><source><candidate/></source>{}</copy-config>",
                    with_defaults("report-all")
                ),
            )
            .await;
        attend_ok(&r);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
            Some("6")
        );
    }

    // ================================================================== N : surveillance (RFC 6022)

    // exigence: RFC6022-2-MUST-1, NSO-NB-NCEXT-17
    #[tokio::test]
    async fn monitoring_get_schema() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let get_schema = |identifiant: &str, version: Option<&str>, format: Option<&str>| {
            let mut corps = format!("<identifier>{identifiant}</identifier>");
            if let Some(v) = version {
                corps.push_str(&format!("<version>{v}</version>"));
            }
            if let Some(f) = format {
                corps.push_str(&format!("<format>{f}</format>"));
            }
            format!("<get-schema xmlns=\"{NS_MONITORING}\">{corps}</get-schema>")
        };
        // Un module servi : le texte du module.
        let r = banc
            .rpc(&a, &get_schema("ex", Some("2025-01-10"), Some("yang")))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let data = donnees_de(&r);
        assert_eq!(data.espace, NS_MONITORING, "{}", r.brut);
        assert_eq!(data.texte, EX_YANG, "le texte du module : {}", r.brut);
        // Sans version ni format : la révision courante, format yang.
        let r = banc.rpc(&a, &get_schema("ex", None, None)).await;
        assert_eq!(donnees_de(&r).texte, EX_YANG, "{}", r.brut);
        // Un module IETF servi.
        let r = banc
            .rpc(
                &a,
                &get_schema("ietf-netconf-monitoring", None, Some("yang")),
            )
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        assert!(
            donnees_de(&r).texte.contains("ietf-netconf-monitoring"),
            "{}",
            r.brut
        );
        // Module inconnu, version inconnue, format non yang : invalid-value.
        for requete in [
            get_schema("module-inconnu", None, Some("yang")),
            get_schema("ex", Some("1999-01-01"), Some("yang")),
            get_schema("ex", None, Some("xsd")),
        ] {
            let r = banc.rpc(&a, &requete).await;
            attend_erreur(&r, &["invalid-value"]);
        }
        // Un module d'équipement (licence non validée) : refusé comme inconnu, son texte n'est jamais servi.
        let r = banc
            .rpc(&a, &get_schema("eq", Some("2025-01-10"), Some("yang")))
            .await;
        attend_erreur(&r, &["invalid-value"]);
        assert!(!r.brut.contains("container interfaces"), "{}", r.brut);
    }

    // exigence: RFC6022-2.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn monitoring_capacites() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let hello = a.capacites_serveur().to_vec();
        let r = rpc_ssh(&mut a, &get_monitoring("<capabilities/>")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let liste: Vec<String> = donnees_de(&r)
            .descendants("capability")
            .iter()
            .map(|c| c.texte_net())
            .collect();
        assert!(!liste.is_empty(), "{}", r.brut);
        // Toutes les capacités échangées à l'ouverture figurent dans la liste.
        for c in &hello {
            assert!(
                liste.iter().any(|l| l == c),
                "{c} absente de la liste : {liste:?}"
            );
        }
        assert!(
            liste
                .iter()
                .any(|l| l == "urn:ietf:params:netconf:capability:candidate:1.0"),
            "{liste:?}"
        );
        ssh.arreter().await;
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[tokio::test]
    async fn monitoring_schemas_par_version() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, &get_monitoring("<schemas/>")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let schemas = schemas_annonces(&r);
        // Chaque module du schéma du serveur est rapporté avec sa révision.
        for m in banc.coeur.schema_serveur().modules() {
            let version = m.revision.clone().unwrap_or_default();
            assert!(
                schemas.contains(&(m.nom.clone(), version.clone())),
                "{} {version} absent des schémas : {schemas:?}",
                m.nom
            );
        }
        // Les modules IETF servis par le serveur lui-même, avec leur révision.
        assert!(
            schemas.contains(&(
                "ietf-netconf-monitoring".to_owned(),
                "2010-10-04".to_owned()
            )),
            "{schemas:?}"
        );
        assert!(
            schemas.contains(&(
                "ietf-netconf-with-defaults".to_owned(),
                "2011-06-01".to_owned()
            )),
            "{schemas:?}"
        );
        // Aucune version n'est rapportée deux fois.
        let uniques: BTreeSet<&(String, String)> = schemas.iter().collect();
        assert_eq!(uniques.len(), schemas.len(), "{schemas:?}");
        // Chaque entrée dit son format et son espace de noms.
        for s in donnees_de(&r).descendants("schema") {
            assert_eq!(s.texte_de("format").as_deref(), Some("yang"), "{}", r.brut);
            assert!(s.enfant("namespace").is_some(), "{}", r.brut);
        }
    }

    // exigence: RFC6022-2.1.4-MUST-1
    #[tokio::test]
    async fn monitoring_sessions_actives() {
        let banc = Banc::nouveau();
        let a = banc.session_registre("alice");
        let b = banc.session_registre("bob");
        assert_ne!(a.id, b.id);
        let r = banc.rpc(&a, &get_monitoring("<sessions/>")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let sessions = donnees_de(&r).descendants("session");
        let ids: BTreeSet<String> = sessions
            .iter()
            .filter_map(|s| s.texte_de("session-id"))
            .collect();
        let attendus: BTreeSet<String> = [a.id, b.id].iter().map(u32::to_string).collect();
        assert_eq!(ids, attendus, "toutes les sessions actives : {}", r.brut);
        // La session courante est dans la liste, avec son utilisateur.
        let courante = sessions
            .iter()
            .find(|s| s.texte_de("session-id").as_deref() == Some(a.id.to_string().as_str()))
            .unwrap_or_else(|| panic!("session courante absente : {}", r.brut));
        assert_eq!(courante.texte_de("username").as_deref(), Some("alice"));
        // Une session fermée quitte la liste.
        banc.contexte.sessions.fermer(b.id);
        let r = banc.rpc(&a, &get_monitoring("<sessions/>")).await;
        let ids: BTreeSet<String> = donnees_de(&r)
            .descendants("session")
            .iter()
            .filter_map(|s| s.texte_de("session-id"))
            .collect();
        assert_eq!(ids, [a.id.to_string()].into_iter().collect(), "{}", r.brut);
    }
}
