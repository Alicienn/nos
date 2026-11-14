//! Tests de conformité verrouillés (WP422T) : RFC 6241 (NETCONF), par la porte NETCONF :
//! `OperationsNetconf` (opérations, filtres, verrous, `candidate`, commit confirmé) et le serveur SSH réel
//! (`demarrer_serveur_ssh` : `hello`, versions, session, identité).
//!
//! Banc en mémoire : `Coeur` de test (`running`, `candidate`, deux équipements, verrous, commit confirmé
//! avec horloge simulée, historique) et client SSH brut ou client de `nos-testkit`. Les scénarios
//! d'opérations (`verif_*`) sont partagés par les tests de plusieurs identifiants d'une même phrase.
//! Les MUST de NACM (J7) et ceux du client sont classés `exigence-na` ; `:startup` et `:url` ne sont pas
//! annoncés en J4.
//!
//! Test de panne (BRIEF-TEST-6) : `rfc6241_7_5_must_2` est répété avec une coupure brutale
//! (`verrou_coupure_brutale_jamais_d_etat_melange`) et avec deux écritures simultanées
//! (`verrou_ecritures_simultanees_jamais_d_etat_melange`).

// exigence-na: RFC6241-4.1-MUST-1 L'émetteur normalise message-id (règle de l'émetteur de rpc (client))
// exigence-na: RFC6241-4.3-MUST-2 reporté à WP710T (J7) : Pas d'information d'erreur sans droits
// exigence-na: RFC6241-8.1-MUST-7 Règles du client sur session-id (règle client)
// exigence-na: RFC6241-8.1-MUST-9 Règles du client sur session-id (règle client)
// exigence-na: RFC6241-8.3.1-MUST-1 Le client suppose candidate partagé (règle client ; vérifié : candidate est bien partagé)
// exigence-na: RFC6241-8.7.5.1-MUST-1 Valeurs startup en plus (:startup non annoncé)
// exigence-na: RFC6241-8.8.3-MUST-1 Argument scheme de :url (:url non annoncé)
// exigence-na: RFC6241-9-MUST-2 reporté à WP710T (J7) : Opérations globales limitées aux droits
// exigence-na: RFC6241-9-MUST-3 reporté à WP710T (J7) : Opérations globales limitées aux droits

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
    use nos_data::codec_json::{
        ArbreOperation, ContexteDecodageJson, OptionsDecodageJson, decoder_operation_json,
    };
    use nos_data::defauts::ModeDefauts;
    use nos_data::erreurs::{ErreurDonnees, ErreurValidation, GenreValidation, RapportValidation};
    use nos_data::fusion::{OperationParDefaut, Suppression, appliquer_edition};
    use nos_data::validation::{OptionsValidationComplete, Portee, valider_complet};
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::netconf_serveur::operations::{OperationsNetconf, analyser_rpc, reponse_erreur};
    use nos_north::netconf_serveur::session::{
        AlgorithmesSsh, CleHote, ConfigSsh, InfoSession, ServeurSsh, SousSysteme, TraitementRpc,
        demarrer_serveur_ssh,
    };
    use nos_north::restconf::donnees::{ReponseRestconf, RequeteRestconf};
    use nos_north::restconf::requete::MethodeHttp;
    use nos_north::restconf::{decouverte, donnees, operations};
    use nos_north::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ConfirmeNord, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, NumeroCommit};
    use nos_testkit::client_netconf::{
        ClientNetconf, ParametresConnexion, PolitiqueCleHote, Secret, SessionNetconf,
    };
    use nos_testkit::sim_netconf::VersionBase;
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan, calculer_plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
    use serde_json::Value;

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";
    const NS_EX: &str = "urn:nos:ex422";
    const NS_NCS: &str = "urn:nos:ncs422";
    const NS_EQ: &str = "urn:nos:eq422";

    const MOT_DE_PASSE: &str = "mdp-test-wp422t";

    const JSON: &str = "application/yang-data+json";

    // ------------------------------------------------------------------ modèles YANG d'exemple (écrits par le projet)

    /// Module du « serveur » : container, leaf à `default` et à plage, leaf-list et list `ordered-by user`,
    /// clé composée, `identityref`, `union`, `anyxml`, `must` avec `error-app-tag`, nœuds `config false`,
    /// RPC avec et sans entrée ou sortie.
    const EX_YANG: &str = r#"module ex {
  yang-version 1.1;
  namespace "urn:nos:ex422";
  prefix ex;
  revision 2025-01-10;
  identity base-mode;
  identity mode-a { base base-mode; }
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
    leaf regime { type identityref { base base-mode; } }
    leaf u {
      type union {
        type uint8;
        type string;
      }
    }
    anyxml blob;
    list item {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf desc { type string; }
    }
    list simple {
      key "id";
      leaf id { type string; }
      leaf valeur { type string; }
      leaf note { type string; }
    }
    choice mode {
      case a { leaf mode-a { type string; } }
      case b { leaf mode-b { type string; } }
    }
    list paire {
      key "k1 k2";
      leaf k1 { type string; }
      leaf k2 { type string; }
      leaf val { type string; }
    }
    list ordre {
      key "id";
      ordered-by user;
      leaf id { type string; }
      leaf val { type string; }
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
  container autre {
    leaf x { type string; }
  }
  rpc redemarrer;
  rpc calculer {
    input { leaf valeur { type uint8; mandatory true; } }
    output { leaf resultat { type uint16; mandatory true; } }
  }
  rpc ping {
    output { leaf pong { type string; } }
  }
  rpc echouer;
}
"#;

    /// Deuxième module : `augment` (préfixe de module au changement de module) et identité d'un autre
    /// module (RFC 7951 §6.8).
    const EX_AUG_YANG: &str = r#"module ex-aug {
  yang-version 1.1;
  namespace "urn:nos:ex422-aug";
  prefix exa;
  import ex { prefix ex; }
  revision 2025-01-10;
  identity mode-b { base ex:base-mode; }
  augment "/ex:top" {
    leaf bonus { type string; }
  }
}
"#;

    /// Module de déviation (RFC 8525 §4, RFC 7895 §2.2) : il ne désigne pas le module dévié lui-même.
    const EX_DEV_YANG: &str = r#"module ex-dev {
  yang-version 1.1;
  namespace "urn:nos:ex422-dev";
  prefix exd;
  import ex { prefix ex; }
  revision 2025-02-01;
  deviation "/ex:top/ex:a" {
    deviate add { units "ms"; }
  }
}
"#;

    /// Mini-modèle `ncs` : les équipements sont montés sous `devices/device/config`.
    const NCS_YANG: &str = r#"module ncs {
  yang-version 1.1;
  namespace "urn:nos:ncs422";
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
  namespace "urn:nos:eq422";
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

    fn compiler_serveur(supplement: Option<&str>) -> Arc<ContexteYang> {
        let mut c = ConstructeurContexte::nouveau()
            .ajouter_module_texte(EX_YANG, FormatSource::Yang)
            .and_then(|c| c.ajouter_module_texte(EX_AUG_YANG, FormatSource::Yang))
            .and_then(|c| c.ajouter_module_texte(EX_DEV_YANG, FormatSource::Yang))
            .and_then(|c| c.ajouter_module_texte(NCS_YANG, FormatSource::Yang))
            .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}"));
        if let Some(texte) = supplement {
            c = c
                .ajouter_module_texte(texte, FormatSource::Yang)
                .unwrap_or_else(|e| panic!("module supplémentaire : {e:?}"));
            if texte.contains("feature extra-fn") {
                c = c.activer_fonctionnalites("ex-extra", &["extra-fn"]);
            }
        }
        Arc::new(
            c.compiler()
                .unwrap_or_else(|e| panic!("schéma du serveur : {e:?}")),
        )
    }

    fn schemas() -> &'static Schemas {
        static SCHEMAS: OnceLock<Schemas> = OnceLock::new();
        SCHEMAS.get_or_init(|| {
            let equipement = ConstructeurContexte::nouveau()
                .ajouter_module_texte(EQ_YANG, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de l'équipement : {e:?}"));
            Schemas {
                serveur: compiler_serveur(None),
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
        poser(a, "/ex:top/paire[k1='a'][k2='b']/val", "ab");
        poser(a, "/ex:top/paire[k1='b'][k2='a']/val", "ba");
        poser(a, "/ex:top/ordre[id='x']/val", "vx");
        poser(a, "/ex:top/ordre[id='y']/val", "vy");
        poser(a, "/ex:top/simple[id='a']/valeur", "va");
        poser(a, "/ex:top/simple[id='a']/note", "na");
        poser(a, "/ex:top/simple[id='b']/valeur", "vb");
        poser(a, "/ex:top/simple[id='a,b']/valeur", "virgule");
        poser(a, "/ex:top/simple[id='a/b']/valeur", "barre");
        poser(a, "/ex:top/simple[id='x%41']/valeur", "pct");
        poser(a, "/ex:top/ex-aug:bonus", "valeur-bonus");
        creer_noeud(a, "/ex:top/tags[.='a/b']");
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

    impl std::fmt::Debug for Applique {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Applique")
                .field("message", &self.message)
                .field("equipements", &self.equipements)
                .field("charge", &self.charge.len())
                .field("confirme", &self.confirme)
                .field("empreinte", &self.empreinte)
                .field("transaction", &self.transaction)
                .finish()
        }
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
        historique: Vec<ResumeCommit>,
    }

    /// Un commit de plus dans l'historique (numéro = version de `running`).
    fn noter_commit(etat: &mut EtatCoeur, auteur: &str, message: &str) {
        let numero = etat.version_running;
        etat.historique.push(ResumeCommit {
            numero: NumeroCommit(numero),
            auteur: auteur.to_owned(),
            horodatage: Horodatage(1_800_000_000_000 + numero * 3_600_000),
            message: message.to_owned(),
            equipements: Vec::new(),
        });
    }

    struct CoeurTest {
        schema_serveur: Mutex<Arc<ContexteYang>>,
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
            noter_commit(etat, "systeme", "retour arrière");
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
            let coeur = CoeurTest {
                schema_serveur: Mutex::new(Arc::clone(&s.serveur)),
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
                    historique: Vec::new(),
                }),
            };
            noter_commit(
                &mut coeur.verrouiller(),
                "systeme",
                "configuration initiale",
            );
            coeur
        }

        fn verrouiller(&self) -> MutexGuard<'_, EtatCoeur> {
            self.etat.lock().unwrap_or_else(|e| e.into_inner())
        }

        // ---- ce que les tests inspectent ou provoquent, hors du trait

        fn valeur_running(&self, chemin: &str) -> Option<String> {
            texte_de(&self.verrouiller().running.serveur, chemin)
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
            noter_commit(&mut etat, "autre", "écriture directe");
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
            noter_commit(&mut etat, &identite.nom, &options.message);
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
            Arc::clone(
                &self
                    .schema_serveur
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()),
            )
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
            entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            let operation = entree.operation.to_string();
            self.verrouiller()
                .appels
                .push(format!("operation {operation}"));
            let sortie = |json: &str| {
                decoder_operation_json(
                    &entree.schema,
                    json.as_bytes(),
                    &ContexteDecodageJson::SortieOperation(entree.operation.clone()),
                    &OptionsDecodageJson::default(),
                )
                .map(Some)
                .map_err(|e| ErreurNord::Donnees(Box::new(e)))
            };
            let r = match operation.as_str() {
                "/ex:redemarrer" => Ok(None),
                "/ex:calculer" => sortie(r#"{"ex:output":{"resultat":42}}"#),
                "/ex:ping" => sortie(r#"{"ex:output":{"pong":"pong"}}"#),
                "/ex:echouer" => Err(protocole(
                    TypeErreur::Application,
                    EtiquetteErreur::OperationFailed,
                    "panne simulée",
                    Some("panne-test"),
                    Vec::new(),
                )),
                _ => Err(protocole(
                    TypeErreur::Application,
                    EtiquetteErreur::OperationNotSupported,
                    "opération inconnue",
                    None,
                    Vec::new(),
                )),
            };
            Box::pin(ready(r))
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
            let texte = match nom {
                "ex" => Some((EX_YANG, "2025-01-10")),
                "ex-aug" => Some((EX_AUG_YANG, "2025-01-10")),
                "ex-dev" => Some((EX_DEV_YANG, "2025-02-01")),
                "ncs" => Some((NCS_YANG, "2025-01-10")),
                _ => None,
            };
            let resultat = match texte {
                Some((t, rev)) if revision.is_none_or(|r| r == rev) => Ok(t.to_owned()),
                Some(_) => Err(inconnu()),
                None if nom.starts_with("ietf-") => Ok(format!(
                    "module {nom} {{ }}
"
                )),
                None => Err(inconnu()),
            };
            Box::pin(ready(resultat))
        }

        fn historique(
            &self,
            _identite: &Identite,
            limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            let h = self
                .verrouiller()
                .historique
                .iter()
                .rev()
                .take(limite)
                .cloned()
                .collect();
            Box::pin(ready(Ok(h)))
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
    #[derive(Clone, Default)]
    struct Noeud {
        nom: String,
        espace: String,
        attributs: Vec<(String, String, String)>,
        texte: String,
        enfants: Vec<Noeud>,
    }

    impl std::fmt::Debug for Noeud {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Noeud")
                .field("nom", &self.nom)
                .field("espace", &self.espace)
                .field("attributs", &self.attributs)
                .field("texte", &self.texte)
                .field("enfants", &self.enfants)
                .finish()
        }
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

    impl std::fmt::Debug for Banc {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Banc")
                .field("contexte", &self.contexte)
                .field("ops", &self.ops)
                .finish_non_exhaustive()
        }
    }

    static MESSAGES: AtomicU64 = AtomicU64::new(1);

    fn adresse_test() -> IpAddr {
        IpAddr::from([192, 0, 2, 7])
    }

    impl Banc {
        fn nouveau() -> Banc {
            Banc::avec_limites(LimitesPortes::default())
        }

        fn avec_limites(limites: LimitesPortes) -> Banc {
            let coeur = Arc::new(CoeurTest::nouveau());
            let contexte = Arc::new(ContextePortes::nouveau(
                Arc::clone(&coeur) as Arc<dyn Coeur>,
                Arc::new(AuthentificateurTest),
                limites,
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

    fn get_monitoring(sous_arbre: &str) -> String {
        format!(
            "<get><filter type=\"subtree\"><netconf-state xmlns=\"{NS_MONITORING}\">{sous_arbre}</netconf-state></filter></get>"
        )
    }

    // ------------------------------------------------------------------ le banc SSH

    struct BancSsh {
        banc: Banc,
        serveur: ServeurSsh,
        dossier: PathBuf,
    }

    impl std::fmt::Debug for BancSsh {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("BancSsh")
                .field("banc", &self.banc)
                .field("serveur", &self.serveur)
                .field("dossier", &self.dossier)
                .finish()
        }
    }

    static DOSSIERS: AtomicU64 = AtomicU64::new(0);

    fn ecrire_cle_hote() -> (PathBuf, PathBuf) {
        let dossier = std::env::temp_dir().join(format!(
            "nos-wp422t-{}-{}",
            std::process::id(),
            DOSSIERS.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dossier).unwrap_or_else(|e| panic!("dossier de clé : {e}"));
        let paire = Ed25519Keypair::from_seed(&[7_u8; 32]);
        let cle = PrivateKey::new(KeypairData::Ed25519(paire), "wp422t")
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
            BancSsh::demarrer_avec(LimitesPortes::default()).await
        }

        async fn demarrer_avec(limites: LimitesPortes) -> BancSsh {
            let banc = Banc::avec_limites(limites);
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

    // ------------------------------------------------------------------ client SSH brut

    struct Poignee;

    impl russh::client::Handler for Poignee {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _cle: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    const FIN_10: &[u8] = b"]]>]]>";

    /// Connexion SSH authentifiée par mot de passe ; `Err` si elle échoue.
    async fn ouvrir_ssh(
        port: u16,
        nom: &str,
        mot_de_passe: &str,
    ) -> Result<russh::client::Handle<Poignee>, String> {
        ouvrir_ssh_avec(port, nom, mot_de_passe, russh::Preferred::default()).await
    }

    /// Comme `ouvrir_ssh`, avec les algorithmes que le client propose.
    async fn ouvrir_ssh_avec(
        port: u16,
        nom: &str,
        mot_de_passe: &str,
        preferred: russh::Preferred,
    ) -> Result<russh::client::Handle<Poignee>, String> {
        let config = Arc::new(russh::client::Config {
            preferred,
            ..Default::default()
        });
        let mut handle = tokio::time::timeout(
            Duration::from_secs(15),
            russh::client::connect(config, ("127.0.0.1", port), Poignee),
        )
        .await
        .map_err(|_| "délai de connexion".to_owned())?
        .map_err(|e| format!("connexion : {e}"))?;
        match tokio::time::timeout(
            Duration::from_secs(15),
            handle.authenticate_password(nom, mot_de_passe),
        )
        .await
        {
            Err(_) => Err("délai d'authentification".to_owned()),
            Ok(Err(e)) => Err(format!("authentification : {e}")),
            Ok(Ok(r)) if r.success() => Ok(handle),
            Ok(Ok(_)) => Err("authentification refusée".to_owned()),
        }
    }

    /// Un canal SSH sur le sous-système `netconf` et tout ce qui y est reçu.
    struct Brut {
        _handle: russh::client::Handle<Poignee>,
        canal: russh::Channel<russh::client::Msg>,
        tout: Vec<u8>,
        fin: bool,
    }

    impl Brut {
        async fn netconf(port: u16, nom: &str, mot_de_passe: &str) -> Result<Brut, String> {
            let handle = ouvrir_ssh(port, nom, mot_de_passe).await?;
            let canal = handle
                .channel_open_session()
                .await
                .map_err(|e| format!("canal : {e}"))?;
            canal
                .request_subsystem(true, "netconf")
                .await
                .map_err(|e| format!("sous-système : {e}"))?;
            Ok(Brut {
                _handle: handle,
                canal,
                tout: Vec::new(),
                fin: false,
            })
        }

        /// Attend un message du canal (au plus `delai`) ; `false` après un délai sans rien.
        async fn pomper(&mut self, delai: Duration) -> bool {
            match tokio::time::timeout(delai, self.canal.wait()).await {
                Err(_) => false,
                Ok(None) => {
                    self.fin = true;
                    true
                }
                Ok(Some(message)) => {
                    match message {
                        russh::ChannelMsg::Data { data }
                        | russh::ChannelMsg::ExtendedData { data, .. } => {
                            self.tout.extend_from_slice(&data);
                        }
                        russh::ChannelMsg::Eof | russh::ChannelMsg::Close => self.fin = true,
                        _ => {}
                    }
                    true
                }
            }
        }

        async fn envoyer(&self, octets: &[u8]) -> bool {
            self.canal.data(octets).await.is_ok()
        }

        /// Attend que le flux reçu contienne `marque` ou que le canal finisse.
        async fn attendre_marque(&mut self, marque: &[u8], delai: Duration) -> bool {
            let limite = std::time::Instant::now() + delai;
            while !self.tout.windows(marque.len()).any(|f| f == marque) && !self.fin {
                let reste = limite.saturating_duration_since(std::time::Instant::now());
                if reste.is_zero() {
                    return false;
                }
                self.pomper(reste).await;
            }
            self.tout.windows(marque.len()).any(|f| f == marque)
        }

        /// Attend la fin du canal ; vrai si elle arrive avant `delai`.
        async fn attendre_fin(&mut self, delai: Duration) -> bool {
            let limite = std::time::Instant::now() + delai;
            while !self.fin {
                let reste = limite.saturating_duration_since(std::time::Instant::now());
                if reste.is_zero() {
                    return false;
                }
                self.pomper(reste).await;
            }
            true
        }

        fn recu(&self) -> String {
            String::from_utf8_lossy(&self.tout).into_owned()
        }
    }

    fn hello_client(capacites: &[&str]) -> String {
        let mut h = format!("<hello xmlns=\"{NS_BASE}\"><capabilities>");
        for c in capacites {
            h.push_str(&format!("<capability>{c}</capability>"));
        }
        h.push_str("</capabilities></hello>");
        h
    }

    fn rpc_brut(id: &str, contenu: &str) -> String {
        format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"{id}\">{contenu}</rpc>")
    }

    /// Message encadré par morceaux (RFC 6242 §4.2).
    fn cadrer_11(message: &str) -> Vec<u8> {
        let mut sortie = format!("\n#{}\n", message.len()).into_bytes();
        sortie.extend_from_slice(message.as_bytes());
        sortie.extend_from_slice(b"\n##\n");
        sortie
    }

    async fn attendre_marques(brut: &mut Brut, n: usize, delai: Duration) -> bool {
        let limite = std::time::Instant::now() + delai;
        loop {
            if brut.recu().matches("]]>]]>").count() >= n {
                return true;
            }
            let reste = limite.saturating_duration_since(std::time::Instant::now());
            if brut.fin || reste.is_zero() {
                return false;
            }
            brut.pomper(reste).await;
        }
    }

    /// Envoie un `<rpc>` en mode 1.0 et rend le texte de la réponse correspondante.
    async fn echanger_10(brut: &mut Brut, id: &str, contenu: &str) -> String {
        let avant = brut.recu().matches("]]>]]>").count();
        let mut message = rpc_brut(id, contenu).into_bytes();
        message.extend_from_slice(FIN_10);
        assert!(brut.envoyer(&message).await);
        assert!(
            attendre_marques(brut, avant + 1, Duration::from_secs(10)).await,
            "réponse à {id} : {}",
            brut.recu()
        );
        let recu = brut.recu();
        recu.split("]]>]]>")
            .nth(avant)
            .unwrap_or_default()
            .to_owned()
    }

    const BASE_10: &str = "urn:ietf:params:netconf:base:1.0";
    const BASE_11: &str = "urn:ietf:params:netconf:base:1.1";

    impl BancSsh {
        /// Canal brut sur le sous-système, hello du serveur lu, `hello` du client envoyé.
        async fn dialogue(&self, nom: &str, capacites: &[&str]) -> Brut {
            let mut brut = Brut::netconf(self.port(), nom, MOT_DE_PASSE)
                .await
                .unwrap_or_else(|e| panic!("connexion brute : {e}"));
            assert!(
                brut.attendre_marque(FIN_10, Duration::from_secs(10)).await,
                "hello du serveur : {}",
                brut.recu()
            );
            let mut hello = hello_client(capacites).into_bytes();
            hello.extend_from_slice(FIN_10);
            assert!(brut.envoyer(&hello).await);
            brut
        }
    }

    // ------------------------------------------------------------------ RESTCONF : requêtes et réponses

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

    fn put(uri: &str, corps: &str) -> RequeteRestconf {
        requete(MethodeHttp::Put, uri).avec_json(corps)
    }

    trait AvecJson {
        fn avec_json(self, corps: &str) -> Self;
    }

    trait AvecCorps {
        fn avec_corps(self, type_contenu: &str, corps: &[u8]) -> Self;
    }

    impl AvecJson for RequeteRestconf {
        fn avec_json(self, corps: &str) -> Self {
            self.avec_corps(JSON, corps.as_bytes())
        }
    }

    impl AvecCorps for RequeteRestconf {
        fn avec_corps(mut self, type_contenu: &str, corps: &[u8]) -> Self {
            self.en_tetes
                .push(("Content-Type".to_owned(), type_contenu.to_owned()));
            self.corps = corps.to_vec();
            self
        }
    }

    /// Répartit la requête comme le routeur de WP427 : opérations, découverte (YANG library et
    /// monitoring), sinon données.
    async fn envoyer_via(contexte: &ContextePortes, requete: RequeteRestconf) -> ReponseRestconf {
        let chemin = requete.uri.split('?').next().unwrap_or_default().to_owned();
        if chemin.starts_with("/restconf/operations") {
            operations::traiter(contexte, &requete).await
        } else if chemin == "/restconf/data"
            || (chemin.starts_with("/restconf/data/")
                && !chemin.contains("ietf-yang-library:")
                && !chemin.contains("ietf-restconf-monitoring:"))
        {
            donnees::traiter(contexte, &requete).await
        } else {
            decouverte::traiter(contexte, &requete).await
        }
    }

    impl Banc {
        async fn envoyer(&self, requete: RequeteRestconf) -> ReponseRestconf {
            envoyer_via(&self.contexte, requete).await
        }
    }

    fn texte(r: &ReponseRestconf) -> String {
        String::from_utf8_lossy(&r.corps).into_owned()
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

    // ------------------------------------------------------------------ inventaire des exigences

    /// Identifiants `MUST` du fichier d'exigences de la RFC.
    fn must_de_la_rfc(numero: &str) -> Vec<String> {
        let chemin = format!(
            "{}/../../connaissances/exigences/rfc/RFC{numero}.md",
            env!("CARGO_MANIFEST_DIR")
        );
        let contenu = std::fs::read_to_string(&chemin).unwrap_or_else(|e| panic!("{chemin} : {e}"));
        let prefixe = format!("RFC{numero}-");
        let mut ids: Vec<String> = contenu
            .lines()
            .filter_map(|l| l.strip_prefix("| "))
            .filter_map(|l| l.split(" |").next())
            .map(str::trim)
            .filter(|id| id.starts_with(&prefixe) && id.contains("-MUST-"))
            .map(str::to_owned)
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Identifiants cités dans le fichier de test par les commentaires de citation.
    fn citations_du_fichier(nom: &str) -> BTreeSet<String> {
        let chemin = format!("{}/tests/{nom}", env!("CARGO_MANIFEST_DIR"));
        let contenu = std::fs::read_to_string(&chemin).unwrap_or_else(|e| panic!("{chemin} : {e}"));
        let mut cites = BTreeSet::new();
        for ligne in contenu.lines() {
            let Some(reste) = ligne.trim_start().strip_prefix("//") else {
                continue;
            };
            let reste = reste.trim_start();
            let Some(liste) = reste
                .strip_prefix("exigence-na:")
                .or_else(|| reste.strip_prefix("exigence:"))
            else {
                continue;
            };
            for mot in liste.split([',', ';', ' ', '\t']) {
                if !mot.is_empty() {
                    cites.insert(mot.to_owned());
                }
            }
        }
        cites
    }

    /// Chaque `MUST` de la RFC est cité par un test ou classé `exigence-na`.
    fn exiger_inventaire(numero: &str) {
        let cites = citations_du_fichier(&format!("conformite_rfc{numero}.rs"));
        let manquants: Vec<String> = must_de_la_rfc(numero)
            .into_iter()
            .filter(|id| !cites.contains(id))
            .collect();
        assert!(manquants.is_empty(), "MUST non cités : {manquants:?}");
    }

    // ================================================================== RFC 6241 : scénarios communs

    async fn verif_cancel_commit_persist_id_faux() -> Rep {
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
        r
    }

    async fn verif_cancel_commit_sans_persist_id() -> Rep {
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
        r
    }

    async fn verif_commit_confirme_persist_id() -> Rep {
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
        r
    }

    async fn verif_commit_confirme_redemarrage() -> bool {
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
        coeur.valeur_running("/ex:top/nom").as_deref() == Some("coeur")
    }

    async fn verif_commit_confirme_retour_apres_delai() -> Rep {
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
        r
    }

    async fn verif_commit_confirme_sans_persist_meme_session() -> Rep {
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
        r
    }

    async fn verif_commit_confirme_session_fermee() -> bool {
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
        let resultat = ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref() == Some("coeur");
        ssh.arreter().await;
        resultat
    }

    async fn verif_commit_echec_equipement() -> Rep {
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
        r
    }

    async fn verif_commit_reussi() -> Rep {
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
        r
    }

    async fn verif_commit_verrou_autre_session() -> Rep {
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
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        attend_ok(
            &banc
                .rpc(&a, &edit_top("candidate", "", "<nom>cand</nom>"))
                .await,
        );
        attend_ok(&banc.rpc(&b, &lock("running")).await);
        banc.rpc(&a, "<commit/>").await
    }

    async fn verif_copy_config_meme_source_et_cible() -> bool {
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
        banc.coeur.nombre_appels("appliquer_plan") == 0
    }

    async fn verif_edit_config_namespace_inconnu_et_valeur_invalide() -> Rep {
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
        r
    }

    async fn verif_erreur_app_tag_du_modele_prioritaire() -> Rep {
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
        r
    }

    async fn verif_erreur_rpc_error_complet() -> bool {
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
        matches!(
            direct,
            Err(ErreurNord::Protocole {
                etiquette: EtiquetteErreur::MissingAttribute,
                ..
            })
        )
    }

    async fn verif_filtre_contenu_avec_enfants() -> Rep {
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
        r
    }

    async fn verif_filtre_contenu_espaces_seuls() -> Rep {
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
        r
    }

    async fn verif_filtre_correspondance_attribut() -> Rep {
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
        r
    }

    async fn verif_filtre_sans_espace_de_noms() -> Rep {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = "<filter type=\"subtree\"><top xmlns=\"\"><nom/></top></filter>";
        let r = banc.rpc(&a, &get_config("running", filtre)).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let top = top_de(&r);
        assert_eq!(top.espace, NS_EX, "le module qui définit top : {}", r.brut);
        assert_eq!(top.texte_de("nom").as_deref(), Some("coeur"));
        r
    }

    async fn verif_filtre_vide_aucune_donnee() -> Rep {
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
        r
    }

    async fn verif_kill_session_pendant_commit_confirme() -> Rep {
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
        r
    }

    async fn verif_lock_bloque_les_autres_ecritures() -> Rep {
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
        r
    }

    async fn verif_lock_candidate_modifie_refuse() -> Rep {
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
        r
    }

    async fn verif_lock_libere_a_la_fin_de_session() -> bool {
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
        let resultat = ssh.banc.contexte.sessions.nombre() == 0;
        ssh.arreter().await;
        resultat
    }

    async fn verif_lock_refuse_si_deja_tenu() -> Rep {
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
        r
    }

    async fn verif_unlock_ok_et_non_tenu() -> Rep {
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
        r
    }

    async fn verif_xpath_ancetres_et_cles() -> Rep {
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
        r
    }

    async fn verif_xpath_filtre_non_vide() -> Rep {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let filtre = format!(
            "<filter type=\"xpath\" select=\"/ex:top/ex:nom\" xmlns:ex=\"{NS_EX}\"><top xmlns=\"{NS_EX}\"/></filter>"
        );
        let r = banc.rpc(&a, &get_config("running", &filtre)).await;
        attend_erreur(&r, &["invalid-value", "bad-element"]);
        r
    }

    async fn verif_xpath_resultat_non_ensemble() -> Rep {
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
        r
    }

    async fn verif_xpath_sans_select() -> Rep {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(&a, &get_config("running", "<filter type=\"xpath\"/>"))
            .await;
        attend_erreur(&r, &["missing-attribute"]);
        r
    }
    // exigence: RFC6241-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_1_must_2() {
        let r = verif_lock_libere_a_la_fin_de_session().await;
        assert!(r);
    }

    // exigence: RFC6241-4.3-MUST-1
    #[tokio::test]
    async fn rfc6241_4_3_must_1() {
        let r = verif_erreur_rpc_error_complet().await;
        assert!(r);
    }

    // exigence: RFC6241-4.3-MUST-3
    #[tokio::test]
    async fn rfc6241_4_3_must_3() {
        let r = verif_erreur_app_tag_du_modele_prioritaire().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[tokio::test]
    async fn rfc6241_6_2_1_must_1() {
        let r = verif_filtre_vide_aucune_donnee().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-6.2.1-MUST-2
    #[tokio::test]
    async fn rfc6241_6_2_1_must_2() {
        let r = verif_filtre_sans_espace_de_noms().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-6.2.2-MUST-1
    #[tokio::test]
    async fn rfc6241_6_2_2_must_1() {
        let r = verif_filtre_correspondance_attribut().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[tokio::test]
    async fn rfc6241_6_2_5_must_1() {
        let r = verif_filtre_contenu_avec_enfants().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[tokio::test]
    async fn rfc6241_6_2_5_must_2() {
        let r = verif_filtre_contenu_espaces_seuls().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
    #[tokio::test]
    async fn rfc6241_7_2_must_1() {
        let r = verif_edit_config_namespace_inconnu_et_valeur_invalide().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-7.3-MUST-1
    #[tokio::test]
    async fn rfc6241_7_3_must_1() {
        let r = verif_copy_config_meme_source_et_cible().await;
        assert!(r);
    }

    // exigence: RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn rfc6241_7_5_must_1() {
        let r = verif_lock_refuse_si_deja_tenu().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-7.5-MUST-2
    #[tokio::test]
    async fn rfc6241_7_5_must_2() {
        let r = verif_lock_bloque_les_autres_ecritures().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-7.5-MUST-4
    #[tokio::test]
    async fn rfc6241_7_5_must_4() {
        let r = verif_lock_candidate_modifie_refuse().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-7.5-MUST-5
    #[tokio::test]
    async fn rfc6241_7_5_must_5() {
        let r = verif_lock_refuse_si_deja_tenu().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn rfc6241_7_6_must_1() {
        let r = verif_unlock_ok_et_non_tenu().await;
        assert!(!r.est_ok());
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-7.9-MUST-1
    #[tokio::test]
    async fn rfc6241_7_9_must_1() {
        let r = verif_kill_session_pendant_commit_confirme().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.3.4.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_3_4_1_must_1() {
        let r = verif_commit_echec_equipement().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_3_4_1_must_2() {
        let r = verif_commit_reussi().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.3.4.1-MUST-3
    #[tokio::test]
    async fn rfc6241_8_3_4_1_must_3() {
        let r = verif_commit_verrou_autre_session().await;
        assert!(!r.est_ok());
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_4_1_must_1() {
        let r = verif_commit_confirme_retour_apres_delai().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_4_1_must_2() {
        let r = verif_commit_confirme_sans_persist_meme_session().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn rfc6241_8_4_1_must_3() {
        let r = verif_commit_confirme_persist_id().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.4.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_4_1_must_4() {
        let r = verif_commit_confirme_session_fermee().await;
        assert!(r);
    }

    // exigence: RFC6241-8.4.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_4_1_must_5() {
        let r = verif_commit_confirme_redemarrage().await;
        assert!(r);
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_4_4_1_must_1() {
        let r = verif_cancel_commit_sans_persist_id().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_4_4_1_must_2() {
        let r = verif_cancel_commit_persist_id_faux().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.9.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_9_1_must_1() {
        let r = verif_xpath_resultat_non_ensemble().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.9.5.1-MUST-1
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_1() {
        let r = verif_xpath_sans_select().await;
        assert!(!r.est_ok());
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-8.9.5.1-MUST-2
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_2() {
        let r = verif_xpath_filtre_non_vide().await;
        assert!(!r.est_ok());
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-8.9.5.1-MUST-3, RFC6241-8.9.5.1-MUST-4
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_3() {
        let r = verif_xpath_ancetres_et_cles().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6241-8.9.5.1-MUST-5, RFC6241-8.9.5.1-MUST-6
    #[tokio::test]
    async fn rfc6241_8_9_5_1_must_5() {
        let r = verif_xpath_ancetres_et_cles().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }
    // ================================================================== RFC 6241 : session, hello, messages

    const INCONNUE: &str = "urn:example:params:netconf:capability:inconnue:1.0";

    /// Les capacités du `hello` du serveur vues par un client SSH ordinaire.
    async fn capacites_du_hello() -> Vec<String> {
        let ssh = BancSsh::demarrer().await;
        let a = ssh.connecter("alice").await;
        let capacites = a.capacites_serveur().to_vec();
        ssh.arreter().await;
        capacites
    }

    fn a_capacite(capacites: &[String], prefixe: &str) -> bool {
        capacites.iter().any(|c| c.starts_with(prefixe))
    }

    // exigence: RFC6241-1.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_1_2_must_1() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let r = rpc_ssh(&mut a, "<get/>").await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        assert_eq!(
            ssh.banc.contexte.sessions.nombre(),
            1,
            "une session ouverte"
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-1.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_1_3_must_1() {
        let capacites = capacites_du_hello().await;
        let base = "urn:ietf:params:netconf:capability:";
        // `:confirmed-commit` dépend de `:candidate`, `:validate` de rien : tout ce dont dépend une
        // capacité annoncée est annoncé.
        assert!(a_capacite(&capacites, &format!("{base}confirmed-commit")));
        assert!(
            a_capacite(&capacites, &format!("{base}candidate")),
            "{capacites:?}"
        );
        assert!(a_capacite(&capacites, &format!("{base}validate")));
        // `:startup` et `:url` ne sont pas annoncées (donc leurs dépendances non plus).
        assert!(!a_capacite(&capacites, &format!("{base}startup")));
        assert!(!a_capacite(&capacites, &format!("{base}url")));
    }

    // exigence: RFC6241-1.3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_1_3_must_2() {
        let capacites = capacites_du_hello().await;
        assert!(!capacites.is_empty());
        // Aucun nom de capacité en double, aucune capacité propre au projet hors de son espace de noms :
        // en J4 toutes sont celles de l'IETF.
        let uniques: BTreeSet<&String> = capacites.iter().collect();
        assert_eq!(uniques.len(), capacites.len(), "{capacites:?}");
        for c in &capacites {
            assert!(
                c.starts_with("urn:ietf:params:netconf:")
                    || c.starts_with("urn:ietf:params:xml:ns:yang:"),
                "{c} : capacité hors des espaces de l'IETF et du projet"
            );
        }
    }

    // exigence: RFC6241-2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_must_1() {
        let ssh = BancSsh::demarrer().await;
        // Le transport sait que le serveur est le serveur : il envoie un `hello` de serveur (avec
        // `session-id`) avant tout message du client.
        let mut brut = Brut::netconf(ssh.port(), "alice", MOT_DE_PASSE)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(brut.attendre_marque(FIN_10, Duration::from_secs(10)).await);
        let recu = brut.recu();
        assert!(recu.contains("<hello"), "{recu}");
        assert!(recu.contains("<session-id>"), "hello de serveur : {recu}");
        ssh.arreter().await;
    }

    /// Trois `<rpc>` dans la même écriture : effets et réponses dans l'ordre.
    async fn verif_trois_rpc_dans_l_ordre() -> bool {
        let ssh = BancSsh::demarrer().await;
        let mut brut = ssh.dialogue("alice", &[BASE_10]).await;
        let mut lot = Vec::new();
        for (id, nom) in [("1", "a"), ("2", "b"), ("3", "c")] {
            lot.extend_from_slice(
                rpc_brut(id, &edit_top("running", "", &format!("<nom>{nom}</nom>"))).as_bytes(),
            );
            lot.extend_from_slice(FIN_10);
        }
        assert!(brut.envoyer(&lot).await);
        assert!(attendre_marques(&mut brut, 4, Duration::from_secs(10)).await);
        let recu = brut.recu();
        let positions: Vec<usize> = ["1", "2", "3"]
            .iter()
            .map(|id| {
                recu.find(&format!("message-id=\"{id}\""))
                    .unwrap_or_else(|| panic!("réponse {id} : {recu}"))
            })
            .collect();
        assert!(
            positions[0] < positions[1] && positions[1] < positions[2],
            "{recu}"
        );
        assert_eq!(recu.matches("<ok/>").count(), 3, "{recu}");
        // Traitées en série : la dernière écriture l'emporte.
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("c")
        );
        let resultat = ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref() == Some("c");
        ssh.arreter().await;
        resultat
    }

    // exigence: RFC6241-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_1_must_1() {
        let r = verif_trois_rpc_dans_l_ordre().await;
        assert!(r);
    }

    // exigence: RFC6241-4.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_4_5_must_1() {
        let r = verif_trois_rpc_dans_l_ordre().await;
        assert!(r);
    }

    // exigence: RFC6241-4.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_4_5_must_2() {
        let r = verif_trois_rpc_dans_l_ordre().await;
        assert!(r);
    }

    // exigence: RFC6241-2.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_1() {
        let banc = BancSsh::demarrer().await;
        let echange_faible = russh::Preferred {
            kex: std::borrow::Cow::Owned(vec![
                russh::kex::DH_G1_SHA1,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
            ]),
            ..russh::Preferred::default()
        };
        let chiffrement_cbc = russh::Preferred {
            cipher: std::borrow::Cow::Owned(vec![russh::cipher::AES_128_CBC]),
            ..russh::Preferred::default()
        };
        let chiffrement_ctr = russh::Preferred {
            cipher: std::borrow::Cow::Owned(vec![russh::cipher::AES_256_CTR]),
            ..russh::Preferred::default()
        };
        for (nom, prefs) in [
            ("diffie-hellman-group1-sha1", echange_faible),
            ("aes128-cbc", chiffrement_cbc),
            ("aes256-ctr", chiffrement_ctr),
        ] {
            let resultat = ouvrir_ssh_avec(banc.port(), "alice", MOT_DE_PASSE, prefs).await;
            assert!(resultat.is_err(), "{nom} doit être refusé");
        }
        // Témoin : les algorithmes par défaut (chiffrés, authentifiés) passent.
        assert!(ouvrir_ssh(banc.port(), "alice", MOT_DE_PASSE).await.is_ok());
        // La liste du serveur ne contient que des chiffrements authentifiés (AEAD).
        for c in AlgorithmesSsh::par_defaut().chiffrement() {
            assert!(
                c.contains("gcm") || c.contains("poly1305"),
                "{c} n'est pas authentifié"
            );
        }
        banc.arreter().await;
    }

    // exigence: RFC6241-2.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_2() {
        let banc = BancSsh::demarrer().await;
        for faux in ["faux-1", "faux-2", ""] {
            let resultat = ouvrir_ssh(banc.port(), "alice", faux).await;
            assert!(resultat.is_err(), "connexion non authentifiée refusée");
        }
        assert_eq!(banc.banc.contexte.sessions.nombre(), 0);
        assert!(ouvrir_ssh(banc.port(), "alice", MOT_DE_PASSE).await.is_ok());
        banc.arreter().await;
    }

    // exigence: RFC6241-2.2-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_3() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        // L'identité de chaque session est celle de la connexion SSH.
        let r = rpc_ssh(&mut a, &get_monitoring("<sessions/>")).await;
        let noms: BTreeSet<String> = donnees_de(&r)
            .descendants("session")
            .iter()
            .filter_map(|s| s.texte_de("username"))
            .collect();
        assert_eq!(
            noms,
            ["alice".to_owned(), "bob".to_owned()].into_iter().collect(),
            "{}",
            r.brut
        );
        let _ = rpc_ssh(&mut b, "<get/>").await;
        ssh.arreter().await;
    }

    /// Une écriture faite dans une session SSH est signée du nom SSH de la session.
    async fn auteurs_des_commits(ssh: &BancSsh) -> Vec<String> {
        let identite = Identite::nouvelle(
            "controle",
            Methode::MotDePasse,
            adresse_test(),
            Porte::Netconf,
        );
        ssh.banc
            .coeur
            .historique(&identite, 10)
            .await
            .unwrap_or_else(|e| panic!("historique : {e:?}"))
            .into_iter()
            .rev()
            .map(|c| c.auteur)
            .collect()
    }

    // exigence: RFC6241-2.2-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_4() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let r = rpc_ssh(&mut a, &edit_top("running", "", "<nom>par-alice</nom>")).await;
        assert!(r.est_ok(), "{}", r.brut);
        // Le nom d'utilisateur SSH est celui que reçoivent les couches NETCONF et le cœur.
        // Le premier commit est celui de la configuration initiale du banc (`systeme`).
        assert_eq!(
            auteurs_des_commits(&ssh).await,
            vec!["systeme".to_owned(), "alice".to_owned()]
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-2.2-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_2_must_5() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let mut b = ssh.connecter("bob").await;
        // Dans chaque session l'identité reste celle de l'ouverture, entre des écritures qui se mêlent.
        for (n, (session, nom)) in [(0, "a1"), (1, "b1"), (0, "a2"), (1, "b2")]
            .into_iter()
            .enumerate()
        {
            let contenu = edit_top("running", "", &format!("<nom>{nom}</nom>"));
            let r = if session == 0 {
                rpc_ssh(&mut a, &contenu).await
            } else {
                rpc_ssh(&mut b, &contenu).await
            };
            assert!(r.est_ok(), "écriture {n} : {}", r.brut);
        }
        assert_eq!(
            auteurs_des_commits(&ssh).await,
            // Le premier commit est celui de la configuration initiale du banc (`systeme`).
            vec!["systeme", "alice", "bob", "alice", "bob"]
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-2.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_2_3_must_1() {
        let ssh = BancSsh::demarrer().await;
        let mut brut = ssh.dialogue("alice", &[BASE_10, BASE_11]).await;
        let reponse = echanger_11_apres_hello(&mut brut, "1", "<get/>").await;
        assert!(reponse.contains("<data"), "{reponse}");
        ssh.arreter().await;
    }

    /// Décode le premier message en morceaux (RFC 6242 §4.2) du flux reçu après `depuis`.
    fn lire_message_11(octets: &[u8]) -> Option<String> {
        let texte = String::from_utf8_lossy(octets).into_owned();
        let mut reste = texte.as_str();
        let mut message = String::new();
        loop {
            reste = reste.strip_prefix("\n#")?;
            if let Some(fin) = reste.strip_prefix("#\n") {
                let _ = fin;
                return Some(message);
            }
            let (taille, suite) = reste.split_once('\n')?;
            let taille: usize = taille.parse().ok()?;
            if suite.len() < taille {
                return None;
            }
            message.push_str(&suite[..taille]);
            reste = &suite[taille..];
        }
    }

    /// Envoie un `<rpc>` en morceaux (les deux côtés annoncent 1.1) et rend le texte de la réponse.
    async fn echanger_11_apres_hello(brut: &mut Brut, id: &str, contenu: &str) -> String {
        let marque = brut.tout.len();
        assert!(brut.envoyer(&cadrer_11(&rpc_brut(id, contenu))).await);
        let limite = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(m) = lire_message_11(&brut.tout[marque..]) {
                return m;
            }
            let reste = limite.saturating_duration_since(std::time::Instant::now());
            assert!(
                !brut.fin && !reste.is_zero(),
                "réponse en morceaux attendue : {}",
                String::from_utf8_lossy(&brut.tout[marque..])
            );
            brut.pomper(reste).await;
        }
    }

    /// Message traité directement par `traiter_rpc` (hors du transport).
    async fn traiter_brut(banc: &Banc, octets: &[u8]) -> (String, bool) {
        let session = banc.session(101, "alice");
        let r = banc.ops.traiter_rpc(octets, &session).await;
        (
            String::from_utf8_lossy(&r.xml).into_owned(),
            r.fermer_session,
        )
    }

    // exigence: RFC6241-3-MUST-1
    #[tokio::test]
    async fn rfc6241_3_must_1() {
        let banc = Banc::nouveau();
        let mal_formes: [&[u8]; 3] = [
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\"><get></rpc>",
            b"<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"2\"><get/>\xff\xfe</rpc>",
            b"pas du xml du tout",
        ];
        for octets in mal_formes {
            let (xml, ferme) = traiter_brut(&banc, octets).await;
            // Un message mal formé ou non UTF-8 : `malformed-message`, ou rien si aucune réponse n'est
            // possible, et alors la session est fermée.
            assert!(
                xml.contains("malformed-message") || (xml.is_empty() && ferme),
                "{} : {xml}",
                String::from_utf8_lossy(octets)
            );
            assert!(!xml.contains("<ok/>"), "{xml}");
        }
        // Un message bien formé, lui, est traité.
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, "<get/>").await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
    }

    // exigence: RFC6241-3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_3_must_2() {
        let ssh = BancSsh::demarrer().await;
        let mut brut = ssh.dialogue("alice", &[BASE_10]).await;
        // Aucun `message-id` ne peut être lu : aucune réponse n'est possible, la session se ferme.
        let mut message = b"<<< pas du xml".to_vec();
        message.extend_from_slice(FIN_10);
        assert!(brut.envoyer(&message).await);
        let ferme = brut.attendre_fin(Duration::from_secs(8)).await;
        let recu = brut.recu();
        assert!(
            ferme || recu.contains("rpc-error"),
            "session fermée ou erreur renvoyée : {recu}"
        );
        assert!(!recu.contains("<ok/>"), "{recu}");
        ssh.arreter().await;
    }

    // exigence: RFC6241-3.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_3_1_must_1() {
        let capacites = capacites_du_hello().await;
        assert!(!capacites.is_empty());
        for c in &capacites {
            assert!(
                c.starts_with("urn:") && !c.contains(char::is_whitespace),
                "{c:?} n'est pas un URI"
            );
        }
    }

    // exigence: RFC6241-3.2-MUST-1
    #[tokio::test]
    async fn rfc6241_3_2_must_1() {
        let banc = Banc::nouveau();
        let message = format!(
            "<!DOCTYPE rpc [<!ENTITY x \"pirate\">]><rpc xmlns=\"{NS_BASE}\" message-id=\"1\">{}</rpc>",
            edit_top("running", "", "<nom>&x;</nom>")
        );
        let (xml, ferme) = traiter_brut(&banc, message.as_bytes()).await;
        assert!(
            xml.contains("rpc-error") || (xml.is_empty() && ferme),
            "DOCTYPE refusé : {xml}"
        );
        assert!(!xml.contains("<ok/>"), "{xml}");
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(banc.coeur.appliques().is_empty());
    }

    async fn verif_attributs_rendus() -> Rep {
        let banc = Banc::nouveau();
        let session = banc.session(101, "alice");
        let message = format!(
            "<rpc xmlns=\"{NS_BASE}\" message-id=\"7\" xmlns:x=\"urn:autre\" x:attr=\"v\"><get/></rpc>"
        );
        let r = banc.ops.traiter_rpc(message.as_bytes(), &session).await;
        let xml = String::from_utf8_lossy(&r.xml).into_owned();
        let rep = Rep::depuis_texte(&xml);
        assert_eq!(rep.racine.nom, "rpc-reply", "{xml}");
        assert_eq!(rep.racine.attribut("", "message-id"), Some("7"), "{xml}");
        assert_eq!(rep.racine.attribut("urn:autre", "attr"), Some("v"), "{xml}");
        // Même chose pour une réponse d'erreur.
        let message = format!(
            "<rpc xmlns=\"{NS_BASE}\" message-id=\"8\" xmlns:x=\"urn:autre\" x:attr=\"w\"><operation-inconnue/></rpc>"
        );
        let r = banc.ops.traiter_rpc(message.as_bytes(), &session).await;
        let xml = String::from_utf8_lossy(&r.xml).into_owned();
        let rep = Rep::depuis_texte(&xml);
        assert_eq!(rep.racine.attribut("", "message-id"), Some("8"), "{xml}");
        assert_eq!(rep.racine.attribut("urn:autre", "attr"), Some("w"), "{xml}");
        assert!(!rep.erreurs().is_empty(), "{xml}");
        rep
    }

    // exigence: RFC6241-4.1-MUST-2
    #[tokio::test]
    async fn rfc6241_4_1_must_2() {
        let r = verif_attributs_rendus().await;
        assert_eq!(r.racine.attribut("", "message-id"), Some("8"));
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-4.2-MUST-1
    #[tokio::test]
    async fn rfc6241_4_2_must_1() {
        let r = verif_attributs_rendus().await;
        assert_eq!(r.racine.attribut("", "message-id"), Some("8"));
        assert!(!r.erreurs().is_empty());
    }

    // exigence: RFC6241-7.5-MUST-3
    #[tokio::test]
    async fn rfc6241_7_5_must_3() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        attend_ok(&banc.rpc(&a, &lock("running")).await);
        // RESTCONF (autre porte, sans la session de A) : écriture refusée, `409`.
        let r = banc
            .envoyer(put("/restconf/data/ex:top/nom", r#"{"ex:nom":"pirate"}"#))
            .await;
        assert_eq!(r.statut, 409, "{}", texte(&r));
        assert!(
            ["in-use", "lock-denied"].contains(&etiquette(&r).as_str()),
            "{}",
            texte(&r)
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        // Une écriture par une autre session du cœur (CLI) est refusée de même.
        let cli = Identite::nouvelle("carole", Methode::MotDePasse, adresse_test(), Porte::Cli)
            .avec_session(77);
        let refus = banc.coeur.preparer_plan(&cli, Vec::new()).await;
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
        // Le détenteur écrit normalement.
        attend_ok(
            &banc
                .rpc(&a, &edit_top("running", "", "<nom>alice</nom>"))
                .await,
        );
    }

    // Test de panne (BRIEF-TEST-6) : une session qui coupe brutalement ne laisse ni verrou ni état mélangé.
    // exigence: RFC6241-7.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn verrou_coupure_brutale_jamais_d_etat_melange() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        attend_ok(&rpc_ssh(&mut a, &lock("running")).await);
        let mut b = ssh.connecter("bob").await;
        let r = rpc_ssh(&mut b, &edit_top("running", "", "<nom>bob</nom>")).await;
        attend_erreur(&r, &["in-use", "lock-denied"]);
        // A coupe sans `close-session`.
        drop(a);
        assert!(
            attendre(Duration::from_secs(10), || ssh
                .banc
                .coeur
                .verrou(Datastore::Running)
                .is_none())
            .await,
            "verrou libéré à la coupure"
        );
        // Rien n'a été écrit entre-temps ; B peut écrire maintenant, et son écriture est entière.
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        attend_ok(&rpc_ssh(&mut b, &edit_top("running", "", "<nom>bob</nom>")).await);
        assert_eq!(
            ssh.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("bob")
        );
        ssh.arreter().await;
    }

    // Test de panne (BRIEF-TEST-6) : deux sessions écrivent en même temps pendant un verrou.
    // exigence: RFC6241-7.5-MUST-2
    #[tokio::test]
    async fn verrou_ecritures_simultanees_jamais_d_etat_melange() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let b = banc.session(102, "bob");
        let c = banc.session(103, "carole");
        attend_ok(&banc.rpc(&a, &lock("running")).await);
        let ecriture_b = edit_top("running", "", "<nom>bob</nom><niveau>7</niveau>");
        let ecriture_c = edit_top("running", "", "<nom>carole</nom><niveau>9</niveau>");
        let (rb, rc) = tokio::join!(banc.rpc(&b, &ecriture_b), banc.rpc(&c, &ecriture_c));
        attend_erreur(&rb, &["in-use", "lock-denied"]);
        attend_erreur(&rc, &["in-use", "lock-denied"]);
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert_eq!(banc.coeur.valeur_running("/ex:top/niveau"), None);
        assert!(banc.coeur.appliques().is_empty());
        // A, qui tient le verrou, écrit : état entier, jamais un mélange.
        attend_ok(
            &banc
                .rpc(
                    &a,
                    &edit_top("running", "", "<nom>alice</nom><niveau>3</niveau>"),
                )
                .await,
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("alice")
        );
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/niveau").as_deref(),
            Some("3")
        );
    }

    // exigence: RFC6241-8-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_must_1() {
        let ssh = BancSsh::demarrer().await;
        // Une capacité inconnue dans le `hello` du client est ignorée : la session est normale.
        let mut brut = ssh.dialogue("alice", &[BASE_10, INCONNUE]).await;
        let reponse = echanger_10(&mut brut, "1", "<get/>").await;
        assert!(reponse.contains("<data"), "{reponse}");
        assert!(!reponse.contains("rpc-error"), "{reponse}");
        ssh.arreter().await;
    }

    // exigence: RFC6241-8-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_must_2() {
        let capacites = capacites_du_hello().await;
        // Aucune forme courte (`candidate`, `:candidate`) : des URI complets seulement.
        for c in &capacites {
            assert!(c.starts_with("urn:ietf:params:"), "forme courte : {c}");
        }
        assert!(
            capacites
                .iter()
                .any(|c| c.ends_with("capability:candidate:1.0"))
        );
    }

    // exigence: RFC6241-8.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_1() {
        let ssh = BancSsh::demarrer().await;
        // Le serveur envoie son hello ; un `rpc` avant le hello du client n'est pas traité.
        let mut brut = Brut::netconf(ssh.port(), "alice", MOT_DE_PASSE)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(brut.attendre_marque(FIN_10, Duration::from_secs(10)).await);
        assert!(brut.recu().contains("<hello"));
        let mut rpc = rpc_brut("1", "<get/>").into_bytes();
        rpc.extend_from_slice(FIN_10);
        brut.envoyer(&rpc).await;
        assert!(
            brut.attendre_fin(Duration::from_secs(8)).await,
            "session terminée"
        );
        assert!(!brut.recu().contains("<data"), "{}", brut.recu());
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_2() {
        let capacites = capacites_du_hello().await;
        assert!(capacites.iter().any(|c| c == BASE_11), "{capacites:?}");
        assert!(capacites.iter().any(|c| c == BASE_10), "{capacites:?}");
    }

    // exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_3() {
        let ssh = BancSsh::demarrer().await;
        // Aucune version de base commune : la session est terminée, aucune requête n'est traitée.
        for capacites in [
            vec!["urn:ietf:params:netconf:base:1.2"],
            vec!["urn:ietf:params:netconf:capability:candidate:1.0"],
        ] {
            let mut brut = ssh.dialogue("alice", &capacites).await;
            let mut rpc = rpc_brut("1", "<get/>").into_bytes();
            rpc.extend_from_slice(FIN_10);
            brut.envoyer(&rpc).await;
            assert!(
                brut.attendre_fin(Duration::from_secs(8)).await,
                "{capacites:?} : session terminée"
            );
            assert!(!brut.recu().contains("<data"), "{}", brut.recu());
        }
        // Témoin : une version commune suffit.
        let mut brut = ssh.dialogue("alice", &[BASE_10]).await;
        let reponse = echanger_10(&mut brut, "1", "<get/>").await;
        assert!(reponse.contains("<data"), "{reponse}");
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_5() {
        let ssh = BancSsh::demarrer().await;
        // Les deux côtés annoncent 1.0 et 1.1 : la version la plus haute (morceaux) est utilisée.
        let mut brut = ssh.dialogue("alice", &[BASE_10, BASE_11]).await;
        let marque = brut.tout.len();
        assert!(brut.envoyer(&cadrer_11(&rpc_brut("1", "<get/>"))).await);
        let limite = std::time::Instant::now() + Duration::from_secs(10);
        while brut.tout.len() == marque && !brut.fin && std::time::Instant::now() < limite {
            brut.pomper(Duration::from_secs(1)).await;
        }
        let reponse = &brut.tout[marque..];
        assert!(
            reponse.starts_with(b"\n#"),
            "{}",
            String::from_utf8_lossy(reponse)
        );
        assert!(!reponse.ends_with(FIN_10));
        // Avec 1.0 seulement : mode 1.0.
        let mut ancien = ssh.dialogue("bob", &[BASE_10]).await;
        let reponse = echanger_10(&mut ancien, "1", "<get/>").await;
        assert!(reponse.contains("<data"), "{reponse}");
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.1-MUST-6
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_6() {
        let ssh = BancSsh::demarrer().await;
        let mut ids = Vec::new();
        for nom in ["alice", "bob"] {
            let brut = ssh.dialogue(nom, &[BASE_10]).await;
            let recu = brut.recu();
            let id: u32 = recu
                .split("<session-id>")
                .nth(1)
                .and_then(|s| s.split("</session-id>").next())
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or_else(|| panic!("session-id dans le hello : {recu}"));
            assert!(id > 0);
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1], "un identifiant par session");
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.1-MUST-8
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_8() {
        let ssh = BancSsh::demarrer().await;
        let mut brut = Brut::netconf(ssh.port(), "alice", MOT_DE_PASSE)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(brut.attendre_marque(FIN_10, Duration::from_secs(10)).await);
        // Un `hello` de client qui porte un `session-id` : la session est terminée.
        let mut hello = format!(
            "<hello xmlns=\"{NS_BASE}\"><capabilities><capability>{BASE_10}</capability></capabilities><session-id>4</session-id></hello>"
        )
        .into_bytes();
        hello.extend_from_slice(FIN_10);
        brut.envoyer(&hello).await;
        assert!(
            brut.attendre_fin(Duration::from_secs(8)).await,
            "session terminée"
        );
        ssh.arreter().await;
    }

    // exigence: RFC6241-8.1-MUST-10
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_8_1_must_10() {
        let ssh = BancSsh::demarrer().await;
        // Le serveur n'attend pas le `hello` du client pour envoyer le sien.
        let debut = std::time::Instant::now();
        let mut brut = Brut::netconf(ssh.port(), "alice", MOT_DE_PASSE)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(brut.attendre_marque(FIN_10, Duration::from_secs(5)).await);
        assert!(debut.elapsed() < Duration::from_secs(5));
        assert!(brut.recu().contains("<hello"));
        ssh.arreter().await;
    }

    // exigence: RFC6241-9-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_9_must_1() {
        let ssh = BancSsh::demarrer().await;
        // Authentification disponible : pas de session sans elle...
        assert!(ouvrir_ssh(ssh.port(), "alice", "faux").await.is_err());
        // ... et confidentialité : SSH, avec des chiffrements authentifiés seulement.
        for c in AlgorithmesSsh::par_defaut().chiffrement() {
            assert!(c.contains("gcm") || c.contains("poly1305"), "{c}");
        }
        let brut = ssh.dialogue("alice", &[BASE_10, BASE_11]).await;
        assert!(brut.recu().contains("<hello"));
        ssh.arreter().await;
    }

    // exigence: RFC6241-A-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6241_a_must_1() {
        let ssh = BancSsh::demarrer().await;
        // Un client `base:1.0` qui envoie un XML faux ne reçoit jamais `malformed-message`.
        let mut brut = ssh.dialogue("alice", &[BASE_10]).await;
        let mut message =
            format!("<rpc xmlns=\"{NS_BASE}\" message-id=\"9\"><get></rpc>").into_bytes();
        message.extend_from_slice(FIN_10);
        brut.envoyer(&message).await;
        let _ = brut.attendre_fin(Duration::from_secs(4)).await;
        let recu = brut.recu();
        assert!(!recu.contains("malformed-message"), "{recu}");
        assert!(!recu.contains("<ok/>"), "{recu}");
        // Le serveur a répondu autrement ou fermé la session : pas de silence sur une session ouverte.
        assert!(brut.fin || recu.contains("rpc-error"), "{recu}");
        ssh.arreter().await;
    }

    // exigence: RFC6241-1.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inventaire_rfc6241() {
        let ssh = BancSsh::demarrer().await;
        let mut a = ssh.connecter("alice").await;
        let r = rpc_ssh(&mut a, "<get/>").await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        ssh.arreter().await;
        exiger_inventaire("6241");
    }
}
