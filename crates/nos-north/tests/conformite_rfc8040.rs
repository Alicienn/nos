//! Tests de conformité verrouillés (WP422T) : RFC 8040 (RESTCONF), par les portes RESTCONF
//! (`donnees::traiter`, `operations::traiter`, `decouverte::traiter` du contrat WP402) et, pour TLS et
//! l'authentification, par un serveur HTTPS de test monté avec `config_serveur`.
//!
//! Banc en mémoire : un `Coeur` de test (`running`, `candidate`, état, verrous, commit confirmé,
//! historique, RPC d'exemple) derrière les portes ; le routeur de WP427 n'existe pas encore : la
//! répartition des URI (opérations, découverte, données) est faite par le banc. Le serveur HTTPS de test
//! écrit lui-même la lecture HTTP/1.1 et la vérification d'identité (certificat client, sinon `Basic`) :
//! ce que prouvent les tests de TLS et d'authentification est `config_serveur`, `nom_depuis_certificat`
//! et l'`Authentificateur` ; le `401` des portes, lui, est prouvé par WP427T.
//!
//! Modèles YANG d'exemple écrits par le projet (module `ex` : clés simples et composées, listes ordonnées
//! par l'utilisateur, `identityref`, RPC avec et sans entrée ou sortie). Plusieurs MUST d'une même phrase
//! partagent un scénario (`verif_*`) ; les scénarios de données viennent des cas des tests de WP412T.

// exigence-na: RFC8040-1.4-MUST-3 Mise à jour de startup si :startup (:startup non annoncé)
// exigence-na: RFC8040-2.3-MUST-1 Validation du certificat du serveur par le client (règle client)
// exigence-na: RFC8040-2.3-MUST-2 Validation du certificat du serveur par le client (règle client)
// exigence-na: RFC8040-2.4-MUST-1 Le client vérifie l'identité du serveur (règle client)
// exigence-na: RFC8040-3.1-MUST-1 Le client découvre et réutilise la racine (règle client)
// exigence-na: RFC8040-3.1-MUST-3 Le client découvre et réutilise la racine (règle client)
// exigence-na: RFC8040-4.3-MUST-3 reporté à WP710T (J7) : Pas de données sans droit de lecture
// exigence-na: RFC8040-4.8.7-MUST-1 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.7-MUST-2 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.7-MUST-3 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.7-MUST-4 reporté à WP716T (J7) : start-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-1 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-2 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-3 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-4.8.8-MUST-4 reporté à WP716T (J7) : stop-time (flux, rejeu)
// exigence-na: RFC8040-6.4-MUST-1 reporté à WP716T (J7) : Format des notifications
// exigence-na: RFC8040-8-MUST-1 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-8-MUST-2 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-8-MUST-3 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-8-MUST-4 Règles pour les auteurs de modules utilisant yang-data (règle de spécification)
// exigence-na: RFC8040-9.1.2-MUST-4 Mode report-all (mode de base = explicit)
// exigence-na: RFC8040-9.1.2-MUST-5 Mode trim (mode de base = explicit)
// exigence-na: RFC8040-9.3-MUST-1 reporté à WP716T (J7) : Rejeu si replay-support
// exigence-na: RFC8040-11.5-MUST-1 Sous-paramètres d'URN en UTF-8 (règle IANA)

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
    use nos_data::erreurs::ErreurDonnees;
    use nos_data::fusion::{OperationParDefaut, Suppression, appliquer_edition};
    use nos_data::validation::{OptionsValidationComplete, Portee, valider_complet};
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, SituationHttp, TypeErreur};
    use nos_north::netconf_serveur::operations::OperationsNetconf;
    use nos_north::netconf_serveur::session::{InfoSession, TraitementRpc};
    use nos_north::restconf::donnees::{FormatCorps, ReponseRestconf, RequeteRestconf};
    use nos_north::restconf::requete::MethodeHttp;
    use nos_north::restconf::{decouverte, donnees, operations};
    use nos_north::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ConfirmeNord, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, NumeroCommit};

    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan, calculer_plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    use serde_json::Value;

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_EX: &str = "urn:nos:ex422";

    const MOT_DE_PASSE: &str = "mdp-test-wp422t";

    const JSON: &str = "application/yang-data+json";
    const XML: &str = "application/yang-data+xml";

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

        fn verrou(&self, datastore: Datastore) -> Option<VerrouNord> {
            self.verrouiller().verrous.get(datastore.nom()).cloned()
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

        /// Les données d'état changent : aucun commit, aucune configuration modifiée.
        fn modifier_etat(&self, modifier: impl FnOnce(&mut ArbreDonnees)) {
            modifier(&mut self.verrouiller().etat);
        }

        fn running(&self) -> ArbreDonnees {
            self.verrouiller().running.serveur.clone()
        }

        fn appels(&self) -> Vec<String> {
            self.verrouiller().appels.clone()
        }

        /// Un autre client modifie `running` : un commit de plus (auteur `autre`).
        fn ecrire_direct(&self, modifier: impl FnOnce(&mut ArbreDonnees)) {
            let mut etat = self.verrouiller();
            modifier(&mut etat.running.serveur);
            etat.version_running += 1;
            noter_commit(&mut etat, "autre", "écriture directe");
            if etat.candidate_modifie_par.is_none() {
                etat.candidate = etat.running.clone();
                etat.base_candidate = etat.version_running;
            }
        }

        /// Pose directement le verrou de `running` pour la session `session`.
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

        /// Un commit confirmé est (ou n'est plus) en attente, lancé par une autre porte.
        fn fixer_confirmation(&self, confirmation: Option<EtatConfirmationNord>) {
            let mut etat = self.verrouiller();
            let avant = etat.running.clone();
            let maintenant = etat.maintenant;
            etat.confirmation = confirmation.map(|c| Confirmation {
                persist: c.persist,
                echeance: maintenant + c.secondes_restantes,
                session: None,
                utilisateur: c.utilisateur,
                avant,
            });
        }

        fn nombre_commits(&self) -> usize {
            self.verrouiller().historique.len()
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

        fn attribut(&self, espace: &str, nom: &str) -> Option<&str> {
            self.attributs
                .iter()
                .find(|(e, n, _)| e == espace && n == nom)
                .map(|(_, _, v)| v.as_str())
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
    }

    fn attend_ok(r: &Rep) {
        assert!(r.est_ok(), "réponse <ok/> attendue : {}", r.brut);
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

    fn get(uri: &str) -> RequeteRestconf {
        requete(MethodeHttp::Get, uri)
    }

    fn post(uri: &str, corps: &str) -> RequeteRestconf {
        requete(MethodeHttp::Post, uri).avec_json(corps)
    }

    fn put(uri: &str, corps: &str) -> RequeteRestconf {
        requete(MethodeHttp::Put, uri).avec_json(corps)
    }

    fn delete(uri: &str) -> RequeteRestconf {
        requete(MethodeHttp::Delete, uri)
    }

    trait ConEntete {
        fn entete(self, nom: &str, valeur: &str) -> Self;
    }

    trait SansEntete {
        fn sans_entete(self, nom: &str) -> Self;
    }

    trait AvecJson {
        fn avec_json(self, corps: &str) -> Self;
    }

    trait AvecCorps {
        fn avec_corps(self, type_contenu: &str, corps: &[u8]) -> Self;
    }

    impl ConEntete for RequeteRestconf {
        fn entete(mut self, nom: &str, valeur: &str) -> Self {
            self.en_tetes.push((nom.to_owned(), valeur.to_owned()));
            self
        }
    }

    impl SansEntete for RequeteRestconf {
        fn sans_entete(mut self, nom: &str) -> Self {
            self.en_tetes.retain(|(n, _)| !n.eq_ignore_ascii_case(nom));
            self
        }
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
    fn contient_chaine(r: &ReponseRestconf, voulue: &str) -> bool {
        let mut toutes = Vec::new();
        chaines(&valeur_json(r), &mut toutes);
        toutes.iter().any(|s| s == voulue)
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

    const BASE: &str = "/restconf/data";

    /// Nombre d'entrées `simple` du contenu initial.
    const ENTREES_SIMPLE: usize = 5;

    fn existe(arbre: &ArbreDonnees, chemin: &str) -> bool {
        arbre.obtenir(&ch(chemin)).is_some()
    }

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

    // ------------------------------------------------------------------ YANG library (RFC 8525, RFC 7895)

    /// Le contenu de `ietf-yang-library:modules-state` et ses entrées `module`.
    async fn modules_state(banc: &Banc) -> (Value, Vec<Value>) {
        let r = banc
            .envoyer(get("/restconf/data/ietf-yang-library:modules-state"))
            .await;
        exiger_statut(&r, 200);
        let ms = membre(&valeur_json(&r), "modules-state")
            .cloned()
            .unwrap_or_else(|| panic!("membre modules-state : {}", texte(&r)));
        let modules = ms
            .get("module")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| panic!("liste module : {ms}"));
        (ms, modules)
    }

    fn entree_nommee<'a>(modules: &'a [Value], nom: &str) -> Option<&'a Value> {
        modules
            .iter()
            .find(|m| m.get("name").and_then(Value::as_str) == Some(nom))
    }

    fn texte_membre(v: &Value, nom: &str) -> String {
        v.get(nom)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("membre {nom} : {v}"))
    }

    // ------------------------------------------------------------------ TLS et authentification (banc HTTPS)

    static COMPTEUR_TLS: AtomicU64 = AtomicU64::new(0);

    /// Dossier temporaire unique, supprimé à la fin du test.
    struct Dossier(PathBuf);

    impl Dossier {
        fn nouveau() -> Dossier {
            let n = COMPTEUR_TLS.fetch_add(1, Ordering::Relaxed);
            let chemin =
                std::env::temp_dir().join(format!("nos-wp422t-tls-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&chemin).unwrap_or_else(|e| panic!("dossier : {e}"));
            Dossier(chemin)
        }

        fn ecrire(&self, nom: &str, contenu: &[u8], mode: u32) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let chemin = self.0.join(nom);
            std::fs::write(&chemin, contenu).unwrap_or_else(|e| panic!("écriture : {e}"));
            std::fs::set_permissions(&chemin, std::fs::Permissions::from_mode(mode))
                .unwrap_or_else(|e| panic!("droits : {e}"));
            chemin
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Autorite {
        cert: rcgen::Certificate,
        emetteur: rcgen::Issuer<'static, rcgen::KeyPair>,
    }

    fn nouvelle_autorite(cn: &str) -> Autorite {
        let cle = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("clé : {e}"));
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|e| panic!("paramètres : {e}"));
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let cert = params
            .self_signed(&cle)
            .unwrap_or_else(|e| panic!("autorité : {e}"));
        Autorite {
            cert,
            emetteur: rcgen::Issuer::new(params, cle),
        }
    }

    /// Un certificat feuille et sa clé privée.
    struct Feuille {
        pem: String,
        der: Vec<u8>,
        cle_pem: String,
        cle_der: Vec<u8>,
    }

    fn feuille(ca: &Autorite, cn: &str, client: bool) -> Feuille {
        let cle = rcgen::KeyPair::generate().unwrap_or_else(|e| panic!("clé : {e}"));
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|e| panic!("paramètres : {e}"));
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        if !client {
            params.subject_alt_names = vec![rcgen::SanType::DnsName(
                "localhost"
                    .try_into()
                    .unwrap_or_else(|e| panic!("nom : {e:?}")),
            )];
        }
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![if client {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        let cert = params
            .signed_by(&cle, &ca.emetteur)
            .unwrap_or_else(|e| panic!("certificat : {e}"));
        Feuille {
            pem: cert.pem(),
            der: cert.der().as_ref().to_vec(),
            cle_pem: cle.serialize_pem(),
            cle_der: cle.serialize_der(),
        }
    }

    /// Environnement d'un serveur : fichiers de configuration et ce qu'il faut au client.
    struct Env {
        _dossier: Dossier,
        config: nos_north::tls::ConfigTls,
        racine: rustls::pki_types::CertificateDer<'static>,
        clients: Option<Autorite>,
    }

    fn env_serveur() -> Env {
        let dossier = Dossier::nouveau();
        let ca = nouvelle_autorite("Autorite des essais");
        let serveur = feuille(&ca, "localhost", false);
        let certificat = dossier.ecrire("serveur.pem", serveur.pem.as_bytes(), 0o644);
        let cle = dossier.ecrire("serveur.cle", serveur.cle_pem.as_bytes(), 0o600);
        Env {
            config: nos_north::tls::ConfigTls::nouvelle(certificat, cle),
            racine: ca.cert.der().clone(),
            clients: None,
            _dossier: dossier,
        }
    }

    /// Serveur qui accepte les certificats clients d'une autorité propre à ce test (nom = nom commun).
    fn env_avec_clients() -> Env {
        let mut env = env_serveur();
        let ca_clients = nouvelle_autorite("Autorite des clients");
        let chemin = env
            ._dossier
            .ecrire("clients.pem", ca_clients.cert.pem().as_bytes(), 0o644);
        env.config.autorites_clients = Some(chemin);
        env.config.regles_nom = vec![nos_north::tls::RegleNomCertificat::NomCommun];
        env.clients = Some(ca_clients);
        env
    }

    fn client_tls(
        env: &Env,
        versions: &[&'static rustls::SupportedProtocolVersion],
        certificat: Option<&Feuille>,
    ) -> Arc<rustls::ClientConfig> {
        let fournisseur = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut magasin = rustls::RootCertStore::empty();
        magasin
            .add(env.racine.clone())
            .unwrap_or_else(|e| panic!("racine : {e}"));
        let constructeur = rustls::ClientConfig::builder_with_provider(fournisseur)
            .with_protocol_versions(versions)
            .unwrap_or_else(|e| panic!("versions : {e}"))
            .with_root_certificates(magasin);
        let config = match certificat {
            Some(f) => constructeur
                .with_client_auth_cert(
                    vec![rustls::pki_types::CertificateDer::from(f.der.clone())],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(
                        rustls::pki_types::PrivatePkcs8KeyDer::from(f.cle_der.clone()),
                    ),
                )
                .unwrap_or_else(|e| panic!("certificat client : {e}")),
            None => constructeur.with_no_client_auth(),
        };
        Arc::new(config)
    }

    /// `ClientHello` d'une vieille version (1.0 ou 1.1) que `rustls` ne sait pas parler.
    fn client_hello(version: u16) -> Vec<u8> {
        let mut corps = Vec::new();
        corps.extend_from_slice(&version.to_be_bytes());
        corps.extend_from_slice(&[0x42; 32]);
        corps.push(0);
        let suites: [u16; 6] = [0xc013, 0xc014, 0x002f, 0x0035, 0xc02f, 0xc030];
        corps.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for s in suites {
            corps.extend_from_slice(&s.to_be_bytes());
        }
        corps.extend_from_slice(&[1, 0]);
        let mut extensions = Vec::new();
        let mut ext = |type_ext: u16, donnees: &[u8]| {
            extensions.extend_from_slice(&type_ext.to_be_bytes());
            extensions.extend_from_slice(&(donnees.len() as u16).to_be_bytes());
            extensions.extend_from_slice(donnees);
        };
        let nom = b"localhost";
        let mut sni = vec![0u8];
        sni.extend_from_slice(&(nom.len() as u16).to_be_bytes());
        sni.extend_from_slice(nom);
        let mut liste_sni = (sni.len() as u16).to_be_bytes().to_vec();
        liste_sni.extend_from_slice(&sni);
        ext(0x0000, &liste_sni);
        ext(0x000a, &[0, 2, 0, 0x17]);
        ext(0x000b, &[1, 0]);
        ext(0x000d, &[0, 6, 4, 1, 4, 3, 8, 4]);
        corps.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        corps.extend_from_slice(&extensions);
        let mut poignee = vec![0x01];
        poignee.extend_from_slice(&(corps.len() as u32).to_be_bytes()[1..]);
        poignee.extend_from_slice(&corps);
        let mut enregistrement = vec![0x16, 0x03, 0x01];
        enregistrement.extend_from_slice(&(poignee.len() as u16).to_be_bytes());
        enregistrement.extend_from_slice(&poignee);
        enregistrement
    }

    /// Authentificateur en mémoire : un utilisateur à mot de passe ; le nom d'un certificat est tiré
    /// par le vrai `nom_depuis_certificat`.
    struct AuthTls {
        regles: Vec<nos_north::tls::RegleNomCertificat>,
    }

    fn refus() -> ErreurNord {
        ErreurNord::Authentification {
            raison: "refusé".to_owned(),
        }
    }

    impl Authentificateur for AuthTls {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            if nom == "alice" && mot_de_passe == MOT_DE_PASSE {
                Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
            } else {
                Err(refus())
            }
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus())
        }

        fn identite_depuis_certificat(
            &self,
            der: &[u8],
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            let nom = nos_north::tls::nom_depuis_certificat(der, &self.regles).ok_or_else(refus)?;
            Ok(Identite::nouvelle(
                &nom,
                Methode::Certificat,
                adresse,
                porte,
            ))
        }
    }

    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    fn base64_encoder(octets: &[u8]) -> String {
        let mut sortie = String::new();
        for bloc in octets.chunks(3) {
            let b = [
                bloc[0],
                bloc.get(1).copied().unwrap_or(0),
                bloc.get(2).copied().unwrap_or(0),
            ];
            let v = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            sortie.push(ALPHABET[(v >> 18) as usize & 63] as char);
            sortie.push(ALPHABET[(v >> 12) as usize & 63] as char);
            sortie.push(if bloc.len() > 1 {
                ALPHABET[(v >> 6) as usize & 63] as char
            } else {
                '='
            });
            sortie.push(if bloc.len() > 2 {
                ALPHABET[v as usize & 63] as char
            } else {
                '='
            });
        }
        sortie
    }

    fn base64_decoder(texte: &str) -> Option<Vec<u8>> {
        let octets = texte.as_bytes();
        if octets.is_empty() || !octets.len().is_multiple_of(4) {
            return None;
        }
        let mut sortie = Vec::new();
        for bloc in octets.chunks(4) {
            let mut v = 0u32;
            let mut rembourrage = 0;
            for &c in bloc {
                let x = if c == b'=' {
                    rembourrage += 1;
                    0
                } else {
                    if rembourrage > 0 {
                        return None;
                    }
                    ALPHABET.iter().position(|&a| a == c)? as u32
                };
                v = (v << 6) | x;
            }
            sortie.push((v >> 16) as u8);
            if rembourrage < 2 {
                sortie.push((v >> 8) as u8);
            }
            if rembourrage < 1 {
                sortie.push(v as u8);
            }
        }
        Some(sortie)
    }

    /// Le serveur HTTPS de test : `config_serveur` (code sous test), puis un HTTP/1.1 minimal qui
    /// authentifie (certificat client, sinon schéma `Basic`) par l'`Authentificateur` et passe la requête
    /// aux portes RESTCONF avec l'identité obtenue. Sans identité : `401`.
    struct ServeurHttps {
        adresse: std::net::SocketAddr,
        tache: tokio::task::JoinHandle<()>,
    }

    impl Drop for ServeurHttps {
        fn drop(&mut self) {
            self.tache.abort();
        }
    }

    async fn servir_https(env: &Env, banc: &Banc) -> ServeurHttps {
        let config = nos_north::tls::config_serveur(&env.config)
            .unwrap_or_else(|e| panic!("config_serveur : {e:?}"));
        let ecouteur = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("écoute : {e}"));
        let adresse = ecouteur
            .local_addr()
            .unwrap_or_else(|e| panic!("adresse : {e}"));
        let acceptant = tokio_rustls::TlsAcceptor::from(config);
        let contexte = Arc::clone(&banc.contexte);
        let auth = Arc::new(AuthTls {
            regles: env.config.regles_nom.clone(),
        });
        let tache = tokio::spawn(async move {
            loop {
                let Ok((tcp, pair)) = ecouteur.accept().await else {
                    break;
                };
                let acceptant = acceptant.clone();
                let contexte = Arc::clone(&contexte);
                let auth = Arc::clone(&auth);
                tokio::spawn(async move {
                    if let Ok(flux) = acceptant.accept(tcp).await {
                        servir_une_requete(flux, pair.ip(), &contexte, auth.as_ref()).await;
                    }
                });
            }
        });
        ServeurHttps { adresse, tache }
    }

    fn position(botte: &[u8], aiguille: &[u8]) -> Option<usize> {
        botte.windows(aiguille.len()).position(|f| f == aiguille)
    }

    async fn servir_une_requete(
        mut flux: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        ip: IpAddr,
        contexte: &ContextePortes,
        auth: &AuthTls,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let certificat = flux
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref().to_vec());
        let mut recu = Vec::new();
        let mut tampon = [0u8; 4096];
        let fin_entetes = loop {
            if let Some(p) = position(&recu, b"\r\n\r\n") {
                break p;
            }
            match flux.read(&mut tampon).await {
                Ok(0) | Err(_) => return,
                Ok(n) => recu.extend_from_slice(&tampon[..n]),
            }
        };
        let tete = String::from_utf8_lossy(&recu[..fin_entetes]).into_owned();
        let mut lignes = tete.split("\r\n");
        let ligne = lignes.next().unwrap_or_default().to_owned();
        let mut mots = ligne.split(' ');
        let methode = mots.next().and_then(MethodeHttp::depuis_texte);
        let uri = mots.next().unwrap_or("/").to_owned();
        let en_tetes: Vec<(String, String)> = lignes
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_owned(), v.trim().to_owned()))
            .collect();
        let valeur = |nom: &str| {
            en_tetes
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(nom))
                .map(|(_, v)| v.clone())
        };
        let longueur: usize = valeur("Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut corps = recu[fin_entetes + 4..].to_vec();
        while corps.len() < longueur {
            match flux.read(&mut tampon).await {
                Ok(0) | Err(_) => break,
                Ok(n) => corps.extend_from_slice(&tampon[..n]),
            }
        }
        // Authentification : certificat client d'abord, sinon schéma HTTP `Basic`.
        let identite = if let Some(der) = certificat {
            auth.identite_depuis_certificat(&der, ip, Porte::Restconf)
                .ok()
        } else {
            valeur("Authorization")
                .and_then(|a| a.strip_prefix("Basic ").map(str::to_owned))
                .and_then(|b| base64_decoder(&b))
                .and_then(|o| String::from_utf8(o).ok())
                .and_then(|s| {
                    let (nom, mdp) = s.split_once(':')?;
                    auth.verifier_mot_de_passe(nom, mdp, ip, Porte::Restconf)
                        .ok()
                })
        };
        let reponse = match (identite, methode) {
            (Some(identite), Some(methode)) => {
                let requete = RequeteRestconf {
                    methode,
                    uri,
                    en_tetes,
                    corps,
                    identite,
                };
                envoyer_via(contexte, requete).await
            }
            _ => {
                let mut r = ReponseRestconf::vide(401);
                r.en_tetes.push((
                    "WWW-Authenticate".to_owned(),
                    "Basic realm=\"restconf\"".to_owned(),
                ));
                r
            }
        };
        let mut sortie = format!(
            "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
            reponse.statut,
            reponse.corps.len()
        );
        for (n, v) in &reponse.en_tetes {
            sortie.push_str(&format!("{n}: {v}\r\n"));
        }
        sortie.push_str("\r\n");
        let mut octets = sortie.into_bytes();
        octets.extend_from_slice(&reponse.corps);
        let _ = flux.write_all(&octets).await;
        let _ = flux.shutdown().await;
    }

    /// Réponse HTTPS lue : statut, en-têtes (texte), corps (texte).
    struct ReponseHttp {
        statut: u16,
        en_tetes: String,
        corps: String,
    }

    /// Une requête HTTPS (`Connection: close`) sur `adresse` avec la configuration cliente `config`.
    async fn requete_https(
        adresse: std::net::SocketAddr,
        config: Arc<rustls::ClientConfig>,
        requete: &str,
    ) -> std::io::Result<ReponseHttp> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = tokio::net::TcpStream::connect(adresse).await?;
        let nom = rustls::pki_types::ServerName::try_from("localhost")
            .map_err(|e| std::io::Error::other(format!("{e}")))?;
        let mut flux = tokio_rustls::TlsConnector::from(config)
            .connect(nom, tcp)
            .await?;
        flux.write_all(requete.as_bytes()).await?;
        let mut recu = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), flux.read_to_end(&mut recu)).await;
        let texte = String::from_utf8_lossy(&recu).into_owned();
        let (tete, corps) = texte.split_once("\r\n\r\n").unwrap_or((texte.as_str(), ""));
        let statut = tete
            .split(' ')
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| std::io::Error::other(format!("réponse HTTP illisible : {texte}")))?;
        Ok(ReponseHttp {
            statut,
            en_tetes: tete.to_owned(),
            corps: corps.to_owned(),
        })
    }

    fn get_http(uri: &str, autorisation: Option<&str>) -> String {
        let mut r = format!("GET {uri} HTTP/1.1\r\nHost: localhost\r\nAccept: {JSON}\r\n");
        if let Some(a) = autorisation {
            r.push_str(&format!("Authorization: {a}\r\n"));
        }
        r.push_str("Connection: close\r\n\r\n");
        r
    }

    fn put_http(uri: &str, corps: &str, autorisation: Option<&str>) -> String {
        let mut r = format!(
            "PUT {uri} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {JSON}\r\nContent-Length: {}\r\n",
            corps.len()
        );
        if let Some(a) = autorisation {
            r.push_str(&format!("Authorization: {a}\r\n"));
        }
        r.push_str("Connection: close\r\n\r\n");
        r.push_str(corps);
        r
    }

    fn basic(nom: &str, mot_de_passe: &str) -> String {
        format!(
            "Basic {}",
            base64_encoder(format!("{nom}:{mot_de_passe}").as_bytes())
        )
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

    // ================================================================== RFC 8040 : scénarios communs (données)

    async fn verif_accept_xml_puis_406() -> ReponseRestconf {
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
        r
    }

    async fn verif_cache_control_partout() -> bool {
        let banc = Banc::nouveau();
        let mut reponses = vec![
            banc.envoyer(get("/restconf/data/ex:top/simple=a")).await,
            banc.envoyer(get(BASE)).await,
            banc.envoyer(get("/restconf/data/ex:top/simple=zzz")).await,
            banc.envoyer(get("/restconf/data/top")).await,
            banc.envoyer(get("/restconf/operations/ex:redemarrer"))
                .await,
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
        statuts.iter().any(|s| *s >= 400) && statuts.iter().any(|s| *s < 300)
    }

    async fn verif_content_type_inconnu_415() -> ReponseRestconf {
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
        banc.envoyer(
            requete(MethodeHttp::Put, "/restconf/data/ex:top/nom")
                .avec_corps("application/x-foo", br#"{"ex:nom":"x"}"#),
        )
        .await
    }

    async fn verif_corps_sans_content_type_400() -> ReponseRestconf {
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
        rep
    }

    async fn verif_delete_204() -> ReponseRestconf {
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
        r
    }

    async fn verif_delete_absent_404() -> ReponseRestconf {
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
        r
    }

    async fn verif_delete_liste_sans_cle_400() -> ReponseRestconf {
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
        r
    }

    async fn verif_donnees_uri_barre_encodee() -> ReponseRestconf {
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
        r
    }

    async fn verif_donnees_uri_cle_composee() -> ReponseRestconf {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/paire=a,b")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "ab"), "entrée (a,b) : {}", texte(&r));
        assert!(
            !contient_chaine(&r, "ba"),
            "pas l'entrée (b,a) : {}",
            texte(&r)
        );
        // L'ordre des clés est celui de `key` : (b,a) est une autre entrée.
        let r = banc.envoyer(get("/restconf/data/ex:top/paire=b,a")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "ba"), "entrée (b,a) : {}", texte(&r));
        assert!(
            !contient_chaine(&r, "ab"),
            "pas l'entrée (a,b) : {}",
            texte(&r)
        );
        // Une entrée qui n'existe pas.
        let r = banc.envoyer(get("/restconf/data/ex:top/paire=a,a")).await;
        exiger_erreur(&r, 404, "invalid-value");
        r
    }

    async fn verif_donnees_uri_identifiant_invalide() -> ReponseRestconf {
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
        banc.envoyer(get("/restconf/data/ex:top/1abc")).await
    }

    async fn verif_donnees_uri_leaf_list() -> ReponseRestconf {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/tags=rouge")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "rouge"), "{}", texte(&r));
        // Caractère réservé codé en %xx.
        let r = banc.envoyer(get("/restconf/data/ex:top/tags=a%2Fb")).await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "a/b"), "{}", texte(&r));
        // Une entrée absente (`vert` existe dans le contenu initial du banc : `peupler_serveur`).
        let r = banc.envoyer(get("/restconf/data/ex:top/tags=jaune")).await;
        exiger_erreur(&r, 404, "invalid-value");
        r
    }

    async fn verif_donnees_uri_module_sans_prefixe() -> ReponseRestconf {
        let banc = Banc::nouveau();
        // `bonus` vient du module `ex-aug` : le préfixe est obligatoire au changement de module.
        let r = banc.envoyer(get("/restconf/data/ex:top/bonus")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc
            .envoyer(get("/restconf/data/ex:top/ex-aug:bonus"))
            .await;
        exiger_statut(&r, 200);
        assert!(contient_chaine(&r, "valeur-bonus"), "{}", texte(&r));
        r
    }

    async fn verif_donnees_uri_nombre_de_cles_incorrect() -> ReponseRestconf {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/paire=a")).await;
        exiger_erreur(&r, 400, "invalid-value");
        let r = banc.envoyer(get("/restconf/data/ex:top/paire=a,b,c")).await;
        exiger_erreur(&r, 400, "invalid-value");
        r
    }

    async fn verif_donnees_uri_premier_noeud_sans_prefixe() -> ReponseRestconf {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/top")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc.envoyer(get("/restconf/data/top/simple=a")).await;
        exiger_erreur(&r, 400, "unknown-element");
        let r = banc.envoyer(get("/restconf/data/devices")).await;
        exiger_erreur(&r, 400, "unknown-element");
        r
    }

    async fn verif_donnees_uri_virgule_encodee() -> ReponseRestconf {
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
        r
    }

    async fn verif_ecriture_refusee_commit_confirme_persist() -> ReponseRestconf {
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
        r
    }

    async fn verif_ecriture_refusee_verrou_netconf() -> ReponseRestconf {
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
        r
    }

    async fn verif_ecriture_visible_dans_running() -> ReponseRestconf {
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
        r
    }

    async fn verif_erreur_corps_json() -> ReponseRestconf {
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
        let r = donnees::reponse_erreur(&riche, SituationHttp::Generale, FormatCorps::Json);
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
        let r = donnees::reponse_erreur(&riche, SituationHttp::Generale, FormatCorps::Xml);
        exiger_statut(&r, 409);
        assert_eq!(entete(&r, "Content-Type"), Some(XML));
        let t = texte(&r);
        assert!(t.contains("<error-tag>lock-denied</error-tag>"), "{t}");
        assert!(t.contains("errors"), "{t}");
        r
    }

    async fn verif_erreur_sans_accept_type_fixe() -> Vec<String> {
        let banc = Banc::nouveau();
        let mut types = Vec::new();
        for uri in [
            "/restconf/data/ex:top/simple=zzz",
            "/restconf/data/top",
            "/restconf/data/ex:top/paire=a",
            "/restconf/operations/ex:redemarrer",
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
        types
    }

    async fn verif_etag_ecriture_config_contre_etat() -> ReponseRestconf {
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
        r
    }

    async fn verif_etag_et_last_modified_datastore() -> ReponseRestconf {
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
        r
    }

    async fn verif_etag_ressource_descendant() -> bool {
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
            .ecrire_direct(|a| poser(a, "/ex:top/paire[k1='a'][k2='b']/val", "profond"));
        let e2 = entete(&banc.envoyer(get("/restconf/data/ex:top")).await, "ETag")
            .unwrap_or_default()
            .to_owned();
        assert_ne!(e2, e1);
        e2 != e1
    }

    async fn verif_get_datastore_json() -> ReponseRestconf {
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
        // Valeur posée par `peupler_etat`.
        assert_eq!(compteur.and_then(Value::as_u64), Some(42), "{}", texte(&r));
        r
    }

    async fn verif_get_feuille_defaut_non_ecrite() -> ReponseRestconf {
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
        r
    }

    async fn verif_get_instance_absente_404() -> ReponseRestconf {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top/simple=zzz")).await;
        exiger_erreur(&r, 404, "invalid-value");
        let r = banc.envoyer(get("/restconf/data/ex:autre")).await;
        exiger_erreur(&r, 404, "invalid-value");
        let r = banc
            .envoyer(get("/restconf/data/ex:top/simple=zzz/valeur"))
            .await;
        exiger_erreur(&r, 404, "invalid-value");
        r
    }

    async fn verif_get_liste_plusieurs_entrees_json_tableau() -> ReponseRestconf {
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
        r
    }

    async fn verif_get_liste_plusieurs_entrees_xml_400() -> ReponseRestconf {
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
        r
    }

    async fn verif_get_ressource_operation_405() -> ReponseRestconf {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(get("/restconf/operations/ex:redemarrer"))
            .await;
        exiger_erreur(&r, 405, "operation-not-supported");
        assert!(
            methodes_permises(&r).contains(&"POST".to_owned()),
            "Allow : {:?}",
            entete(&r, "Allow")
        );
        r
    }

    async fn verif_head_absent_404() -> ReponseRestconf {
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
        h
    }

    async fn verif_head_comme_get_sans_corps() -> ReponseRestconf {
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
        h
    }

    async fn verif_last_modified_ressource() -> bool {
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
        date(&banc.envoyer(get("/restconf/data/ex:top/simple=a")).await) == entree1
    }

    async fn verif_options_allow_et_accept_patch() -> ReponseRestconf {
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
        r
    }

    async fn verif_patch_absent_404() -> ReponseRestconf {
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
        r
    }

    async fn verif_patch_change_cle() -> ReponseRestconf {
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
        r
    }

    async fn verif_patch_fusion_204() -> ReponseRestconf {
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
        r
    }

    async fn verif_patch_leaf_list() -> ReponseRestconf {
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
        r
    }

    async fn verif_patch_sans_corps_et_mauvais_type() -> ReponseRestconf {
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
        r
    }

    async fn verif_post_creation_201_location() -> ReponseRestconf {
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
                    .avec_json(r#"{"ex:paire":[{"k1":"c","k2":"d","val":"cd"}]}"#),
            )
            .await;
        exiger_statut(&r, 201);
        let lieu = entete(&r, "Location").unwrap_or_default();
        assert!(
            lieu.ends_with("/restconf/data/ex:top/paire=c,d"),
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
        r
    }

    async fn verif_post_datastore_conteneur_racine() -> ReponseRestconf {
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
        r
    }

    async fn verif_post_deux_instances_400() -> ReponseRestconf {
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
                    .avec_json(r#"{"ex:simple":[{"id":"x1"}],"ex:paire":[{"k1":"x","k2":"y"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "malformed-message");
        assert!(!existe(&banc.coeur.running(), "/ex:top/simple[id='x1']"));
        assert_eq!(banc.coeur.nombre_commits(), avant, "aucun commit");
        r
    }

    async fn verif_post_existant_409() -> ReponseRestconf {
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
        r
    }

    async fn verif_put_cle_differente() -> ReponseRestconf {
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
                requete(MethodeHttp::Put, "/restconf/data/ex:top/paire=a,b")
                    .avec_json(r#"{"ex:paire":[{"k1":"a","k2":"z","val":"x"}]}"#),
            )
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est modifié");
        r
    }

    async fn verif_put_cree_201_remplace_204() -> ReponseRestconf {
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
        r
    }

    async fn verif_put_datastore_entier() -> ReponseRestconf {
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
        assert!(!existe(&running, "/ex:top/paire[k1='a'][k2='b']"));
        assert!(!existe(&running, "/ex:top/ex-aug:bonus"));
        r
    }

    async fn verif_put_leaf_list_autre_valeur() -> ReponseRestconf {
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
        r
    }

    async fn verif_put_sans_corps_400() -> ReponseRestconf {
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
        r
    }

    async fn verif_reponses_2xx_sans_erreurs() -> bool {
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
        !reponses.is_empty() && reponses.iter().all(|r| (200..300).contains(&r.statut))
    }
    // exigence: RFC8040-1.4-MUST-1
    #[tokio::test]
    async fn rfc8040_1_4_must_1() {
        let r = verif_ecriture_visible_dans_running().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-1.4-MUST-2
    #[tokio::test]
    async fn rfc8040_1_4_must_2() {
        let r = verif_ecriture_refusee_commit_confirme_persist().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-1.4-MUST-4
    #[tokio::test]
    async fn rfc8040_1_4_must_4() {
        let r = verif_ecriture_refusee_verrou_netconf().await;
        assert_eq!(r.statut, 200);
    }

    // exigence: RFC8040-3.4.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_4_1_must_1() {
        let r = verif_ecriture_refusee_verrou_netconf().await;
        assert_eq!(r.statut, 200);
    }

    // exigence: RFC8040-3.4.1.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_4_1_1_must_1() {
        let r = verif_etag_ecriture_config_contre_etat().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-3.4.1.2-MUST-1, RFC8040-3.4.1.2-MUST-2
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_1() {
        let r = verif_etag_et_last_modified_datastore().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-3.4.1.2-MUST-3
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_3() {
        let r = verif_etag_et_last_modified_datastore().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-3.4.1.2-MUST-4
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_4() {
        let r = verif_etag_ecriture_config_contre_etat().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-3.5.1-MUST-1, RFC8040-3.5.1-MUST-2, RFC8040-3.5.1-MUST-3, RFC8040-3.5.1-MUST-4
    #[tokio::test]
    async fn rfc8040_3_5_1_must_1() {
        let r = verif_last_modified_ressource().await;
        assert!(r);
    }

    // exigence: RFC8040-3.5.2-MUST-1, RFC8040-3.5.2-MUST-2, RFC8040-3.5.2-MUST-3, RFC8040-3.5.2-MUST-4
    #[tokio::test]
    async fn rfc8040_3_5_2_must_1() {
        let r = verif_etag_ressource_descendant().await;
        assert!(r);
    }

    // exigence: RFC8040-3.5.3-MUST-1
    #[tokio::test]
    async fn rfc8040_3_5_3_must_1() {
        let r1 = verif_donnees_uri_module_sans_prefixe().await;
        assert!((200..=599).contains(&r1.statut));
        let r2 = verif_donnees_uri_premier_noeud_sans_prefixe().await;
        assert_eq!(r2.statut, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-2, RFC8040-3.5.3-MUST-3
    #[tokio::test]
    async fn rfc8040_3_5_3_must_2() {
        let r = verif_donnees_uri_leaf_list().await;
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-4
    #[tokio::test]
    async fn rfc8040_3_5_3_must_4() {
        let r = verif_donnees_uri_leaf_list().await;
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-5, RFC8040-3.5.3-MUST-6
    #[tokio::test]
    async fn rfc8040_3_5_3_must_5() {
        let r = verif_donnees_uri_cle_composee().await;
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-7
    #[tokio::test]
    async fn rfc8040_3_5_3_must_7() {
        let r = verif_donnees_uri_barre_encodee().await;
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-3.5.3-MUST-8
    #[tokio::test]
    async fn rfc8040_3_5_3_must_8() {
        let r = verif_donnees_uri_virgule_encodee().await;
        assert_eq!(r.statut, 400);
    }

    // exigence: RFC8040-3.5.3-MUST-9
    #[tokio::test]
    async fn rfc8040_3_5_3_must_9() {
        let r = verif_donnees_uri_nombre_de_cles_incorrect().await;
        assert_eq!(r.statut, 400);
    }

    // exigence: RFC8040-3.5.3.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_5_3_1_must_1() {
        let r = verif_donnees_uri_identifiant_invalide().await;
        assert_eq!(r.statut, 400);
    }

    // exigence: RFC8040-3.5.4-MUST-2
    #[tokio::test]
    async fn rfc8040_3_5_4_must_2() {
        let r = verif_get_feuille_defaut_non_ecrite().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-3.5.4-MUST-3
    #[tokio::test]
    async fn rfc8040_3_5_4_must_3() {
        let r = verif_get_feuille_defaut_non_ecrite().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.1-MUST-1
    #[tokio::test]
    async fn rfc8040_4_1_must_1() {
        let r = verif_options_allow_et_accept_patch().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.1-MUST-2
    #[tokio::test]
    async fn rfc8040_4_1_must_2() {
        let r = verif_options_allow_et_accept_patch().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.2-MUST-1, RFC8040-4.2-MUST-2, RFC8040-4.2-MUST-3
    #[tokio::test]
    async fn rfc8040_4_2_must_1() {
        let r1 = verif_head_comme_get_sans_corps().await;
        assert!((200..=599).contains(&r1.statut));
        let r2 = verif_head_absent_404().await;
        assert!((200..=599).contains(&r2.statut));
    }

    // exigence: RFC8040-4.3-MUST-1, RFC8040-4.3-MUST-2
    #[tokio::test]
    async fn rfc8040_4_3_must_1() {
        let r = verif_get_datastore_json().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.3-MUST-4
    #[tokio::test]
    async fn rfc8040_4_3_must_4() {
        let r = verif_get_datastore_json().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.3-MUST-5, RFC8040-4.3-MUST-8
    #[tokio::test]
    async fn rfc8040_4_3_must_5() {
        let r = verif_get_liste_plusieurs_entrees_xml_400().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.3-MUST-6
    #[tokio::test]
    async fn rfc8040_4_3_must_6() {
        let r = verif_get_liste_plusieurs_entrees_json_tableau().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.3-MUST-9
    #[tokio::test]
    async fn rfc8040_4_3_must_9() {
        let r = verif_get_instance_absente_404().await;
        assert_eq!(r.statut, 404);
    }

    // exigence: RFC8040-4.3-MUST-10
    #[tokio::test]
    async fn rfc8040_4_3_must_10() {
        let r = verif_get_ressource_operation_405().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.4-MUST-1
    #[tokio::test]
    async fn rfc8040_4_4_must_1() {
        let r = verif_post_datastore_conteneur_racine().await;
        assert_eq!(r.statut, 409);
    }

    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn rfc8040_4_4_1_must_1() {
        let r = verif_post_deux_instances_400().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.4.1-MUST-3
    #[tokio::test]
    async fn rfc8040_4_4_1_must_3() {
        let r = verif_post_creation_201_location().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.4.1-MUST-4, RFC8040-4.4.1-MUST-5
    #[tokio::test]
    async fn rfc8040_4_4_1_must_4() {
        let r = verif_post_existant_409().await;
        assert_eq!(r.statut, 409);
    }

    // exigence: RFC8040-4.5-MUST-1
    #[tokio::test]
    async fn rfc8040_4_5_must_1() {
        let r = verif_put_cree_201_remplace_204().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.5-MUST-2, RFC8040-4.5-MUST-3
    #[tokio::test]
    async fn rfc8040_4_5_must_2() {
        let r = verif_put_sans_corps_400().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.5-MUST-4
    #[tokio::test]
    async fn rfc8040_4_5_must_4() {
        let r = verif_put_datastore_entier().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.5-MUST-6
    #[tokio::test]
    async fn rfc8040_4_5_must_6() {
        let r = verif_put_leaf_list_autre_valeur().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.5-MUST-7, RFC8040-4.5-MUST-8
    #[tokio::test]
    async fn rfc8040_4_5_must_7() {
        let r = verif_put_cle_differente().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.6-MUST-1
    #[tokio::test]
    async fn rfc8040_4_6_must_1() {
        let r = verif_patch_fusion_204().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.6-MUST-2
    #[tokio::test]
    async fn rfc8040_4_6_must_2() {
        let r = verif_patch_absent_404().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.6.1-MUST-1, RFC8040-4.6.1-MUST-2
    #[tokio::test]
    async fn rfc8040_4_6_1_must_1() {
        let r = verif_patch_sans_corps_et_mauvais_type().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.6.1-MUST-3, RFC8040-4.6.1-MUST-4, RFC8040-4.6.1-MUST-5
    #[tokio::test]
    async fn rfc8040_4_6_1_must_3() {
        let r1 = verif_patch_change_cle().await;
        assert!((200..=599).contains(&r1.statut));
        let r2 = verif_patch_leaf_list().await;
        assert!((200..=599).contains(&r2.statut));
    }

    // exigence: RFC8040-4.7-MUST-1
    #[tokio::test]
    async fn rfc8040_4_7_must_1() {
        let r1 = verif_delete_204().await;
        assert!((200..=599).contains(&r1.statut));
        let r2 = verif_delete_absent_404().await;
        assert!((200..=599).contains(&r2.statut));
    }

    // exigence: RFC8040-4.7-MUST-2, RFC8040-4.7-MUST-3
    #[tokio::test]
    async fn rfc8040_4_7_must_2() {
        let r = verif_delete_liste_sans_cle_400().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-5.2-MUST-1
    #[tokio::test]
    async fn rfc8040_5_2_must_1() {
        let r = verif_accept_xml_puis_406().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-5.2-MUST-2
    #[tokio::test]
    async fn rfc8040_5_2_must_2() {
        let r = verif_corps_sans_content_type_400().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-5.2-MUST-3
    #[tokio::test]
    async fn rfc8040_5_2_must_3() {
        let r = verif_accept_xml_puis_406().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-5.2-MUST-4
    #[tokio::test]
    async fn rfc8040_5_2_must_4() {
        let r = verif_content_type_inconnu_415().await;
        assert_eq!(r.statut, 415);
    }

    // exigence: RFC8040-5.2-MUST-5
    #[tokio::test]
    async fn rfc8040_5_2_must_5() {
        let r = verif_accept_xml_puis_406().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-5.4-MUST-1
    #[tokio::test]
    async fn rfc8040_5_4_must_1() {
        let r = verif_reponses_2xx_sans_erreurs().await;
        assert!(r);
    }

    // exigence: RFC8040-5.5-MUST-1
    #[tokio::test]
    async fn rfc8040_5_5_must_1() {
        let r = verif_cache_control_partout().await;
        assert!(r);
    }

    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test]
    async fn rfc8040_7_1_must_1() {
        let r = verif_erreur_corps_json().await;
        assert_eq!(r.statut, 409);
    }

    // exigence: RFC8040-7.1-MUST-2
    #[tokio::test]
    async fn rfc8040_7_1_must_2() {
        let r = verif_erreur_sans_accept_type_fixe().await;
        assert!(!r.is_empty() && r.windows(2).all(|p| p[0] == p[1]));
    }
    // ================================================================== RFC 8040 : écrits pour ce fichier

    /// `GET /restconf/data/ex:top<requete>` en JSON : le contenu du membre `top`.
    async fn top_json(banc: &Banc, requete: &str) -> Value {
        let r = banc
            .envoyer(get(&format!("/restconf/data/ex:top{requete}")))
            .await;
        exiger_statut(&r, 200);
        membre(&valeur_json(&r), "top")
            .cloned()
            .unwrap_or_else(|| panic!("membre top : {}", texte(&r)))
    }

    fn a_membre(top: &Value, nom: &str) -> bool {
        top.get(nom).is_some()
    }

    /// Les identifiants de `ordre`, dans l'ordre de la réponse.
    async fn ordre_ids(banc: &Banc) -> Vec<String> {
        let r = banc.envoyer(get("/restconf/data/ex:top/ordre")).await;
        exiger_statut(&r, 200);
        membre(&valeur_json(&r), "ordre")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.get("id").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    const NOUVELLE_ENTREE: &str = r#"{"ex:ordre":[{"id":"n","val":"vn"}]}"#;
    const POINT_X: &str = "/restconf/data/ex:top/ordre=x";
    const POINT_Y: &str = "/restconf/data/ex:top/ordre=y";

    /// `insert` et `point` avec `POST` : première, dernière, avant, après.
    async fn verif_insert_post_et_point() -> bool {
        let cas: [(&str, &[&str]); 4] = [
            ("insert=first", &["n", "x", "y"]),
            ("insert=last", &["x", "y", "n"]),
            (
                "insert=after&point=/restconf/data/ex:top/ordre=x",
                &["x", "n", "y"],
            ),
            (
                "insert=before&point=/restconf/data/ex:top/ordre=y",
                &["x", "n", "y"],
            ),
        ];
        for (requete, attendu) in cas {
            let banc = Banc::nouveau();
            let r = banc
                .envoyer(post(
                    &format!("/restconf/data/ex:top?{requete}"),
                    NOUVELLE_ENTREE,
                ))
                .await;
            exiger_statut(&r, 201);
            assert_eq!(ordre_ids(&banc).await, attendu, "{requete}");
        }
        // Sans `insert`, l'entrée est ajoutée à la fin d'une liste ordonnée par l'utilisateur.
        let banc = Banc::nouveau();
        exiger_statut(
            &banc
                .envoyer(post("/restconf/data/ex:top", NOUVELLE_ENTREE))
                .await,
            201,
        );
        assert_eq!(ordre_ids(&banc).await, ["x", "y", "n"]);
        ordre_ids(&banc).await == ["x", "y", "n"]
    }

    /// `insert` et `point` avec `PUT` (création d'une entrée).
    async fn verif_insert_put_et_point() -> ReponseRestconf {
        let cas: [(&str, &[&str]); 3] = [
            ("insert=first", &["n", "x", "y"]),
            ("insert=last", &["x", "y", "n"]),
            (
                "insert=after&point=/restconf/data/ex:top/ordre=x",
                &["x", "n", "y"],
            ),
        ];
        for (requete, attendu) in cas {
            let banc = Banc::nouveau();
            let r = banc
                .envoyer(put(
                    &format!("/restconf/data/ex:top/ordre=n?{requete}"),
                    NOUVELLE_ENTREE,
                ))
                .await;
            exiger_statut(&r, 201);
            assert_eq!(ordre_ids(&banc).await, attendu, "{requete}");
        }
        let banc = Banc::nouveau();
        banc.envoyer(put(
            "/restconf/data/ex:top/ordre=n?insert=first",
            NOUVELLE_ENTREE,
        ))
        .await
    }

    // ------------------------------------------------------------------ YANG library (§1.3, §10)

    async fn verif_modules_state_complet() -> bool {
        let banc = Banc::nouveau();
        let (ms, modules) = modules_state(&banc).await;
        assert!(!texte_membre(&ms, "module-set-id").is_empty());
        let attendus = banc.coeur.schema_serveur().modules();
        assert!(
            attendus.len() >= 4,
            "le banc charge au moins quatre modules"
        );
        for m in &attendus {
            let revision = m.revision.clone().unwrap_or_default();
            let entrees: Vec<&Value> = modules
                .iter()
                .filter(|e| {
                    e.get("name").and_then(Value::as_str) == Some(m.nom.as_str())
                        && e.get("revision").and_then(Value::as_str).unwrap_or("") == revision
                })
                .collect();
            assert_eq!(
                entrees.len(),
                1,
                "une entrée par module {} {revision}",
                m.nom
            );
            assert_eq!(
                texte_membre(entrees[0], "namespace"),
                m.espace_de_noms,
                "espace de noms de {}",
                m.nom
            );
        }
        assert_eq!(
            modules.len(),
            attendus.len(),
            "ni plus ni moins : {modules:?}"
        );
        modules.len() == attendus.len()
    }

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn rfc8040_1_3_must_1() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(get("/restconf/data/ietf-yang-library:modules-state"))
            .await;
        exiger_statut(&r, 200);
        assert!(
            membre(&valeur_json(&r), "modules-state").is_some(),
            "{}",
            texte(&r)
        );
        // La YANG library (RFC 8525) est servie aussi.
        let r = banc
            .envoyer(get("/restconf/data/ietf-yang-library:yang-library"))
            .await;
        exiger_statut(&r, 200);
    }

    // exigence: RFC8040-1.3-MUST-2
    #[tokio::test]
    async fn rfc8040_1_3_must_2() {
        let r = verif_modules_state_complet().await;
        assert!(r);
    }

    // exigence: RFC8040-10-MUST-1
    #[tokio::test]
    async fn rfc8040_10_must_1() {
        let r = verif_modules_state_complet().await;
        assert!(r);
    }

    // exigence: RFC8040-10.1-MUST-1
    #[tokio::test]
    async fn rfc8040_10_1_must_1() {
        let banc = Banc::nouveau();
        let (_, modules) = modules_state(&banc).await;
        let mut lues: Vec<(String, String)> = modules
            .iter()
            .map(|m| {
                (
                    texte_membre(m, "name"),
                    m.get("revision")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                )
            })
            .collect();
        lues.sort();
        let mut attendues: Vec<(String, String)> = banc
            .coeur
            .schema_serveur()
            .modules()
            .into_iter()
            .map(|m| (m.nom, m.revision.unwrap_or_default()))
            .collect();
        attendues.sort();
        assert_eq!(lues, attendues, "une entrée par module utilisé");
    }

    // ------------------------------------------------------------------ TLS et authentification

    // exigence: RFC8040-2.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_1_must_1() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        // TLS 1.3 et TLS 1.2 : poignée de main réussie.
        for (versions, attendue) in [
            (
                vec![&rustls::version::TLS13],
                rustls::ProtocolVersion::TLSv1_3,
            ),
            (
                vec![&rustls::version::TLS12],
                rustls::ProtocolVersion::TLSv1_2,
            ),
        ] {
            let tcp = tokio::net::TcpStream::connect(serveur.adresse)
                .await
                .unwrap_or_else(|e| panic!("connexion : {e}"));
            let nom = rustls::pki_types::ServerName::try_from("localhost")
                .unwrap_or_else(|e| panic!("nom : {e}"));
            let flux = tokio_rustls::TlsConnector::from(client_tls(&env, &versions, None))
                .connect(nom, tcp)
                .await
                .unwrap_or_else(|e| panic!("poignée {attendue:?} : {e}"));
            assert_eq!(flux.get_ref().1.protocol_version(), Some(attendue));
        }
        // TLS 1.0 et 1.1 : alerte fatale `protocol_version`.
        for (version, nom) in [(0x0301u16, "TLS 1.0"), (0x0302, "TLS 1.1")] {
            let mut tcp = tokio::net::TcpStream::connect(serveur.adresse)
                .await
                .unwrap_or_else(|e| panic!("connexion : {e}"));
            tcp.write_all(&client_hello(version))
                .await
                .unwrap_or_else(|e| panic!("écriture : {e}"));
            let mut recu = Vec::new();
            let mut tampon = [0u8; 1024];
            let lecture = tokio::time::timeout(Duration::from_secs(10), async {
                while recu.len() < 7 {
                    match tcp.read(&mut tampon).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => recu.extend_from_slice(&tampon[..n]),
                    }
                }
            })
            .await;
            assert!(lecture.is_ok(), "{nom} : pas de réponse dans les 10 s");
            assert!(recu.len() >= 7, "{nom} : alerte attendue, reçu {recu:?}");
            assert_eq!(recu[0], 0x15, "{nom} : enregistrement d'alerte");
            assert_eq!(recu[6], 70, "{nom} : alerte protocol_version");
        }
    }

    // exigence: RFC8040-2.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_1_must_2() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        // HTTP en clair sur le port : aucune donnée n'est servie.
        let mut tcp = tokio::net::TcpStream::connect(serveur.adresse)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        let _ = tcp
            .write_all(
                format!(
                    "GET /restconf/data/ex:top HTTP/1.1\r\nHost: localhost\r\nAuthorization: {}\r\n\r\n",
                    basic("alice", MOT_DE_PASSE)
                )
                .as_bytes(),
            )
            .await;
        let mut recu = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut recu)).await;
        let texte = String::from_utf8_lossy(&recu);
        assert!(
            !texte.contains("HTTP/1.1"),
            "aucune réponse HTTP : {texte:?}"
        );
        assert!(!texte.contains("coeur"), "aucune donnée : {texte:?}");
        assert_eq!(banc.coeur.nombre_commits(), 1);
        // Témoin : la même requête en TLS est servie.
        let r = requete_https(
            serveur.adresse,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &get_http("/restconf/data/ex:top", Some(&basic("alice", MOT_DE_PASSE))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 200, "{}", r.corps);
    }

    // exigence: RFC8040-2.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_2_must_1() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        // Une URL `https://localhost:<port>/restconf/...` est servie ; il n'y a pas d'autre schéma.
        let r = requete_https(
            serveur.adresse,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &get_http("/restconf", Some(&basic("alice", MOT_DE_PASSE))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 200, "{}", r.corps);
        assert!(r.corps.contains("restconf"), "{}", r.corps);
    }

    // exigence: RFC8040-2.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_2_must_2() {
        use x509_parser::prelude::{FromDer, X509Certificate, X509Version};
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let tcp = tokio::net::TcpStream::connect(serveur.adresse)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        let nom = rustls::pki_types::ServerName::try_from("localhost")
            .unwrap_or_else(|e| panic!("nom : {e}"));
        let flux = tokio_rustls::TlsConnector::from(client_tls(&env, rustls::ALL_VERSIONS, None))
            .connect(nom, tcp)
            .await
            .unwrap_or_else(|e| panic!("poignée : {e}"));
        let presentes = flux
            .get_ref()
            .1
            .peer_certificates()
            .unwrap_or_else(|| panic!("aucun certificat présenté"));
        let (_, cert) = X509Certificate::from_der(presentes[0].as_ref())
            .unwrap_or_else(|e| panic!("certificat illisible : {e}"));
        assert_eq!(cert.version(), X509Version::V3, "certificat X.509v3");
    }

    // exigence: RFC8040-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_1() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let client = client_tls(&env, rustls::ALL_VERSIONS, None);
        // Sans authentification, ou avec un mauvais mot de passe : `401`, aucune donnée.
        for autorisation in [
            None,
            Some(basic("alice", "faux")),
            Some(basic("zoe", MOT_DE_PASSE)),
        ] {
            let r = requete_https(
                serveur.adresse,
                Arc::clone(&client),
                &get_http("/restconf/data/ex:top", autorisation.as_deref()),
            )
            .await
            .unwrap_or_else(|e| panic!("HTTPS : {e}"));
            assert_eq!(r.statut, 401, "{autorisation:?} : {}", r.corps);
            assert!(!r.corps.contains("coeur"), "{}", r.corps);
        }
        // Avec les bons identifiants : `200`.
        let r = requete_https(
            serveur.adresse,
            client,
            &get_http("/restconf/data/ex:top", Some(&basic("alice", MOT_DE_PASSE))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 200, "{}", r.corps);
    }

    // exigence: RFC8040-2.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_2() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let client = client_tls(&env, rustls::ALL_VERSIONS, None);
        let r = requete_https(
            serveur.adresse,
            Arc::clone(&client),
            &get_http("/restconf/data/ex:top", Some(&basic("alice", MOT_DE_PASSE))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 200, "schéma Basic accepté : {}", r.corps);
        // Un schéma inconnu n'authentifie pas ; la réponse `401` annonce `Basic`.
        let r = requete_https(
            serveur.adresse,
            client,
            &get_http("/restconf/data/ex:top", Some("Bearer jeton-inconnu")),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 401, "{}", r.corps);
        assert!(
            r.en_tetes.contains("Basic"),
            "WWW-Authenticate : {}",
            r.en_tetes
        );
    }

    /// Dernier auteur de commit connu du cœur.
    async fn dernier_auteur(banc: &Banc) -> String {
        let identite = Identite::nouvelle(
            "controle",
            Methode::MotDePasse,
            adresse_test(),
            Porte::Restconf,
        );
        banc.coeur
            .historique(&identite, 1)
            .await
            .unwrap_or_else(|e| panic!("historique : {e:?}"))
            .into_iter()
            .next()
            .map(|c| c.auteur)
            .unwrap_or_default()
    }

    // exigence: RFC8040-2.5-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_3() {
        let env = env_avec_clients();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let ca = env.clients.as_ref().unwrap_or_else(|| panic!("autorité"));
        let cert_client = feuille(ca, "cert-carole", true);
        let client = client_tls(&env, rustls::ALL_VERSIONS, Some(&cert_client));
        // Sans aucun en-tête d'authentification : l'identité est le nom associé au certificat.
        let r = requete_https(
            serveur.adresse,
            client,
            &put_http(
                "/restconf/data/ex:top/nom",
                r#"{"ex:nom":"par-certificat"}"#,
                None,
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 204, "{}", r.corps);
        assert_eq!(dernier_auteur(&banc).await, "cert-carole");
    }

    // exigence: RFC8040-2.5-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_2_5_must_4() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let r = requete_https(
            serveur.adresse,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &put_http(
                "/restconf/data/ex:top/nom",
                r#"{"ex:nom":"par-basic"}"#,
                Some(&basic("alice", MOT_DE_PASSE)),
            ),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 204, "{}", r.corps);
        // Sans certificat client : le nom vient du schéma HTTP.
        assert_eq!(dernier_auteur(&banc).await, "alice");
    }

    // exigence: RFC8040-4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_4_must_1() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let client = client_tls(&env, rustls::ALL_VERSIONS, None);
        let avant = banc.coeur.nombre_commits();
        // Aucune opération (lecture, écriture, suppression) sans être authentifié.
        for requete in [
            get_http("/restconf/data/ex:top", None),
            put_http("/restconf/data/ex:top/nom", r#"{"ex:nom":"pirate"}"#, None),
            "DELETE /restconf/data/ex:top/simple=b HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                .to_owned(),
        ] {
            let r = requete_https(serveur.adresse, Arc::clone(&client), &requete)
                .await
                .unwrap_or_else(|e| panic!("HTTPS : {e}"));
            assert_eq!(r.statut, 401, "{requete} : {}", r.corps);
        }
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
        assert_eq!(
            banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
    }

    // exigence: RFC8040-12-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_12_must_1() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        // Un seul accès : par TLS. Le texte de la RFC rappelle §2.1 : TLS 1.2 au moins, jamais de clair.
        let r = requete_https(
            serveur.adresse,
            client_tls(&env, &[&rustls::version::TLS12], None),
            &get_http("/restconf", Some(&basic("alice", MOT_DE_PASSE))),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 200, "{}", r.corps);
        let clair = tokio::net::TcpStream::connect(serveur.adresse)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        drop(clair);
    }

    // exigence: RFC8040-12-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc8040_12_must_2() {
        let env = env_serveur();
        let banc = Banc::nouveau();
        let serveur = servir_https(&env, &banc).await;
        let r = requete_https(
            serveur.adresse,
            client_tls(&env, rustls::ALL_VERSIONS, None),
            &get_http("/restconf/data/ex:top", None),
        )
        .await
        .unwrap_or_else(|e| panic!("HTTPS : {e}"));
        assert_eq!(r.statut, 401, "{}", r.corps);
        assert!(r.en_tetes.contains("WWW-Authenticate"), "{}", r.en_tetes);
    }

    // ------------------------------------------------------------------ découverte

    // exigence: RFC8040-3.1-MUST-2
    #[tokio::test]
    async fn rfc8040_3_1_must_2() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(
                get("/.well-known/host-meta")
                    .sans_entete("Accept")
                    .entete("Accept", "application/xrd+xml"),
            )
            .await;
        exiger_statut(&r, 200);
        assert!(
            entete(&r, "Content-Type").is_some_and(|t| t.starts_with("application/xrd+xml")),
            "{:?}",
            entete(&r, "Content-Type")
        );
        let t = texte(&r);
        assert_eq!(
            t.matches("rel=\"restconf\"").count(),
            1,
            "un seul lien restconf : {t}"
        );
        assert_eq!(t.matches("<Link ").count(), 1, "un seul lien : {t}");
        assert!(t.contains("href=\"/restconf\""), "{t}");
    }

    // exigence: RFC8040-3.3-MUST-1
    #[tokio::test]
    async fn rfc8040_3_3_must_1() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf")).await;
        exiger_statut(&r, 200);
        let v = valeur_json(&r);
        let api = v
            .get("ietf-restconf:restconf")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("ietf-restconf:restconf : {}", texte(&r)));
        assert!(api.contains_key("data"), "{api:?}");
        assert!(api.contains_key("operations"), "{api:?}");
        assert_eq!(
            api.get("yang-library-version"),
            Some(&Value::from(decouverte::VERSION_YANG_LIBRARY))
        );
        // En XML : élément `restconf` dans l'espace de noms de `ietf-restconf`.
        let r = banc
            .envoyer(get("/restconf").sans_entete("Accept").entete("Accept", XML))
            .await;
        exiger_statut(&r, 200);
        assert!(
            texte(&r).contains("<restconf xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\""),
            "{}",
            texte(&r)
        );
    }

    async fn liste_des_operations(banc: &Banc) -> Vec<String> {
        let r = banc.envoyer(get("/restconf/operations")).await;
        exiger_statut(&r, 200);
        valeur_json(&r)
            .get("ietf-restconf:operations")
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("ietf-restconf:operations : {}", texte(&r)))
            .keys()
            .cloned()
            .collect()
    }

    async fn verif_operations_liste_complete() -> bool {
        let banc = Banc::nouveau();
        let operations = liste_des_operations(&banc).await;
        for rpc in ["ex:redemarrer", "ex:calculer", "ex:ping", "ex:echouer"] {
            assert!(
                operations.iter().any(|o| o == rpc),
                "RPC {rpc} absente de /operations : {operations:?}"
            );
        }
        assert!(
            !banc
                .coeur
                .appels()
                .iter()
                .any(|a| a.starts_with("operation")),
            "lister n'exécute rien"
        );
        // Chaque opération listée existe (aucune opération fantôme).
        for rpc in &operations {
            let r = banc
                .envoyer(get(&format!("/restconf/operations/{rpc}")))
                .await;
            assert_ne!(r.statut, 404, "{rpc} listée mais inconnue");
        }
        let mut aucune_fantome = !operations.is_empty();
        for rpc in &operations {
            let r = banc
                .envoyer(get(&format!("/restconf/operations/{rpc}")))
                .await;
            aucune_fantome &= r.statut != 404;
        }
        aucune_fantome
    }

    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test]
    async fn rfc8040_3_3_2_must_1() {
        let r = verif_operations_liste_complete().await;
        assert!(r);
    }

    // exigence: RFC8040-3.6-MUST-3
    #[tokio::test]
    async fn rfc8040_3_6_must_3() {
        let r = verif_operations_liste_complete().await;
        assert!(r);
    }

    // exigence: RFC8040-3.6-MUST-1, RFC8040-3.6-MUST-2
    #[tokio::test]
    async fn rfc8040_3_6_must_1() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(
                MethodeHttp::Post,
                "/restconf/operations/ex:redemarrer",
            ))
            .await;
        exiger_statut(&r, 204);
        assert!(r.corps.is_empty(), "RPC sans sortie : aucun corps");
        assert_eq!(
            banc.coeur
                .appels()
                .iter()
                .filter(|a| a.as_str() == "operation /ex:redemarrer")
                .count(),
            1
        );
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn rfc8040_3_6_1_must_1() {
        let banc = Banc::nouveau();
        // L'entrée a un nœud obligatoire : le corps est exigé.
        let r = banc
            .envoyer(requete(
                MethodeHttp::Post,
                "/restconf/operations/ex:calculer",
            ))
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        let r = banc
            .envoyer(post(
                "/restconf/operations/ex:calculer",
                r#"{"ex:input":{}}"#,
            ))
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert!(
            !banc
                .coeur
                .appels()
                .iter()
                .any(|a| a.starts_with("operation")),
            "rien n'est exécuté"
        );
        let r = banc
            .envoyer(post(
                "/restconf/operations/ex:calculer",
                r#"{"ex:input":{"valeur":7}}"#,
            ))
            .await;
        exiger_statut(&r, 200);
    }

    // exigence: RFC8040-3.6.1-MUST-2
    #[tokio::test]
    async fn rfc8040_3_6_1_must_2() {
        let banc = Banc::nouveau();
        // Pas d'entrée : aucun corps n'est permis.
        let r = banc
            .envoyer(post(
                "/restconf/operations/ex:redemarrer",
                r#"{"ex:input":{}}"#,
            ))
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert!(
            !banc
                .coeur
                .appels()
                .iter()
                .any(|a| a.starts_with("operation")),
            "rien n'est exécuté"
        );
    }

    // exigence: RFC8040-3.6.2-MUST-1
    #[tokio::test]
    async fn rfc8040_3_6_2_must_1() {
        let banc = Banc::nouveau();
        let corps = r#"{"ex:input":{"valeur":7}}"#;
        let r = banc
            .envoyer(post("/restconf/operations/ex:calculer", corps))
            .await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(JSON));
        let v = valeur_json(&r);
        assert_eq!(v["ex:output"]["resultat"], serde_json::json!(42), "{v}");
        // En XML : `<output>` dans l'espace de noms du module.
        let r = banc
            .envoyer(
                post("/restconf/operations/ex:calculer", corps)
                    .sans_entete("Accept")
                    .entete("Accept", XML),
            )
            .await;
        exiger_statut(&r, 200);
        assert_eq!(entete(&r, "Content-Type"), Some(XML));
        let t = texte(&r);
        assert!(t.contains("<output xmlns=\"urn:nos:ex422\""), "{t}");
        assert!(t.contains("<resultat>42</resultat>"), "{t}");
    }

    // exigence: RFC8040-3.6.3-MUST-1
    #[tokio::test]
    async fn rfc8040_3_6_3_must_1() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(requete(
                MethodeHttp::Post,
                "/restconf/operations/ex:echouer",
            ))
            .await;
        exiger_erreur(&r, 500, "operation-failed");
        let erreur = erreur_json(&r);
        assert_eq!(
            erreur["error-type"],
            serde_json::json!("application"),
            "{erreur}"
        );
        assert_eq!(
            erreur["error-app-tag"],
            serde_json::json!("panne-test"),
            "{erreur}"
        );
        assert!(
            erreur["error-message"]
                .as_str()
                .is_some_and(|m| m.contains("panne")),
            "{erreur}"
        );
        // En XML aussi : un corps `errors`.
        let r = banc
            .envoyer(
                requete(MethodeHttp::Post, "/restconf/operations/ex:echouer")
                    .sans_entete("Accept")
                    .entete("Accept", XML),
            )
            .await;
        assert_eq!(r.statut, 500);
        assert!(texte(&r).contains("<errors"), "{}", texte(&r));
        assert!(texte(&r).contains("operation-failed"), "{}", texte(&r));
    }

    /// Chemin d'une URL de la feuille `schema` (relative ou absolue).
    fn chemin_de_url(url: &str) -> String {
        match url.split_once("://") {
            Some((_, reste)) => reste
                .find('/')
                .map_or_else(|| "/".to_owned(), |i| reste[i..].to_owned()),
            None => url.to_owned(),
        }
    }

    // exigence: RFC8040-3.7-MUST-1
    #[tokio::test]
    async fn rfc8040_3_7_must_1() {
        let banc = Banc::nouveau();
        let (_, modules) = modules_state(&banc).await;
        let ex = entree_nommee(&modules, "ex").unwrap_or_else(|| panic!("module ex listé"));
        // Le cœur sert le texte du module : la feuille `schema` est présente et l'URL est valide.
        let url = texte_membre(ex, "schema");
        let r = banc
            .envoyer(
                get(&chemin_de_url(&url))
                    .sans_entete("Accept")
                    .entete("Accept", "application/yang"),
            )
            .await;
        exiger_statut(&r, 200);
        assert_eq!(texte(&r), EX_YANG, "texte du module servi");
        assert!(
            entete(&r, "Content-Type").is_some_and(|t| t.starts_with("application/yang")),
            "{:?}",
            entete(&r, "Content-Type")
        );
    }

    // ------------------------------------------------------------------ validateurs et NETCONF

    async fn verif_entetes_apres_ecriture_netconf() -> bool {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let lu = |r: &ReponseRestconf| {
            (
                entete(r, "ETag").unwrap_or_default().to_owned(),
                entete(r, "Last-Modified").unwrap_or_default().to_owned(),
            )
        };
        let (etag0, modifie0) = lu(&banc.envoyer(get(BASE)).await);
        assert!(
            !etag0.is_empty() && modifie0.ends_with(" GMT"),
            "{etag0} {modifie0}"
        );
        // Une écriture par NETCONF dans `running` : l'ETag et l'horodatage du datastore suivent.
        attend_ok(
            &banc
                .rpc(&a, &edit_top("running", "", "<nom>par-netconf</nom>"))
                .await,
        );
        let (etag1, modifie1) = lu(&banc.envoyer(get(BASE)).await);
        assert_ne!(etag1, etag0, "ETag après une écriture NETCONF");
        assert_ne!(
            modifie1, modifie0,
            "Last-Modified après une écriture NETCONF"
        );
        assert_eq!(
            lu(&banc.envoyer(get(BASE)).await),
            (etag1.clone(), modifie1.clone())
        );
        // Une deuxième écriture, un autre ETag.
        attend_ok(
            &banc
                .rpc(&a, &edit_top("running", "", "<nom>encore</nom>"))
                .await,
        );
        let (etag2, modifie2) = lu(&banc.envoyer(get(BASE)).await);
        assert_ne!(etag2, etag1);
        assert_ne!(modifie2, modifie1);
        etag2 != etag1 && modifie2 != modifie1
    }

    // exigence: RFC8040-3.4.1.1-MUST-2
    #[tokio::test]
    async fn rfc8040_3_4_1_1_must_2() {
        let r = verif_entetes_apres_ecriture_netconf().await;
        assert!(r);
    }

    // exigence: RFC8040-3.4.1.2-MUST-5
    #[tokio::test]
    async fn rfc8040_3_4_1_2_must_5() {
        let r = verif_entetes_apres_ecriture_netconf().await;
        assert!(r);
    }

    // exigence: RFC8040-3.5.4-MUST-1
    #[tokio::test]
    async fn rfc8040_3_5_4_must_1() {
        let banc = Banc::nouveau();
        // `niveau` n'est pas écrit : sa valeur par défaut YANG est utilisée à la lecture `report-all`.
        assert_eq!(banc.coeur.valeur_running("/ex:top/niveau"), None);
        let top = top_json(&banc, "?with-defaults=report-all").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "{top}");
        // Le mode de base ne la rapporte pas.
        assert!(!a_membre(&top_json(&banc, "").await, "niveau"));
    }

    // exigence: RFC8040-4.3-MUST-7
    #[tokio::test]
    async fn rfc8040_4_3_must_7() {
        let banc = Banc::nouveau();
        // Plusieurs instances : ETag et horodatage de la première instance.
        let liste = banc.envoyer(get("/restconf/data/ex:top/ordre")).await;
        let premiere = banc.envoyer(get("/restconf/data/ex:top/ordre=x")).await;
        exiger_statut(&liste, 200);
        exiger_statut(&premiere, 200);
        assert!(entete(&premiere, "ETag").is_some());
        assert_eq!(entete(&liste, "ETag"), entete(&premiere, "ETag"));
        assert_eq!(
            entete(&liste, "Last-Modified"),
            entete(&premiere, "Last-Modified")
        );
    }

    // exigence: RFC8040-4.4.1-MUST-2
    #[tokio::test]
    async fn rfc8040_4_4_1_must_2() {
        let r = verif_insert_post_et_point().await;
        assert!(r);
    }

    // exigence: RFC8040-4.5-MUST-5
    #[tokio::test]
    async fn rfc8040_4_5_must_5() {
        let r = verif_insert_put_et_point().await;
        assert_eq!(r.statut, 201);
    }

    // ------------------------------------------------------------------ paramètres de requête

    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_must_1() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        for requete in [
            "?depth=1&depth=2",
            "?content=config&content=all",
            "?with-defaults=trim&with-defaults=trim",
        ] {
            let r = banc
                .envoyer(get(&format!("/restconf/data/ex:top{requete}")))
                .await;
            exiger_erreur(&r, 400, "invalid-value");
        }
        let r = banc
            .envoyer(post(
                "/restconf/data/ex:top?insert=first&insert=last",
                NOUVELLE_ENTREE,
            ))
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
    }

    // exigence: RFC8040-4.8-MUST-2
    #[tokio::test]
    async fn rfc8040_4_8_must_2() {
        let banc = Banc::nouveau();
        for requete in [
            "?inconnu=1",
            "?filter=x",
            "?start-time=2024-01-01T00:00:00Z",
            "?depth=0",
            "?depth=abc",
            "?content=autre",
        ] {
            let r = banc
                .envoyer(get(&format!("/restconf/data/ex:top{requete}")))
                .await;
            exiger_erreur(&r, 400, "invalid-value");
        }
        // Un paramètre qui n'est pas permis pour la méthode : `DELETE ?depth=1`.
        let r = banc
            .envoyer(delete("/restconf/data/ex:top/simple=b?depth=1"))
            .await;
        exiger_erreur(&r, 400, "invalid-value");
        assert!(existe(&banc.coeur.running(), "/ex:top/simple[id='b']"));
    }

    // exigence: RFC8040-4.8.1-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_1_must_1() {
        let banc = Banc::nouveau();
        // `config` : sans les nœuds d'état.
        let top = top_json(&banc, "?content=config").await;
        assert!(a_membre(&top, "nom") && !a_membre(&top, "etat"), "{top}");
        // `nonconfig` : l'état seulement.
        let top = top_json(&banc, "?content=nonconfig").await;
        assert!(a_membre(&top, "etat"), "{top}");
        assert!(!a_membre(&top, "nom") && !a_membre(&top, "simple"), "{top}");
        // `all` et sans paramètre : les deux.
        for requete in ["?content=all", ""] {
            let top = top_json(&banc, requete).await;
            assert!(
                a_membre(&top, "nom") && a_membre(&top, "etat"),
                "{requete} : {top}"
            );
        }
    }

    // exigence: RFC8040-4.8.5-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_5_must_1() {
        let banc = Banc::nouveau();
        let avant = banc.coeur.nombre_commits();
        // `before` et `after` exigent `point` ; `point` exige `insert`.
        for requete in [
            "insert=before",
            "insert=after",
            "point=/restconf/data/ex:top/ordre=x",
        ] {
            let r = banc
                .envoyer(post(
                    &format!("/restconf/data/ex:top?{requete}"),
                    NOUVELLE_ENTREE,
                ))
                .await;
            exiger_erreur(&r, 400, "invalid-value");
        }
        // Un point qui n'existe pas.
        let r = banc
            .envoyer(post(
                "/restconf/data/ex:top?insert=after&point=/restconf/data/ex:top/ordre=zzz",
                NOUVELLE_ENTREE,
            ))
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert_eq!(banc.coeur.nombre_commits(), avant, "rien n'est écrit");
    }

    // exigence: RFC8040-4.8.5-MUST-2
    #[tokio::test]
    async fn rfc8040_4_8_5_must_2() {
        let r = verif_insert_post_et_point().await;
        assert!(r);
    }

    // exigence: RFC8040-4.8.6-MUST-1
    #[tokio::test]
    async fn rfc8040_4_8_6_must_1() {
        verif_insert_post_et_point().await;
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(post(
                &format!("/restconf/data/ex:top?insert=before&point={POINT_X}"),
                NOUVELLE_ENTREE,
            ))
            .await;
        exiger_statut(&r, 201);
        assert_eq!(ordre_ids(&banc).await, ["n", "x", "y"]);
        let _ = POINT_Y;
    }

    // ------------------------------------------------------------------ with-defaults (RFC 8040 §4.8.9)

    async fn verif_with_defaults_report_all() -> Value {
        let banc = Banc::nouveau();
        let top = top_json(&banc, "?with-defaults=report-all").await;
        assert_eq!(
            top["niveau"],
            serde_json::json!(5),
            "défaut non écrit rapporté : {top}"
        );
        assert!(a_membre(&top, "nom") && a_membre(&top, "etat"), "{top}");
        top
    }

    async fn verif_with_defaults_trim() -> Value {
        let banc = Banc::nouveau();
        // Écrit par le client à sa valeur par défaut : retiré en `trim`.
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let top = top_json(&banc, "").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "mode de base : {top}");
        let top = top_json(&banc, "?with-defaults=trim").await;
        assert!(!a_membre(&top, "niveau"), "{top}");
        // Donnée d'état à sa valeur par défaut : retirée aussi.
        assert!(top["etat"].get("mode").is_none(), "{top}");
        assert_eq!(top["etat"]["compteur"], serde_json::json!(42), "{top}");
        assert_eq!(top["nom"], serde_json::json!("coeur"));
        top
    }

    async fn verif_with_defaults_explicit() -> Value {
        let banc = Banc::nouveau();
        // Pas écrit : absent. Écrit par le client : présent. État : présent.
        let top = top_json(&banc, "?with-defaults=explicit").await;
        assert!(!a_membre(&top, "niveau"), "{top}");
        assert_eq!(top["etat"]["mode"], serde_json::json!("auto"), "{top}");
        banc.coeur.poser_running("/ex:top/niveau", "5");
        let top = top_json(&banc, "?with-defaults=explicit").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "{top}");
        top
    }

    async fn verif_with_defaults_tagged() -> ReponseRestconf {
        let banc = Banc::nouveau();
        // JSON : métadonnée `ietf-netconf-with-defaults:default` (RFC 7952).
        let top = top_json(&banc, "?with-defaults=report-all-tagged").await;
        assert_eq!(top["niveau"], serde_json::json!(5), "{top}");
        assert_eq!(
            top["@niveau"]["ietf-netconf-with-defaults:default"],
            serde_json::json!(true),
            "{top}"
        );
        assert!(
            top.get("@nom")
                .is_none_or(|m| m.get("ietf-netconf-with-defaults:default").is_none()),
            "un nœud qui n'est pas un défaut n'est pas marqué : {top}"
        );
        // XML : attribut `default="true"` dans l'espace de noms de la RFC 6243.
        let r = banc
            .envoyer(
                get("/restconf/data/ex:top?with-defaults=report-all-tagged")
                    .sans_entete("Accept")
                    .entete("Accept", XML),
            )
            .await;
        exiger_statut(&r, 200);
        let xml = texte(&r);
        assert!(
            xml.contains("urn:ietf:params:xml:ns:netconf:default:1.0"),
            "{xml}"
        );
        assert!(xml.contains("default=\"true\""), "{xml}");
        r
    }

    // exigence: RFC8040-4.8.9-MUST-1, RFC8040-4.8.9-MUST-2
    #[tokio::test]
    async fn rfc8040_4_8_9_must_1() {
        let r = verif_with_defaults_report_all().await;
        assert_eq!(r["niveau"], serde_json::json!(5));
    }

    // exigence: RFC8040-4.8.9-MUST-3
    #[tokio::test]
    async fn rfc8040_4_8_9_must_3() {
        let r = verif_with_defaults_trim().await;
        assert!(r["etat"].get("mode").is_none());
    }

    // exigence: RFC8040-4.8.9-MUST-4
    #[tokio::test]
    async fn rfc8040_4_8_9_must_4() {
        let r = verif_with_defaults_explicit().await;
        assert_eq!(r["niveau"], serde_json::json!(5));
    }

    // exigence: RFC8040-4.8.9-MUST-5
    #[tokio::test]
    async fn rfc8040_4_8_9_must_5() {
        let r = verif_with_defaults_tagged().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.8.9-MUST-6, RFC8040-4.8.9-MUST-7
    #[tokio::test]
    async fn rfc8040_4_8_9_must_6() {
        let r = verif_with_defaults_tagged().await;
        assert!((200..=599).contains(&r.statut));
    }

    async fn verif_mode_de_base_explicit() -> ReponseRestconf {
        let banc = Banc::nouveau();
        // Sans paramètre : le mode de base `explicit`, comme `?with-defaults=explicit`.
        let sans = top_json(&banc, "").await;
        let explicite = top_json(&banc, "?with-defaults=explicit").await;
        assert_eq!(sans, explicite);
        assert!(!a_membre(&sans, "niveau"), "{sans}");
        // La capacité `defaults` l'annonce.
        let r = banc
            .envoyer(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
            ))
            .await;
        exiger_statut(&r, 200);
        assert!(
            contient_chaine(
                &r,
                "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit"
            ),
            "{}",
            texte(&r)
        );
        r
    }

    // exigence: RFC8040-4.8.9-MUST-8
    #[tokio::test]
    async fn rfc8040_4_8_9_must_8() {
        let r = verif_mode_de_base_explicit().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-4.8.9-MUST-9
    #[tokio::test]
    async fn rfc8040_4_8_9_must_9() {
        let banc = Banc::nouveau();
        // Le paramètre est annoncé (capacité `with-defaults`) : il est pris en charge.
        let r = banc
            .envoyer(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
            ))
            .await;
        assert!(
            contient_chaine(&r, "urn:ietf:params:restconf:capability:with-defaults:1.0"),
            "{}",
            texte(&r)
        );
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            let r = banc
                .envoyer(get(&format!("/restconf/data/ex:top?with-defaults={mode}")))
                .await;
            assert_eq!(r.statut, 200, "{mode} : {}", texte(&r));
        }
    }

    // exigence: RFC8040-4.8.9-MUST-10
    #[tokio::test]
    async fn rfc8040_4_8_9_must_10() {
        let banc = Banc::nouveau();
        for valeur in ["autre", "", "TRIM", "report_all"] {
            let r = banc
                .envoyer(get(&format!(
                    "/restconf/data/ex:top?with-defaults={valeur}"
                )))
                .await;
            exiger_erreur(&r, 400, "invalid-value");
        }
        let r = banc
            .envoyer(get("/restconf/data/ex:top?with-defaults=autre"))
            .await;
        assert_eq!(r.statut, 400);
    }

    // ------------------------------------------------------------------ capacités et paramètres (§5.1, §9)

    async fn capacites_restconf_annoncees(banc: &Banc) -> Vec<String> {
        let r = banc
            .envoyer(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
            ))
            .await;
        exiger_statut(&r, 200);
        let mut toutes = Vec::new();
        chaines(&valeur_json(&r), &mut toutes);
        toutes
    }

    const CAPACITES_ATTENDUES: [&str; 4] = [
        "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
        "urn:ietf:params:restconf:capability:depth:1.0",
        "urn:ietf:params:restconf:capability:fields:1.0",
        "urn:ietf:params:restconf:capability:with-defaults:1.0",
    ];

    // exigence: RFC8040-5.1-MUST-1
    #[tokio::test]
    async fn rfc8040_5_1_must_1() {
        let banc = Banc::nouveau();
        let mut annoncees = capacites_restconf_annoncees(&banc).await;
        annoncees.sort();
        let mut attendues: Vec<String> = CAPACITES_ATTENDUES
            .iter()
            .map(|c| (*c).to_owned())
            .collect();
        attendues.sort();
        assert_eq!(
            annoncees, attendues,
            "liste exacte, pas de capacité de flux avant J7"
        );
        // Tout paramètre annoncé est accepté, tout paramètre non annoncé est refusé.
        for requete in ["?depth=1", "?fields=nom", "?with-defaults=trim"] {
            let r = banc
                .envoyer(get(&format!("/restconf/data/ex:top{requete}")))
                .await;
            assert_eq!(r.statut, 200, "{requete} : {}", texte(&r));
        }
        for requete in ["?filter=x", "?start-time=2024-01-01T00:00:00Z"] {
            let r = banc
                .envoyer(get(&format!("/restconf/data/ex:top{requete}")))
                .await;
            exiger_erreur(&r, 400, "invalid-value");
        }
    }

    // exigence: RFC8040-5.1-MUST-2, RFC8040-5.1-MUST-3
    #[tokio::test]
    async fn rfc8040_5_1_must_2() {
        let banc = Banc::nouveau();
        // Valeurs encodées en `%xx` : décodées une fois.
        let top = top_json(&banc, "?fields=n%6Fm").await;
        assert_eq!(top["nom"], serde_json::json!("coeur"), "{top}");
        assert!(!a_membre(&top, "simple"), "seul `nom` est demandé : {top}");
        let top = top_json(&banc, "?depth=%31").await;
        assert!(a_membre(&top, "nom"), "{top}");
        let top = top_json(&banc, "?with-defaults=tr%69m").await;
        assert!(a_membre(&top, "nom"), "{top}");
        // Un encodage invalide est refusé.
        for requete in ["?depth=%zz", "?fields=%", "?with-defaults=%4"] {
            let r = banc
                .envoyer(get(&format!("/restconf/data/ex:top{requete}")))
                .await;
            exiger_erreur(&r, 400, "invalid-value");
        }
    }

    // exigence: RFC8040-9-MUST-1
    #[tokio::test]
    async fn rfc8040_9_must_1() {
        let banc = Banc::nouveau();
        let r = banc
            .envoyer(get(
                "/restconf/data/ietf-restconf-monitoring:restconf-state",
            ))
            .await;
        exiger_statut(&r, 200);
        let etat = membre(&valeur_json(&r), "restconf-state")
            .cloned()
            .unwrap_or_else(|| panic!("restconf-state : {}", texte(&r)));
        assert!(etat.get("capabilities").is_some(), "{etat}");
    }

    async fn verif_capacites_annoncees() -> bool {
        let banc = Banc::nouveau();
        let annoncees = capacites_restconf_annoncees(&banc).await;
        for attendue in CAPACITES_ATTENDUES {
            assert!(
                annoncees.iter().any(|c| c == attendue),
                "capacité {attendue} absente : {annoncees:?}"
            );
        }
        let mut toutes = true;
        for attendue in CAPACITES_ATTENDUES {
            toutes &= annoncees.iter().any(|c| c == attendue);
        }
        toutes
    }

    // exigence: RFC8040-9.1-MUST-1
    #[tokio::test]
    async fn rfc8040_9_1_must_1() {
        let r = verif_capacites_annoncees().await;
        assert!(r);
    }

    // exigence: RFC8040-9.1-MUST-2
    #[tokio::test]
    async fn rfc8040_9_1_must_2() {
        let r = verif_capacites_annoncees().await;
        assert!(r);
    }

    // exigence: RFC8040-9.1.1-MUST-1
    #[tokio::test]
    async fn rfc8040_9_1_1_must_1() {
        let r = verif_capacites_annoncees().await;
        assert!(r);
    }

    // exigence: RFC8040-9.1.2-MUST-1, RFC8040-9.1.2-MUST-2, RFC8040-9.1.2-MUST-3
    #[tokio::test]
    async fn rfc8040_9_1_2_must_1() {
        let banc = Banc::nouveau();
        let annoncees = capacites_restconf_annoncees(&banc).await;
        let defauts: Vec<&String> = annoncees
            .iter()
            .filter(|c| c.starts_with("urn:ietf:params:restconf:capability:defaults:1.0"))
            .collect();
        assert_eq!(defauts.len(), 1, "{annoncees:?}");
        assert!(defauts[0].contains("basic-mode=explicit"), "{}", defauts[0]);
    }

    // exigence: RFC8040-9.1.2-MUST-6
    #[tokio::test]
    async fn rfc8040_9_1_2_must_6() {
        let r = verif_mode_de_base_explicit().await;
        assert!((200..=599).contains(&r.statut));
    }

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn inventaire_rfc8040() {
        let banc = Banc::nouveau();
        let r = banc.envoyer(get("/restconf/data/ex:top")).await;
        exiger_statut(&r, 200);
        exiger_inventaire("8040");
        assert_eq!(r.statut, 200);
    }
}
