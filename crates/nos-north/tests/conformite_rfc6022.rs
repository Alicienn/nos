//! Tests de conformité verrouillés (WP422T) : RFC 6022 (surveillance NETCONF, `ietf-netconf-monitoring`),
//! par la porte NETCONF (`OperationsNetconf` et serveur SSH).
//!
//! Banc en mémoire : `Coeur` de test, registre de sessions réel du contexte (`RegistreSessions`), client
//! SSH de `nos-testkit` pour la liste des capacités échangées à l'ouverture. Modèles YANG d'exemple
//! écrits par le projet.

// exigence-na: RFC6022-5-MUST-1 verrous partiels (`partial-lock`) non annoncés en J4 : la liste des verrous partiels n'existe pas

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
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::netconf_serveur::operations::{OperationsNetconf, capacites_annoncees};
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

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";

    const MOT_DE_PASSE: &str = "mdp-test-wp422t";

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

        fn verrou(&self, datastore: Datastore) -> Option<VerrouNord> {
            self.verrouiller().verrous.get(datastore.nom()).cloned()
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

        fn donnees(&self) -> Option<&Noeud> {
            self.racine.enfant("data")
        }

        fn tag(&self) -> Option<String> {
            self.erreurs().first().and_then(|e| e.texte_de("error-tag"))
        }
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

    /// Le `<data>` de la réponse, ou échec du test.
    fn donnees_de(r: &Rep) -> &Noeud {
        r.donnees()
            .unwrap_or_else(|| panic!("<data> attendu : {}", r.brut))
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

    // ------------------------------------------------------------------ constructeurs de requêtes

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

    // ================================================================== RFC 6022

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

    fn get_schema(identifiant: &str, version: Option<&str>, format: Option<&str>) -> String {
        let mut corps = format!("<identifier>{identifiant}</identifier>");
        if let Some(v) = version {
            corps.push_str(&format!("<version>{v}</version>"));
        }
        if let Some(f) = format {
            corps.push_str(&format!("<format>{f}</format>"));
        }
        format!("<get-schema xmlns=\"{NS_MONITORING}\">{corps}</get-schema>")
    }

    fn ids_sessions(r: &Rep) -> BTreeSet<String> {
        donnees_de(r)
            .descendants("session")
            .iter()
            .filter_map(|s| s.texte_de("session-id"))
            .collect()
    }

    // exigence: RFC6022-2-MUST-1
    #[tokio::test]
    async fn rfc6022_2_must_1() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        // Le module est implémenté : `get` de /netconf-state répond, avec son espace de noms.
        let r = banc.rpc(&a, &get_monitoring("")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let etat = donnees_de(&r)
            .enfant("netconf-state")
            .unwrap_or_else(|| panic!("netconf-state attendu : {}", r.brut));
        assert_eq!(etat.espace, NS_MONITORING, "{}", r.brut);
        assert!(etat.enfant("schemas").is_some(), "{}", r.brut);
        // Le module est servi par get-schema.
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
        // Et annoncé à l'ouverture de session.
        assert!(
            capacites_annoncees("x")
                .iter()
                .any(|c| c.contains("module=ietf-netconf-monitoring")),
            "capacité de surveillance annoncée"
        );
    }

    // exigence: RFC6022-2.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6022_2_1_1_must_1() {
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
        ssh.arreter().await;
    }

    async fn verifier_schemas_par_version() -> Rep {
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
        // Chaque version séparément, sans doublon.
        let uniques: BTreeSet<&(String, String)> = schemas.iter().collect();
        assert_eq!(uniques.len(), schemas.len(), "{schemas:?}");
        // Chaque entrée dit son format et son espace de noms.
        for s in donnees_de(&r).descendants("schema") {
            assert_eq!(s.texte_de("format").as_deref(), Some("yang"), "{}", r.brut);
            assert!(s.enfant("namespace").is_some(), "{}", r.brut);
        }
        r
    }

    async fn verifier_sessions_actives() -> Rep {
        let banc = Banc::nouveau();
        let a = banc.session_registre("alice");
        let b = banc.session_registre("bob");
        assert_ne!(a.id, b.id);
        let r = banc.rpc(&a, &get_monitoring("<sessions/>")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let attendus: BTreeSet<String> = [a.id, b.id].iter().map(u32::to_string).collect();
        assert_eq!(
            ids_sessions(&r),
            attendus,
            "toutes les sessions : {}",
            r.brut
        );
        // La session courante est dans la liste, avec son utilisateur.
        let sessions = donnees_de(&r).descendants("session");
        let courante = sessions
            .iter()
            .find(|s| s.texte_de("session-id").as_deref() == Some(a.id.to_string().as_str()))
            .unwrap_or_else(|| panic!("session courante absente : {}", r.brut));
        assert_eq!(courante.texte_de("username").as_deref(), Some("alice"));
        // Une session fermée quitte la liste.
        banc.contexte.sessions.fermer(b.id);
        let r = banc.rpc(&a, &get_monitoring("<sessions/>")).await;
        assert_eq!(
            ids_sessions(&r),
            [a.id.to_string()].into_iter().collect(),
            "{}",
            r.brut
        );
        r
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[tokio::test]
    async fn rfc6022_2_1_3_must_1() {
        let r = verifier_schemas_par_version().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6022-5-MUST-3
    #[tokio::test]
    async fn rfc6022_5_must_3() {
        let r = verifier_schemas_par_version().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6022-2.1.4-MUST-1
    #[tokio::test]
    async fn rfc6022_2_1_4_must_1() {
        let r = verifier_sessions_actives().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6022-5-MUST-5
    #[tokio::test]
    async fn rfc6022_5_must_5() {
        let r = verifier_sessions_actives().await;
        assert_eq!(r.racine.nom, "rpc-reply");
    }

    // exigence: RFC6022-5-MUST-2
    #[tokio::test]
    async fn rfc6022_5_must_2() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, &get_monitoring("<schemas/>")).await;
        let noms: BTreeSet<String> = banc
            .coeur
            .schema_serveur()
            .modules()
            .into_iter()
            .map(|m| m.nom)
            .collect();
        let schemas = schemas_annonces(&r);
        assert!(!schemas.is_empty(), "{}", r.brut);
        // L'identifiant d'un schéma de module du serveur est le nom du module YANG.
        for nom in &noms {
            assert!(
                schemas.iter().any(|(id, _)| id == nom),
                "{nom} absent : {schemas:?}"
            );
        }
        // Et cet identifiant sert à `get-schema`.
        let r = banc.rpc(&a, &get_schema("ex", None, Some("yang"))).await;
        assert_eq!(donnees_de(&r).texte, EX_YANG, "{}", r.brut);
    }

    // exigence: RFC6022-5-MUST-4
    #[tokio::test]
    async fn rfc6022_5_must_4() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc
            .rpc(&a, &get_schema("ex", Some("2025-01-10"), Some("yang")))
            .await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let data = donnees_de(&r);
        assert_eq!(data.espace, NS_MONITORING, "{}", r.brut);
        assert_eq!(data.texte, EX_YANG, "le texte du module : {}", r.brut);
        // Un autre format que yang est refusé.
        let r = banc.rpc(&a, &get_schema("ex", None, Some("xsd"))).await;
        attend_erreur(&r, &["invalid-value"]);
    }

    // exigence: RFC6022-5-MUST-6
    #[tokio::test]
    async fn rfc6022_5_must_6() {
        let banc = Banc::nouveau();
        let netconf = banc.session_registre("alice");
        // Une session de la CLI passe par le même registre : elle figure aussi dans la liste.
        let cli = banc
            .contexte
            .sessions
            .ouvrir(
                &Identite::nouvelle("carole", Methode::MotDePasse, adresse_test(), Porte::Cli),
                Horodatage(1_800_000_000_000),
            )
            .unwrap_or_else(|e| panic!("ouverture de la session CLI : {e:?}"))
            .info;
        let r = banc.rpc(&netconf, &get_monitoring("<sessions/>")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        let attendus: BTreeSet<String> = [netconf.id, cli.id].iter().map(u32::to_string).collect();
        assert_eq!(ids_sessions(&r), attendus, "NETCONF et CLI : {}", r.brut);
    }

    // exigence: RFC6022-2-MUST-1
    #[tokio::test]
    async fn inventaire_rfc6022() {
        let banc = Banc::nouveau();
        let a = banc.session(101, "alice");
        let r = banc.rpc(&a, &get_monitoring("")).await;
        assert!(r.erreurs().is_empty(), "{}", r.brut);
        exiger_inventaire("6022");
    }
}
