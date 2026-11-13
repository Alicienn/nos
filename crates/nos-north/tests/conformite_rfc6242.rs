//! Tests de conformité verrouillés (WP422T) : RFC 6242 (NETCONF sur SSH), par le serveur SSH réel
//! (`demarrer_serveur_ssh`, contrat WP402 §2 et §4) et un client SSH brut (`russh`).
//!
//! Banc en mémoire : `Coeur` de test derrière `OperationsNetconf`, serveur SSH sur un port libre de
//! `127.0.0.1`, clé d'hôte générée pendant le test. Le client brut écrit les octets des trames
//! (`]]>]]>` en 1.0, morceaux en 1.1) à la main : il ne dépend d'aucun code du serveur.

// exigence-na: RFC6242-6-MUST-1 règle du client (vérifier la clé d'hôte du serveur) : aucune règle côté serveur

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
    use nos_north::netconf_serveur::operations::OperationsNetconf;
    use nos_north::netconf_serveur::session::{
        AlgorithmesSsh, CleHote, ConfigSsh, ServeurSsh, SousSysteme, TraitementRpc,
        demarrer_serveur_ssh,
    };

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
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;
    use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};

    // ------------------------------------------------------------------ constantes

    const NS_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
    const NS_YANG: &str = "urn:ietf:params:xml:ns:yang:1";
    const NS_WD: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const NS_EX: &str = "urn:nos:ex422";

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

        fn appliques(&self) -> Vec<Applique> {
            self.verrouiller().appliques.clone()
        }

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

    impl Banc {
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

        async fn arreter(self) {
            self.serveur.arreter().await;
            let _ = std::fs::remove_dir_all(&self.dossier);
        }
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

    // ================================================================== RFC 6242

    // exigence: RFC6242-3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_3_must_1() {
        let banc = BancSsh::demarrer().await;
        // Témoin : un nom ordinaire obtient son hello.
        let temoin = banc.dialogue("alice", &[BASE_10, BASE_11]).await;
        assert!(temoin.recu().contains("<session-id>"), "{}", temoin.recu());
        // Un nom que XML ne sait pas représenter (octet de contrôle, `<`) coupe la session.
        for nom in ["ali\u{1}ce", "ali<ce"] {
            let mut hello_recu = false;
            if let Ok(mut brut) = Brut::netconf(banc.port(), nom, MOT_DE_PASSE).await {
                hello_recu = brut.attendre_marque(FIN_10, Duration::from_secs(3)).await
                    && brut.recu().contains("<hello");
                assert!(
                    brut.attendre_fin(Duration::from_secs(5)).await,
                    "la session de {nom:?} doit être coupée"
                );
            }
            assert!(!hello_recu, "aucun hello pour le nom {nom:?}");
        }
        banc.arreter().await;
    }

    // exigence: RFC6242-3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_3_must_2() {
        assert_eq!(nos_north::tls::PORT_NETCONF, 830);
        let banc = BancSsh::demarrer().await;
        // Le sous-système `netconf` ouvre une session NETCONF...
        let brut = banc.dialogue("alice", &[BASE_10, BASE_11]).await;
        assert!(brut.recu().contains("<hello"), "{}", brut.recu());
        // ... un autre sous-système est refusé.
        let handle = ouvrir_ssh(banc.port(), "alice", MOT_DE_PASSE)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let canal = handle
            .channel_open_session()
            .await
            .unwrap_or_else(|e| panic!("canal : {e}"));
        let demande = canal.request_subsystem(true, "sftp").await;
        let mut autre = Brut {
            _handle: handle,
            canal,
            tout: Vec::new(),
            fin: false,
        };
        autre.attendre_fin(Duration::from_secs(5)).await;
        assert!(
            demande.is_err() || autre.fin || !autre.recu().contains("<hello"),
            "sous-système sftp refusé"
        );
        assert!(!autre.recu().contains("<hello"), "{}", autre.recu());
        banc.arreter().await;
    }

    // exigence: RFC6242-4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_1_must_1() {
        let banc = BancSsh::demarrer().await;
        let mut brut = Brut::netconf(banc.port(), "alice", MOT_DE_PASSE)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            brut.attendre_marque(FIN_10, Duration::from_secs(10)).await,
            "hello du serveur : {}",
            brut.recu()
        );
        let recu = brut.recu();
        assert!(recu.contains("<hello"), "{recu}");
        assert!(recu.trim_end().ends_with("]]>]]>"), "{recu}");
        assert_eq!(recu.matches("]]>]]>").count(), 1, "{recu}");
        banc.arreter().await;
    }

    // exigence: RFC6242-4.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_2_must_1() {
        let banc = BancSsh::demarrer().await;
        let cas: [(&str, &[u8]); 5] = [
            ("taille 0", b"\n#0\n"),
            ("taille > 4294967295", b"\n#4294967296\n"),
            ("taille négative", b"\n#-5\n"),
            ("taille vide", b"\n#\n"),
            ("pas d'en-tête de morceau", b"<rpc/>"),
        ];
        for (nom, octets) in cas {
            let mut brut = banc.dialogue("alice", &[BASE_10, BASE_11]).await;
            assert!(brut.envoyer(octets).await);
            assert!(
                brut.attendre_fin(Duration::from_secs(8)).await,
                "{nom} : le canal doit se fermer"
            );
            assert!(!brut.recu().contains("<ok/>"), "{nom}");
        }
        banc.arreter().await;
    }

    // exigence: RFC6242-4.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_2_must_2() {
        let limites = LimitesPortes {
            taille_message_max: 4096,
            ..LimitesPortes::default()
        };
        let banc = BancSsh::demarrer_avec(limites).await;
        let bloc = vec![b'a'; 5000];
        for cas in ["taille maximale annoncée", "un gros morceau", "mode 1.0"] {
            let capacites: &[&str] = if cas == "mode 1.0" {
                &[BASE_10]
            } else {
                &[BASE_10, BASE_11]
            };
            let mut brut = banc.dialogue("alice", capacites).await;
            let marque = brut.tout.len();
            match cas {
                "taille maximale annoncée" => {
                    brut.envoyer(b"\n#4294967295\n").await;
                    brut.envoyer(&bloc).await;
                    brut.envoyer(&bloc).await;
                }
                "un gros morceau" => {
                    brut.envoyer(b"\n#100000\n").await;
                    for _ in 0..20 {
                        if !brut.envoyer(&bloc).await {
                            break;
                        }
                    }
                }
                _ => {
                    for _ in 0..5 {
                        if !brut.envoyer(&bloc).await {
                            break;
                        }
                    }
                }
            }
            assert!(
                brut.attendre_fin(Duration::from_secs(10)).await,
                "{cas} : la session doit se fermer, sans débordement"
            );
            let recu = String::from_utf8_lossy(&brut.tout[marque..]).into_owned();
            assert!(!recu.contains("<ok/>"), "{cas}");
            if recu.contains("rpc-error") {
                assert!(recu.contains("too-big"), "{cas} : {recu}");
            }
        }
        banc.arreter().await;
    }

    // exigence: RFC6242-4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_4_3_must_1() {
        let banc = BancSsh::demarrer().await;
        // Le client n'annonce que `base:1.0` : le serveur parle en 1.0, chaque message finit par ]]>]]>.
        let mut brut = banc.dialogue("alice", &[BASE_10]).await;
        for (n, id) in ["1", "2"].into_iter().enumerate() {
            let mut message = rpc_brut(id, "<get/>").into_bytes();
            message.extend_from_slice(FIN_10);
            assert!(brut.envoyer(&message).await);
            assert!(
                attendre_marques(&mut brut, n + 2, Duration::from_secs(10)).await,
                "réponse {id} : {}",
                brut.recu()
            );
        }
        let recu = brut.recu();
        assert_eq!(recu.matches("<rpc-reply").count(), 2, "{recu}");
        assert_eq!(recu.matches("]]>]]>").count(), 3, "hello et deux réponses");
        assert!(recu.trim_end().ends_with("]]>]]>"), "{recu}");
        banc.arreter().await;
    }

    /// `close-session` suivi, dans la même écriture, d'une écriture de configuration.
    async fn close_session_puis_ecriture(banc: &BancSsh) -> Brut {
        let mut brut = banc.dialogue("alice", &[BASE_10]).await;
        let mut lot = rpc_brut("1", "<close-session/>").into_bytes();
        lot.extend_from_slice(FIN_10);
        lot.extend_from_slice(
            rpc_brut("2", &edit_top("running", "", "<nom>pirate</nom>")).as_bytes(),
        );
        lot.extend_from_slice(FIN_10);
        assert!(brut.envoyer(&lot).await);
        assert!(
            brut.attendre_fin(Duration::from_secs(8)).await,
            "le canal doit se fermer après close-session"
        );
        brut
    }

    // exigence: RFC6242-5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_5_must_1() {
        let banc = BancSsh::demarrer().await;
        let brut = close_session_puis_ecriture(&banc).await;
        // Le serveur répond `<ok/>` à close-session, puis ferme la session.
        let recu = brut.recu();
        assert!(recu.contains("message-id=\"1\""), "{recu}");
        assert!(recu.contains("<ok/>"), "{recu}");
        banc.arreter().await;
    }

    // exigence: RFC6242-5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_5_must_2() {
        let banc = BancSsh::demarrer().await;
        let brut = close_session_puis_ecriture(&banc).await;
        let recu = brut.recu();
        assert!(recu.contains("<ok/>"), "{recu}");
        assert!(
            !recu.contains("message-id=\"2\""),
            "aucune autre réponse : {recu}"
        );
        // Rien n'a été traité après close-session.
        assert_eq!(
            banc.banc.coeur.valeur_running("/ex:top/nom").as_deref(),
            Some("coeur")
        );
        assert!(banc.banc.coeur.appliques().is_empty());
        banc.arreter().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rfc6242_6_must_2() {
        let banc = BancSsh::demarrer().await;
        for faux in ["faux-1", "faux-2"] {
            let resultat = ouvrir_ssh(banc.port(), "alice", faux).await;
            assert!(resultat.is_err(), "mauvais mot de passe refusé");
        }
        // Aucun échange de données avant l'authentification : aucune session, aucun hello.
        assert_eq!(banc.banc.contexte.sessions.nombre(), 0);
        let config = Arc::new(russh::client::Config::default());
        let mut handle = russh::client::connect(config, ("127.0.0.1", banc.port()), Poignee)
            .await
            .unwrap_or_else(|e| panic!("connexion : {e}"));
        let essai = handle.authenticate_password("alice", "faux-3").await;
        assert!(essai.map(|r| !r.success()).unwrap_or(true));
        if let Ok(canal) = handle.channel_open_session().await {
            let _ = canal.request_subsystem(true, "netconf").await;
            let mut brut = Brut {
                _handle: handle,
                canal,
                tout: Vec::new(),
                fin: false,
            };
            while brut.pomper(Duration::from_millis(1500)).await {}
            assert!(brut.tout.is_empty(), "{}", brut.recu());
        }
        // Témoin : avec le bon mot de passe, la session s'ouvre.
        let ok = banc.dialogue("alice", &[BASE_10, BASE_11]).await;
        assert!(ok.recu().contains("<hello"));
        banc.arreter().await;
    }

    // exigence: RFC6242-6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inventaire_rfc6242() {
        let banc = BancSsh::demarrer().await;
        let brut = banc.dialogue("alice", &[BASE_10, BASE_11]).await;
        assert!(brut.recu().contains("<hello"));
        banc.arreter().await;
        exiger_inventaire("6242");
    }
}
