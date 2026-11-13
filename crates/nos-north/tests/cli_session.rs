//! Tests d'acceptation verrouillés (WP419T) : session de la CLI interactive de `nos-north` (J4) :
//! connexion SSH, modes opérationnel et configuration, commit (dry-run, confirmé, vérification),
//! affichages, édition de ligne, historique, `who` / `logout`, robustesse.
//!
//! Écrits contre le CONTRAT du WP402 (`SessionCli::nouvelle(contexte_portes, info, terminal)`,
//! `ouverture_octets`, `recevoir_octets`, `invite`, façade `Coeur`, serveur SSH de
//! `netconf_serveur::session`) et contre la spec WP419T. Deux niveaux :
//!
//! - **machine à états** : la session reçoit des octets et rend des octets, sans réseau ; le cœur est
//!   un **cœur en mémoire** (`CoeurTest`, implémente `Coeur`) qui garde `running` et `candidate` comme de
//!   vrais `ArbreDonnees` (modèle YANG d'exemple maison, `ex-cli`), applique les éditions reçues,
//!   calcule un plan par `diff`, simule un équipement (messages reçus, refus à la demande), les verrous,
//!   le commit confirmé (horloge simulée) et note chaque appel ;
//! - **bout en bout SSH** : le serveur de `demarrer_serveur_ssh` avec `SousSysteme::Cli`, une fabrique de
//!   test qui crée une `SessionCli`, un client `russh` avec `pty-req` et `shell`. La clé d'hôte est
//!   générée par le test ; le mot de passe est tiré à chaque test ; l'authentificateur est un
//!   authentificateur de test en mémoire (celui de WP425 vient plus tard).
//!
//! Les sorties sont vérifiées par motifs et par l'état du cœur, jamais par le texte exact de NSO.
//!
//! Écarts entre la spec WP419T (formes de NSO) et le contrat WP402 (voir le rapport `wp419t.md`) :
//! l'invite est contrôlée par sa forme (`#` final, `(config` en configuration), pas par `nos#` ni
//! `admin@hôte#` ; `commit confirmed <n>` est lu en SECONDES (contrat : `confirmed [<secondes>]`) ;
//! `candidate` est partagé : un conflit est une écriture directe sur `running` pendant la copie de
//! travail (`candidate-perime`), pas deux copies privées ; les listes d'intervalles utilisent `slot`
//! (clé entière) et non `item` (clé texte).

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_data::arbre::{ArbreDonnees, IdDatastore};
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_json::ArbreOperation;
    use nos_data::defauts::ModeDefauts;
    use nos_data::diff::diff;
    use nos_data::fusion::{OperationParDefaut, Suppression, appliquer_edition};
    use nos_north::cli_interactive::session::SessionCli;
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::netconf_serveur::session::{
        CleHote, ConfigSsh, FabriqueSessionCli, ParametresTerminal, ServeurSsh, SessionOctets,
        SousSysteme, demarrer_serveur_ssh,
    };
    use nos_north::tls::{
        Authentificateur, CibleNord, Coeur, ConfirmeNord, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, InfoSession, LimitesPortes, Methode,
        ModificationNord, OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord,
        VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
    use nos_txn::plan::{CibleModification, EmpreintePlan, EtapePlan, Plan};
    use nos_txn::suivi::{IdTransaction, message_de_commit};
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::prelude::{
        Just, ProptestConfig, Strategy, any, prop_assert, prop_oneof, proptest,
    };
    use russh::client;
    use russh::keys::PublicKeyOrCertificate;
    use russh::{Channel, ChannelMsg};
    use sha2::{Digest, Sha256};

    // ------------------------------------------------------------------ modèle YANG d'exemple

    /// Modèle écrit par le projet : un conteneur `ex/top` avec deux feuilles, une liste ordonnée par
    /// l'utilisateur à clé texte (`item`), une liste à clé entière (`slot`, pour les intervalles) et un
    /// conteneur d'état (`config false`).
    const YANG: &str = r#"
module ex-cli {
  yang-version 1.1;
  namespace "urn:nos:test:ex-cli";
  prefix exc;
  container ex {
    container top {
      leaf name { type string; }
      leaf description { type string; }
      list item {
        key "id";
        ordered-by user;
        leaf id { type string; }
        leaf mtu { type uint16; }
        leaf descr { type string; }
      }
      list slot {
        key "num";
        leaf num { type uint32; }
        leaf mtu { type uint16; }
      }
      container etat {
        config false;
        leaf compteur { type uint32; }
      }
    }
  }
}
"#;

    const NOM: &str = "/ex-cli:ex/top/name";
    const DESCRIPTION: &str = "/ex-cli:ex/top/description";
    const TOP: &str = "/ex-cli:ex/top";

    fn schema() -> Arc<ContexteYang> {
        static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        SCHEMA
            .get_or_init(|| {
                let contexte = ConstructeurContexte::nouveau()
                    .ajouter_module_texte(YANG, FormatSource::Yang)
                    .and_then(ConstructeurContexte::compiler);
                match contexte {
                    Ok(c) => Arc::new(c),
                    Err(e) => panic!("modèle d'exemple invalide : {e}"),
                }
            })
            .clone()
    }

    fn chemin(texte: &str) -> CheminDonnees {
        match CheminDonnees::analyser(texte) {
            Ok(c) => c,
            Err(e) => panic!("chemin de test invalide {texte} : {e}"),
        }
    }

    fn poser(arbre: &mut ArbreDonnees, texte: &str, valeur: &str) {
        if let Err(e) = arbre.definir_texte(&chemin(texte), valeur) {
            panic!("préparation impossible {texte} = {valeur} : {e}");
        }
    }

    fn creer(arbre: &mut ArbreDonnees, texte: &str) {
        if let Err(e) = arbre.creer(&chemin(texte)) {
            panic!("création impossible {texte} : {e}");
        }
    }

    /// Lit la valeur canonique d'une feuille.
    fn lire(arbre: &ArbreDonnees, texte: &str) -> Option<String> {
        let c = CheminDonnees::analyser(texte).ok()?;
        arbre.obtenir(&c)?.valeur().map(|v| v.canonique())
    }

    /// Les entrées d'une liste sous `ex/top`, dans l'ordre de l'arbre, sous la forme du chemin
    /// complet (`/ex-cli:ex/top/item[id='a']`).
    fn entrees(arbre: &ArbreDonnees, liste: &str) -> Vec<String> {
        let Some(parent) = arbre.obtenir(&chemin(TOP)) else {
            return Vec::new();
        };
        parent
            .enfants()
            .into_iter()
            .filter(|e| e.nom() == liste)
            .map(|e| e.chemin().to_string())
            .collect()
    }

    fn cles(arbre: &ArbreDonnees, liste: &str) -> Vec<String> {
        entrees(arbre, liste)
            .iter()
            .filter_map(|c| {
                let debut = c.find("='")? + 2;
                let fin = c[debut..].find('\'')? + debut;
                Some(c[debut..fin].to_owned())
            })
            .collect()
    }

    fn arbre_vide() -> ArbreDonnees {
        ArbreDonnees::nouveau(schema())
    }

    /// Configuration de départ : un nom, une description, deux entrées `item`.
    fn config_initiale() -> ArbreDonnees {
        let mut a = arbre_vide();
        poser(&mut a, NOM, "R1");
        poser(&mut a, DESCRIPTION, "coeur");
        creer(&mut a, "/ex-cli:ex/top/item[id='a']");
        poser(&mut a, "/ex-cli:ex/top/item[id='a']/mtu", "1500");
        creer(&mut a, "/ex-cli:ex/top/item[id='b']");
        poser(&mut a, "/ex-cli:ex/top/item[id='b']/mtu", "1400");
        a
    }

    // ------------------------------------------------------------------ le cœur en mémoire

    /// Ce que l'équipement simulé a reçu d'un `appliquer_plan` non `dry-run`.
    #[derive(Debug, Clone)]
    struct Envoi {
        charge: String,
        empreinte: [u8; 32],
    }

    /// Un appel de `appliquer_plan` (y compris un `dry-run`).
    #[derive(Debug, Clone)]
    struct AppelAppliquer {
        sans_effet: bool,
        empreinte: [u8; 32],
        options: OptionsCommitNord,
        auteur: String,
    }

    struct Confirmation {
        avant: ArbreDonnees,
        session: Option<u32>,
        utilisateur: String,
        persist: Option<String>,
        echeance: u64,
    }

    struct EtatCoeur {
        running: ArbreDonnees,
        candidate: ArbreDonnees,
        etat: ArbreDonnees,
        version: u64,
        base_candidate: u64,
        verrous: HashMap<Datastore, VerrouNord>,
        confirmation: Option<Confirmation>,
        historique: Vec<ResumeCommit>,
        envois: Vec<Envoi>,
        appliques: Vec<AppelAppliquer>,
        plans: Vec<[u8; 32]>,
        appels: Vec<String>,
        terminees: Vec<u32>,
        confirmations: u32,
        retours_auto: u32,
        refus: bool,
        horloge: u64,
        sequence: u64,
    }

    /// Cœur en mémoire des tests : `running` et `candidate` sont de vrais arbres M2 ; un commit
    /// remplace `running` par `candidate` ; l'équipement simulé (`sim-r1`) garde ce qu'il reçoit.
    struct CoeurTest {
        etat: Mutex<EtatCoeur>,
    }

    fn proto(
        etiquette: EtiquetteErreur,
        message: String,
        chemin: Option<String>,
        app_tag: Option<&str>,
        info: Vec<(String, String)>,
    ) -> ErreurNord {
        ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette,
            chemin,
            message,
            app_tag: app_tag.map(str::to_owned),
            info,
        }
    }

    fn pret<'a, T: Send + 'a>(r: Result<T, ErreurNord>) -> FuturCoeur<'a, T> {
        Box::pin(std::future::ready(r))
    }

    fn empreinte_de(octets: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(octets);
        h.finalize().into()
    }

    fn session_de(identite: &Identite) -> u32 {
        identite.session.unwrap_or(0)
    }

    impl CoeurTest {
        fn nouveau() -> Arc<CoeurTest> {
            let mut etat = arbre_vide();
            poser(&mut etat, "/ex-cli:ex/top/etat/compteur", "42");
            Arc::new(CoeurTest {
                etat: Mutex::new(EtatCoeur {
                    running: arbre_vide(),
                    candidate: arbre_vide(),
                    etat,
                    version: 0,
                    base_candidate: 0,
                    verrous: HashMap::new(),
                    confirmation: None,
                    historique: Vec::new(),
                    envois: Vec::new(),
                    appliques: Vec::new(),
                    plans: Vec::new(),
                    appels: Vec::new(),
                    terminees: Vec::new(),
                    confirmations: 0,
                    retours_auto: 0,
                    refus: false,
                    horloge: 0,
                    sequence: 0,
                }),
            })
        }

        fn g(&self) -> MutexGuard<'_, EtatCoeur> {
            self.etat.lock().unwrap_or_else(PoisonError::into_inner)
        }

        /// Fixe `running` et `candidate` (état de départ d'un test).
        fn precharger(&self, arbre: ArbreDonnees) {
            let mut e = self.g();
            e.running = arbre.clone();
            e.candidate = arbre;
            e.version += 1;
            e.base_candidate = e.version;
        }

        fn running(&self) -> ArbreDonnees {
            self.g().running.clone()
        }

        fn candidate(&self) -> ArbreDonnees {
            self.g().candidate.clone()
        }

        fn historique_len(&self) -> usize {
            self.g().historique.len()
        }

        fn nb_envois(&self) -> usize {
            self.g().envois.len()
        }

        fn nb_appels(&self, nom: &str) -> usize {
            self.g().appels.iter().filter(|a| a.as_str() == nom).count()
        }

        fn refuser_equipement(&self, refus: bool) {
            self.g().refus = refus;
        }

        /// Écriture d'une autre porte (RESTCONF) : `running` change, `candidate` ne suit pas.
        fn ecriture_directe(&self, texte: &str, valeur: &str) {
            let mut e = self.g();
            poser(&mut e.running, texte, valeur);
            e.version += 1;
        }

        /// Fait passer le temps simulé ; un commit confirmé non confirmé revient en arrière.
        fn avancer(&self, secondes: u64) {
            let mut e = self.g();
            e.horloge += secondes;
            let echu = e
                .confirmation
                .as_ref()
                .is_some_and(|c| c.echeance <= e.horloge);
            if echu && let Some(c) = e.confirmation.take() {
                e.running = c.avant.clone();
                e.candidate = c.avant;
                e.version += 1;
                e.base_candidate = e.version;
                e.retours_auto += 1;
            }
        }

        fn verrou_de(&self, ds: Datastore) -> Option<VerrouNord> {
            self.g().verrous.get(&ds).cloned()
        }

        fn poser_verrou_interne(
            &self,
            identite: &Identite,
            ds: Datastore,
        ) -> Result<(), ErreurNord> {
            let mut e = self.g();
            let moi = session_de(identite);
            if let Some(v) = e.verrous.get(&ds)
                && v.session != moi
            {
                return Err(proto(
                    EtiquetteErreur::LockDenied,
                    format!(
                        "verrou {} tenu par la session {} ({})",
                        ds.nom(),
                        v.session,
                        v.utilisateur
                    ),
                    None,
                    None,
                    vec![("session-id".to_owned(), v.session.to_string())],
                ));
            }
            e.verrous.insert(
                ds,
                VerrouNord {
                    datastore: ds,
                    session: moi,
                    utilisateur: identite.nom.clone(),
                },
            );
            Ok(())
        }

        fn construire_plan(e: &mut EtatCoeur) -> Result<PlanNord, ErreurNord> {
            let difference =
                diff(&e.running, &e.candidate).map_err(|x| ErreurNord::Donnees(Box::new(x)))?;
            let equipement =
                IdEquipement::nouveau("sim-r1").map_err(|x| ErreurNord::Stockage(Box::new(x)))?;
            e.sequence += 1;
            let vide = difference.est_vide();
            let mut plan = Plan {
                id: IdTransaction::depuis_valeur(e.sequence),
                equipement: equipement.clone(),
                version_base: NumeroCommit(e.version),
                cible: IdDatastore::Running,
                edition_envoyee: difference.en_edition(Suppression::Delete),
                difference,
                voulue: e.candidate.clone(),
                charge: Vec::new(),
                etapes: if vide {
                    Vec::new()
                } else {
                    vec![EtapePlan::Editer(IdDatastore::Running)]
                },
                empreinte: EmpreintePlan::depuis_octets([0; 32]),
                operation_defaut: OperationParDefaut::Fusion,
                empreinte_schema: e.candidate.empreinte_schema(),
                mode_defauts: ModeDefauts::Explicite,
            };
            let texte = plan.resume();
            plan.charge = texte.into_bytes();
            plan.empreinte = EmpreintePlan::depuis_octets(empreinte_de(&plan.charge));
            e.plans.push(empreinte_de(&plan.charge));
            Ok(PlanNord {
                empreinte: plan.empreinte,
                equipements: vec![equipement],
                vide,
                plan,
            })
        }

        /// La règle de validation de l'exemple (équivalent d'un `must`) : un `mtu` de moins de 576 est
        /// refusé, avec le chemin de la feuille.
        fn valider_arbre(arbre: &ArbreDonnees) -> Result<(), ErreurNord> {
            for liste in ["item", "slot"] {
                for entree in entrees(arbre, liste) {
                    let c = format!("{entree}/mtu");
                    if let Some(v) = lire(arbre, &c)
                        && v.parse::<u32>().is_ok_and(|n| n < 576)
                    {
                        return Err(proto(
                            EtiquetteErreur::BadElement,
                            "validation refusee : regle de coherence violee".to_owned(),
                            Some(c),
                            Some("must-violation"),
                            Vec::new(),
                        ));
                    }
                }
            }
            Ok(())
        }
    }

    impl Coeur for CoeurTest {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            schema()
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            pret(Err(ErreurNord::Usage {
                message: "pas d'équipement dans ces tests".to_owned(),
            }))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            pret(Ok(Vec::new()))
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            datastore: Datastore,
            cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let mut e = self.g();
            e.appels.push("lire_config".to_owned());
            let arbre = match datastore {
                Datastore::Running => &e.running,
                Datastore::Candidate => &e.candidate,
            };
            let r = if cible.chemin().est_racine() {
                arbre.clone()
            } else {
                arbre.extraire(std::slice::from_ref(cible.chemin()))
            };
            pret(Ok(if r.est_vide() { None } else { Some(r) }))
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let mut e = self.g();
            e.appels.push("lire_etat".to_owned());
            let r = if cible.chemin().est_racine() {
                e.etat.clone()
            } else {
                e.etat.extraire(std::slice::from_ref(cible.chemin()))
            };
            pret(Ok(if r.est_vide() { None } else { Some(r) }))
        }

        fn preparer_plan(
            &self,
            _identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            let mut e = self.g();
            e.appels.push("preparer_plan".to_owned());
            let mut voulue = e.running.clone();
            for m in modifications {
                match m.cible {
                    CibleModification::Edition(ed) => {
                        if let Err(x) =
                            appliquer_edition(&mut voulue, &ed, OperationParDefaut::Fusion)
                        {
                            return pret(Err(ErreurNord::Donnees(Box::new(x))));
                        }
                    }
                    CibleModification::Voulue(a) => voulue = a,
                }
            }
            let sauve = std::mem::replace(&mut e.candidate, voulue);
            let r = CoeurTest::construire_plan(&mut e);
            e.candidate = sauve;
            pret(r)
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            let mut e = self.g();
            e.appels.push("preparer_plan_candidate".to_owned());
            if e.base_candidate != e.version {
                return pret(Err(proto(
                    EtiquetteErreur::OperationFailed,
                    "CANDIDATE-PERIME : running a change depuis la copie de travail".to_owned(),
                    None,
                    Some("candidate-perime"),
                    Vec::new(),
                )));
            }
            pret(CoeurTest::construire_plan(&mut e))
        }

        fn appliquer_plan(
            &self,
            identite: &Identite,
            plan: &PlanNord,
            options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            let mut e = self.g();
            e.appels.push("appliquer_plan".to_owned());
            let charge = String::from_utf8_lossy(&plan.plan.charge).into_owned();
            let empreinte = empreinte_de(&plan.plan.charge);
            e.appliques.push(AppelAppliquer {
                sans_effet: options.sans_effet,
                empreinte,
                options: options.clone(),
                auteur: identite.nom.clone(),
            });
            if options.sans_effet {
                return pret(Ok(ResultatCommitNord {
                    transaction: plan.plan.id,
                    version: None,
                    plan_texte: Some(charge),
                }));
            }
            let moi = session_de(identite);
            if let Some(v) = e.verrous.get(&Datastore::Running)
                && v.session != moi
            {
                let message = format!(
                    "verrou running tenu par la session {} ({})",
                    v.session, v.utilisateur
                );
                let info = vec![("session-id".to_owned(), v.session.to_string())];
                return pret(Err(proto(
                    EtiquetteErreur::LockDenied,
                    message,
                    None,
                    None,
                    info,
                )));
            }
            if plan.plan.version_base != NumeroCommit(e.version) {
                return pret(Err(proto(
                    EtiquetteErreur::OperationFailed,
                    "CANDIDATE-PERIME : plan perime".to_owned(),
                    None,
                    Some("candidate-perime"),
                    Vec::new(),
                )));
            }
            if e.refus {
                return pret(Err(proto(
                    EtiquetteErreur::OperationFailed,
                    "REFUS-EQUIPEMENT sim-r1 : commande refusee".to_owned(),
                    None,
                    None,
                    Vec::new(),
                )));
            }
            let avant = e.running.clone();
            e.running = plan.plan.voulue.clone();
            e.candidate = plan.plan.voulue.clone();
            e.version += 1;
            e.base_candidate = e.version;
            e.envois.push(Envoi { charge, empreinte });
            let mut texte = options.message.clone();
            if let Some(c) = &options.commentaire {
                texte.push(' ');
                texte.push_str(c);
            }
            if let Some(l) = &options.etiquette {
                texte.push(' ');
                texte.push_str(l);
            }
            let numero = NumeroCommit(e.version);
            let message = message_de_commit(&texte, plan.plan.id);
            let horodatage = Horodatage(e.horloge);
            e.historique.push(ResumeCommit {
                numero,
                auteur: identite.nom.clone(),
                horodatage,
                message,
                equipements: plan.equipements.clone(),
            });
            if let Some(ConfirmeNord { delai, persist }) = &options.confirme {
                let echeance = e.horloge + delai.as_secs();
                e.confirmation = Some(Confirmation {
                    avant,
                    session: identite.session,
                    utilisateur: identite.nom.clone(),
                    persist: persist.clone(),
                    echeance,
                });
            }
            pret(Ok(ResultatCommitNord {
                transaction: plan.plan.id,
                version: Some(numero),
                plan_texte: None,
            }))
        }

        fn modifier_candidate(
            &self,
            identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("modifier_candidate".to_owned());
            let moi = session_de(identite);
            if let Some(v) = e.verrous.get(&Datastore::Candidate)
                && v.session != moi
            {
                let message = format!(
                    "verrou candidate tenu par la session {} ({})",
                    v.session, v.utilisateur
                );
                let info = vec![("session-id".to_owned(), v.session.to_string())];
                return pret(Err(proto(
                    EtiquetteErreur::LockDenied,
                    message,
                    None,
                    None,
                    info,
                )));
            }
            for m in modifications {
                match m.cible {
                    CibleModification::Edition(ed) => {
                        if let Err(x) =
                            appliquer_edition(&mut e.candidate, &ed, OperationParDefaut::Fusion)
                        {
                            return pret(Err(ErreurNord::Donnees(Box::new(x))));
                        }
                    }
                    CibleModification::Voulue(a) => e.candidate = a,
                }
            }
            pret(Ok(()))
        }

        fn valider(&self, _identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("valider".to_owned());
            let arbre = match datastore {
                Datastore::Running => &e.running,
                Datastore::Candidate => &e.candidate,
            };
            pret(CoeurTest::valider_arbre(arbre))
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("annuler_candidate".to_owned());
            e.candidate = e.running.clone();
            e.base_candidate = e.version;
            pret(Ok(()))
        }

        fn poser_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            self.g().appels.push("poser_verrou".to_owned());
            pret(self.poser_verrou_interne(identite, datastore))
        }

        fn liberer_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("liberer_verrou".to_owned());
            let moi = session_de(identite);
            if e.verrous.get(&datastore).is_some_and(|v| v.session == moi) {
                e.verrous.remove(&datastore);
                return pret(Ok(()));
            }
            pret(Err(proto(
                EtiquetteErreur::OperationFailed,
                "verrou non detenu par cette session".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn session_terminee(&self, session: u32) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("session_terminee".to_owned());
            e.terminees.push(session);
            e.verrous.retain(|_, v| v.session != session);
            let a_annuler = e
                .confirmation
                .as_ref()
                .is_some_and(|c| c.session == Some(session) && c.persist.is_none());
            if a_annuler && let Some(c) = e.confirmation.take() {
                e.running = c.avant.clone();
                e.candidate = c.avant;
                e.version += 1;
                e.base_candidate = e.version;
                e.retours_auto += 1;
            }
            pret(Ok(()))
        }

        fn tenant_verrou(&self, datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            pret(Ok(self.verrou_de(datastore)))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            let mut e = self.g();
            e.appels.push("etat_confirmation".to_owned());
            let horloge = e.horloge;
            pret(Ok(e.confirmation.as_ref().map(|c| EtatConfirmationNord {
                persist: c.persist.clone(),
                secondes_restantes: c.echeance.saturating_sub(horloge),
                utilisateur: c.utilisateur.clone(),
            })))
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("confirmer".to_owned());
            if e.confirmation.take().is_some() {
                e.confirmations += 1;
                return pret(Ok(()));
            }
            pret(Err(proto(
                EtiquetteErreur::OperationFailed,
                "aucun commit confirme en cours".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            let mut e = self.g();
            e.appels.push("annuler_confirmation".to_owned());
            if let Some(c) = e.confirmation.take() {
                e.running = c.avant.clone();
                e.candidate = c.avant;
                e.version += 1;
                e.base_candidate = e.version;
                e.retours_auto += 1;
                return pret(Ok(()));
            }
            pret(Err(proto(
                EtiquetteErreur::OperationFailed,
                "aucun commit confirme en cours".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            _entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            pret(Err(proto(
                EtiquetteErreur::OperationNotSupported,
                "aucune operation dans ces tests".to_owned(),
                None,
                None,
                Vec::new(),
            )))
        }

        fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            pret(Ok(YANG.to_owned()))
        }

        fn historique(
            &self,
            _identite: &Identite,
            limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            let e = self.g();
            pret(Ok(e
                .historique
                .iter()
                .rev()
                .take(limite)
                .cloned()
                .collect()))
        }
    }

    // ------------------------------------------------------------------ authentificateur de test

    fn compteur() -> u64 {
        static C: AtomicU64 = AtomicU64::new(0);
        C.fetch_add(1, Ordering::Relaxed)
    }

    fn nanos() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    /// Authentificateur en mémoire : un seul secret, tiré par le test.
    struct AuthTest {
        secret: String,
    }

    impl Authentificateur for AuthTest {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: std::net::IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            if mot_de_passe == self.secret {
                Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
            } else {
                Err(ErreurNord::Authentification {
                    raison: "refusée".to_owned(),
                })
            }
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: std::net::IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusée".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: std::net::IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "refusée".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ banc et terminal

    struct Banc {
        coeur: Arc<CoeurTest>,
        ctx: Arc<ContextePortes>,
        secret: String,
        prochain: Mutex<u32>,
    }

    impl Banc {
        fn nouveau() -> Banc {
            let coeur = CoeurTest::nouveau();
            let secret = format!("t{:x}{:x}", nanos(), compteur());
            let auth = Arc::new(AuthTest {
                secret: secret.clone(),
            });
            let ctx = Arc::new(ContextePortes::nouveau(
                coeur.clone(),
                auth,
                LimitesPortes::default(),
            ));
            Banc {
                coeur,
                ctx,
                secret,
                prochain: Mutex::new(100),
            }
        }

        /// Banc dont `running` et `candidate` partent de la configuration initiale.
        fn avec_config() -> Banc {
            let b = Banc::nouveau();
            b.coeur.precharger(config_initiale());
            b
        }

        fn info(&self, nom: &str) -> InfoSession {
            let mut p = self.prochain.lock().unwrap_or_else(PoisonError::into_inner);
            *p += 1;
            let id = *p;
            InfoSession {
                id,
                identite: Identite::nouvelle(
                    nom,
                    Methode::MotDePasse,
                    std::net::IpAddr::from([127, 0, 0, 1]),
                    Porte::Cli,
                )
                .avec_session(id),
                ouverte_le: Horodatage(0),
                rpc_recus: 0,
                rpc_en_erreur: 0,
            }
        }

        async fn terminal(&self, nom: &str) -> Terminal {
            self.terminal_avec(nom, ParametresTerminal::par_defaut())
                .await
        }

        async fn terminal_avec(&self, nom: &str, params: ParametresTerminal) -> Terminal {
            self.terminal_pour(self.info(nom), params).await
        }

        async fn terminal_pour(&self, info: InfoSession, params: ParametresTerminal) -> Terminal {
            let id = info.id;
            let mut session = SessionCli::nouvelle(self.ctx.clone(), info, params);
            let ouverture = nettoyer(&session.ouverture_octets());
            Terminal {
                session,
                id,
                ouverture,
                ferme: false,
            }
        }
    }

    struct Terminal {
        session: SessionCli,
        id: u32,
        ouverture: String,
        ferme: bool,
    }

    /// Texte lisible d'une sortie : séquences d'échappement retirées, retours chariot retirés.
    fn nettoyer(octets: &[u8]) -> String {
        let texte = String::from_utf8_lossy(octets);
        let mut s = String::new();
        let mut it = texte.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\u{1b}' {
                if it.peek() == Some(&'[') {
                    it.next();
                    while let Some(&d) = it.peek() {
                        it.next();
                        if d.is_ascii_alphabetic() || d == '~' {
                            break;
                        }
                    }
                } else {
                    it.next();
                }
            } else if c != '\r' {
                s.push(c);
            }
        }
        s
    }

    /// Le corps d'une réponse : sans la ligne d'écho de la commande (jusqu'au premier saut de
    /// ligne) ni la dernière ligne (l'invite, sans saut de ligne final).
    fn corps(sortie: &str) -> String {
        let apres = match sortie.find('\n') {
            Some(i) => &sortie[i + 1..],
            None => "",
        };
        match apres.rfind('\n') {
            Some(i) => apres[..=i].to_owned(),
            None => String::new(),
        }
    }

    impl Terminal {
        async fn envoyer(&mut self, octets: &[u8]) -> String {
            let sortie = self.session.recevoir_octets(octets).await;
            if sortie.fermer {
                self.ferme = true;
            }
            nettoyer(&sortie.octets)
        }

        /// Tape `texte` puis Entrée ; rend tout ce que la session écrit (écho, résultat, invite).
        async fn ligne(&mut self, texte: &str) -> String {
            self.envoyer(format!("{texte}\r").as_bytes()).await
        }

        /// Comme `ligne`, rend seulement le corps du résultat.
        async fn commande(&mut self, texte: &str) -> String {
            let s = self.ligne(texte).await;
            corps(&s)
        }

        fn invite(&self) -> &'static str {
            self.session.invite()
        }

        fn en_configuration(&self) -> bool {
            invite_config(self.invite())
        }

        fn en_operationnel(&self) -> bool {
            invite_operationnelle(self.invite())
        }
    }

    fn invite_operationnelle(invite: &str) -> bool {
        invite.trim_end().ends_with('#') && !invite.contains("(config")
    }

    fn invite_config(invite: &str) -> bool {
        invite.trim_end().ends_with('#') && invite.contains("(config")
    }

    /// Entre en configuration et rend le terminal prêt.
    async fn en_config(b: &Banc, nom: &str) -> Terminal {
        let mut t = b.terminal(nom).await;
        t.ligne("configure").await;
        assert!(
            t.en_configuration(),
            "configure doit passer en configuration"
        );
        t
    }

    // ------------------------------------------------------------------ bout en bout SSH

    struct Dossier {
        chemin: PathBuf,
    }

    impl Dossier {
        fn nouveau() -> Dossier {
            let chemin = std::env::temp_dir().join(format!(
                "nos-wp419t-{}-{}-{}",
                std::process::id(),
                nanos(),
                compteur()
            ));
            if let Err(e) = std::fs::create_dir_all(&chemin) {
                panic!("dossier temporaire impossible : {e}");
            }
            Dossier { chemin }
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.chemin);
        }
    }

    /// Fabrique de test : une `SessionCli` par session ouverte par le serveur SSH.
    struct FabriqueTest {
        ctx: Arc<ContextePortes>,
    }

    impl FabriqueSessionCli for FabriqueTest {
        fn ouvrir(
            &self,
            info: InfoSession,
            terminal: ParametresTerminal,
        ) -> Box<dyn SessionOctets> {
            Box::new(SessionCli::nouvelle(self.ctx.clone(), info, terminal))
        }
    }

    struct Serveur {
        banc: Banc,
        serveur: ServeurSsh,
        _dossier: Dossier,
    }

    impl Serveur {
        fn adresse(&self) -> SocketAddr {
            self.serveur.adresse_locale()
        }
    }

    /// Démarre le serveur SSH de la CLI sur un port libre, avec une clé d'hôte générée ici.
    async fn demarrer(banc: Banc) -> Serveur {
        let dossier = Dossier::nouveau();
        let paire = match rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519) {
            Ok(p) => p,
            Err(e) => panic!("clé d'hôte non générée : {e}"),
        };
        let fichier = dossier.chemin.join("hote_ed25519");
        if let Err(e) = std::fs::write(&fichier, paire.serialize_pem()) {
            panic!("clé d'hôte non écrite : {e}");
        }
        let config = ConfigSsh::nouvelle(
            ([127, 0, 0, 1], 0).into(),
            vec![CleHote {
                algorithme: "ssh-ed25519".to_owned(),
                chemin: fichier,
            }],
        );
        let fabrique = Arc::new(FabriqueTest {
            ctx: banc.ctx.clone(),
        });
        let auth: Arc<dyn Authentificateur> = Arc::new(AuthTest {
            secret: banc.secret.clone(),
        });
        let limites = LimitesPortes::default();
        let serveur = match demarrer_serveur_ssh(
            &config,
            auth,
            SousSysteme::Cli(fabrique),
            banc.ctx.sessions.clone(),
            &limites,
        )
        .await
        {
            Ok(s) => s,
            Err(e) => panic!("serveur SSH non démarré : {e}"),
        };
        Serveur {
            banc,
            serveur,
            _dossier: dossier,
        }
    }

    struct ClientSsh;

    impl client::Handler for ClientSsh {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _cle: &PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    const DELAI: Duration = Duration::from_secs(10);

    async fn connecter(
        adresse: SocketAddr,
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> (client::Handle<ClientSsh>, bool) {
        let config = Arc::new(client::Config::default());
        let mut handle = match client::connect(config, adresse, ClientSsh).await {
            Ok(h) => h,
            Err(e) => panic!("connexion SSH impossible : {e}"),
        };
        let accepte = match handle
            .authenticate_password(utilisateur.to_owned(), mot_de_passe.to_owned())
            .await
        {
            Ok(r) => r.success(),
            Err(e) => panic!("échange d'authentification impossible : {e}"),
        };
        (handle, accepte)
    }

    /// Ce que le client a lu sur un canal.
    struct Lecture {
        texte: String,
        ferme: bool,
        echecs: u32,
    }

    /// Lit sur le canal jusqu'à ce que `fini(texte)` soit vrai, que le canal se ferme ou que le délai
    /// passe.
    async fn lire_jusqua(
        canal: &mut Channel<client::Msg>,
        delai: Duration,
        fini: impl Fn(&str) -> bool,
    ) -> Lecture {
        let mut l = Lecture {
            texte: String::new(),
            ferme: false,
            echecs: 0,
        };
        let fin = tokio::time::Instant::now() + delai;
        while !fini(&l.texte) {
            let reste = fin.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(reste, canal.wait()).await {
                Err(_) => break,
                Ok(None | Some(ChannelMsg::Eof | ChannelMsg::Close)) => {
                    l.ferme = true;
                    break;
                }
                Ok(Some(ChannelMsg::Data { data })) => {
                    l.texte.push_str(&nettoyer(&data));
                }
                Ok(Some(ChannelMsg::Failure)) => l.echecs += 1,
                Ok(Some(_)) => {}
            }
        }
        l
    }

    /// Ouvre un terminal : `pty-req` puis `shell` ; rend le canal et ce qui est lu jusqu'à l'invite.
    async fn ouvrir_shell(handle: &client::Handle<ClientSsh>) -> (Channel<client::Msg>, Lecture) {
        let mut canal = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => panic!("canal refusé : {e}"),
        };
        if let Err(e) = canal
            .request_pty(true, "xterm-256color", 100, 30, 0, 0, &[])
            .await
        {
            panic!("pty-req refusé : {e}");
        }
        if let Err(e) = canal.request_shell(true).await {
            panic!("shell refusé : {e}");
        }
        let l = lire_jusqua(&mut canal, DELAI, |t| t.contains('#')).await;
        (canal, l)
    }

    /// Envoie une ligne et lit jusqu'à la prochaine invite (un `#` après le saut de ligne de l'écho).
    async fn ssh_ligne(canal: &mut Channel<client::Msg>, texte: &str) -> Lecture {
        if let Err(e) = canal.data(format!("{texte}\r").as_bytes()).await {
            panic!("envoi impossible : {e}");
        }
        lire_jusqua(canal, DELAI, |t| match t.find('\n') {
            Some(i) => t[i..].trim_end().ends_with('#'),
            None => false,
        })
        .await
    }

    /// Attend (par sondage) qu'une condition devienne vraie, au plus `DELAI`.
    async fn attendre(condition: impl Fn() -> bool) -> bool {
        let fin = tokio::time::Instant::now() + DELAI;
        while tokio::time::Instant::now() < fin {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        condition()
    }

    // ================================================================== SESSION

    #[tokio::test]
    async fn session_invite_operationnelle() {
        // exigence: NSO-CLI-MODE-02, NSO-CLI-STYLE-01
        // Machine à états : la session démarre en mode opérationnel, bannière et invite écrites.
        let b = Banc::nouveau();
        let t = b.terminal("admin").await;
        assert!(
            t.ouverture.trim_end().ends_with('#'),
            "l'ouverture doit finir par l'invite : {:?}",
            t.ouverture
        );
        assert!(!t.ouverture.contains("(config"));
        assert!(t.en_operationnel());
        // Bout en bout : SSH avec un bon mot de passe, `pty-req` puis `shell`.
        let s = demarrer(Banc::nouveau()).await;
        let (handle, accepte) = connecter(s.adresse(), "admin", &s.banc.secret).await;
        assert!(accepte, "le bon mot de passe doit être accepté");
        let (_canal, lu) = ouvrir_shell(&handle).await;
        assert_eq!(lu.echecs, 0, "pty-req et shell doivent être acceptés");
        assert!(lu.texte.contains('#'), "invite attendue : {:?}", lu.texte);
        assert!(!lu.texte.contains("(config"));
        assert_eq!(s.banc.ctx.sessions.nombre(), 1);
        s.serveur.arreter().await;
    }

    #[tokio::test]
    async fn session_mauvais_mot_de_passe() {
        // exigence: BRIEF-SEC-1, RFC6242-6-MUST-2
        let s = demarrer(Banc::nouveau()).await;
        let (handle, accepte) = connecter(s.adresse(), "admin", "mauvais-mot-de-passe").await;
        assert!(!accepte, "un mauvais mot de passe doit être refusé");
        // Aucun échange avant l'authentification : pas de session, pas d'invite.
        assert_eq!(s.banc.ctx.sessions.nombre(), 0);
        if let Ok(mut canal) = handle.channel_open_session().await {
            let _ = canal.request_shell(true).await;
            let l = lire_jusqua(&mut canal, Duration::from_millis(800), |t| t.contains('#')).await;
            assert!(
                !l.texte.contains('#'),
                "aucune invite sans authentification"
            );
        }
        assert_eq!(s.banc.ctx.sessions.nombre(), 0);
        s.serveur.arreter().await;
    }

    #[tokio::test]
    async fn session_exit_ferme_et_libere() {
        // exigence: NSO-CLI-MODE-08
        // Machine à états : `exit` au mode opérationnel ferme la session et la termine côté cœur.
        let b = Banc::nouveau();
        let mut t = b.terminal("admin").await;
        t.ligne("exit").await;
        assert!(t.ferme, "exit en mode opérationnel doit fermer la session");
        assert!(
            b.coeur.g().terminees.contains(&t.id),
            "le cœur doit être prévenu de la fin de la session"
        );
        // Bout en bout : le canal se ferme, la session sort du registre, le verrou est libéré.
        let s = demarrer(Banc::nouveau()).await;
        let (handle, accepte) = connecter(s.adresse(), "admin", &s.banc.secret).await;
        assert!(accepte);
        let (mut canal, _) = ouvrir_shell(&handle).await;
        let id = s.banc.ctx.sessions.lister().first().map(|i| i.id);
        let Some(id) = id else {
            panic!("la session doit être au registre");
        };
        let identite = Identite::nouvelle(
            "admin",
            Methode::MotDePasse,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        )
        .avec_session(id);
        s.banc.coeur.g().verrous.insert(
            Datastore::Running,
            VerrouNord {
                datastore: Datastore::Running,
                session: session_de(&identite),
                utilisateur: "admin".to_owned(),
            },
        );
        if let Err(e) = canal.data(&b"exit\r"[..]).await {
            panic!("envoi impossible : {e}");
        }
        let l = lire_jusqua(&mut canal, DELAI, |_| false).await;
        assert!(l.ferme, "le serveur doit fermer le canal après `exit`");
        let registre = s.banc.ctx.sessions.clone();
        assert!(attendre(|| registre.nombre() == 0).await);
        let coeur = s.banc.coeur.clone();
        assert!(attendre(|| coeur.verrou_de(Datastore::Running).is_none()).await);
        assert!(coeur.g().terminees.contains(&id));
        s.serveur.arreter().await;
    }

    #[tokio::test]
    async fn session_coupure_perd_les_changements() {
        // exigence: NSO-CLI-MODE-04
        // Une coupure brutale du client avec des changements non validés : rien n'atteint `running`,
        // la session sort du registre, aucun verrou ne reste (le cœur est prévenu).
        let s = demarrer(Banc::avec_config()).await;
        let (handle, accepte) = connecter(s.adresse(), "alice", &s.banc.secret).await;
        assert!(accepte);
        let (mut canal, _) = ouvrir_shell(&handle).await;
        ssh_ligne(&mut canal, "configure").await;
        ssh_ligne(&mut canal, "ex top name R7").await;
        let id = s.banc.ctx.sessions.lister().first().map(|i| i.id);
        let Some(id) = id else {
            panic!("la session doit être au registre");
        };
        s.banc.coeur.g().verrous.insert(
            Datastore::Candidate,
            VerrouNord {
                datastore: Datastore::Candidate,
                session: id,
                utilisateur: "alice".to_owned(),
            },
        );
        // Coupure sans `exit` : le client ferme la connexion.
        drop(canal);
        let _ = handle
            .disconnect(russh::Disconnect::ByApplication, "coupure", "fr")
            .await;
        drop(handle);
        let registre = s.banc.ctx.sessions.clone();
        assert!(
            attendre(|| registre.nombre() == 0).await,
            "session non retirée"
        );
        let coeur = s.banc.coeur.clone();
        assert!(attendre(|| coeur.verrou_de(Datastore::Candidate).is_none()).await);
        assert!(coeur.g().terminees.contains(&id));
        assert_eq!(lire(&coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(coeur.historique_len(), 0);
        s.serveur.arreter().await;
    }

    #[tokio::test]
    async fn session_exec_non_interactif() {
        // exigence: NSO-CLI-COMMANDE-07
        // Choix du contrat : sur le port de la CLI, `exec` est refusé (un message est écrit avant la
        // fermeture du canal) ; une exécution suivie de la fermeture serait aussi admise. Dans les
        // deux cas : le canal se ferme, aucune écriture, la session sort du registre.
        let s = demarrer(Banc::avec_config()).await;
        let (handle, accepte) = connecter(s.adresse(), "admin", &s.banc.secret).await;
        assert!(accepte);
        let mut canal = match handle.channel_open_session().await {
            Ok(c) => c,
            Err(e) => panic!("canal refusé : {e}"),
        };
        if let Err(e) = canal.exec(true, "show history").await {
            panic!("envoi de exec impossible : {e}");
        }
        let l = lire_jusqua(&mut canal, DELAI, |_| false).await;
        assert!(l.ferme, "le canal doit être fermé après exec");
        let registre = s.banc.ctx.sessions.clone();
        assert!(attendre(|| registre.nombre() == 0).await);
        assert_eq!(s.banc.coeur.historique_len(), 0);
        assert_eq!(s.banc.coeur.nb_envois(), 0);
        s.serveur.arreter().await;
    }

    // ================================================================== MODES

    #[tokio::test]
    async fn mode_configure_invite() {
        // exigence: NSO-CLI-MODE-03, NSO-CLI-MODE-06
        let b = Banc::nouveau();
        let mut t = b.terminal("admin").await;
        let op = t.invite();
        assert!(invite_operationnelle(op));
        let sortie = t.ligne("configure").await;
        assert!(t.en_configuration(), "invite de configuration attendue");
        assert!(sortie.trim_end().ends_with(t.invite().trim_end()));
        // `config terminal` : copie de travail sans verrou.
        assert!(b.coeur.verrou_de(Datastore::Candidate).is_none());
        assert!(b.coeur.verrou_de(Datastore::Running).is_none());
        // `exit` au premier niveau : retour au mode opérationnel, sans fermer la session.
        t.ligne("exit").await;
        assert!(t.en_operationnel());
        assert_eq!(t.invite(), op);
        assert!(!t.ferme);
    }

    #[tokio::test]
    async fn mode_sous_mode_exit_top_end() {
        // exigence: NSO-CLI-MODE-08
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        let racine = t.invite();
        t.ligne("ex top").await;
        let p1 = t.invite();
        assert!(invite_config(p1));
        assert_ne!(p1, racine, "l'invite doit changer dans un sous-mode");
        t.ligne("item a").await;
        let p2 = t.invite();
        assert!(invite_config(p2));
        assert_ne!(p2, p1);
        t.ligne("exit").await;
        assert_eq!(t.invite(), p1, "exit remonte d'un niveau");
        t.ligne("item a").await;
        assert_eq!(t.invite(), p2);
        t.ligne("top").await;
        assert_eq!(t.invite(), racine, "top revient à la racine");
        // La forme d'une seule ligne entre aussi dans un sous-mode.
        t.ligne("ex top item a").await;
        assert_ne!(t.invite(), racine);
        t.ligne("top").await;
        assert_eq!(t.invite(), racine);
        // `end` quitte le mode configuration depuis un sous-mode, sans fermer la session.
        t.ligne("ex top").await;
        t.ligne("end").await;
        assert!(t.en_operationnel(), "end quitte le mode configuration");
        assert!(!t.ferme);
    }

    #[tokio::test]
    async fn mode_end_avec_changements_non_valides() {
        // exigence: NSO-CLI-MODE-04
        // Choix du contrat : `end` avec des changements non validés demande confirmation ou laisse la
        // copie de travail (partagée) en l'état. Dans les deux cas : les changements sont gardés tant
        // que l'utilisateur ne confirme pas l'abandon, et `running` ne change pas.
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R9").await;
        let _ = t.ligne("end").await;
        // On ne confirme rien : Ctrl-C annule toute question en attente.
        let _ = t.envoyer(&[0x03]).await;
        assert_eq!(
            lire(&b.coeur.candidate(), NOM).as_deref(),
            Some("R9"),
            "les changements sont gardés"
        );
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(
            b.coeur.nb_appels("annuler_candidate"),
            0,
            "rien n'a été abandonné"
        );
        assert_eq!(b.coeur.nb_envois(), 0);
    }

    #[tokio::test]
    async fn mode_ctrl_z_et_ctrl_c() {
        // exigence: NSO-CLI-EDITION-06
        let b = Banc::nouveau();
        let mut t = en_config(&b, "admin").await;
        // Ctrl-Z : comme `end`.
        t.envoyer(&[0x1a]).await;
        assert!(t.en_operationnel(), "Ctrl-Z doit quitter la configuration");
        // Ctrl-C : efface la ligne ; la ligne `configure` n'est donc pas exécutée.
        t.envoyer(b"configure").await;
        t.envoyer(&[0x03]).await;
        t.envoyer(b"\r").await;
        assert!(t.en_operationnel(), "Ctrl-C doit effacer la ligne en cours");
        assert!(!t.ferme);
        // Une ligne tapée après Ctrl-C est bien prise en compte seule.
        t.ligne("configure").await;
        assert!(t.en_configuration());
    }

    // ================================================================== COPIE DE TRAVAIL ET COMMIT

    #[tokio::test]
    async fn config_copie_privee_isolee() {
        // exigence: NSO-CLI-MODE-04, NSO-CLI-MODE-05, NSO-CLI-MODE-06
        let b = Banc::avec_config();
        let mut a = en_config(&b, "alice").await;
        let mut autre = b.terminal("bob").await;
        a.ligne("ex top name R2").await;
        // La copie de travail porte le changement ; `running` non.
        assert_eq!(lire(&b.coeur.candidate(), NOM).as_deref(), Some("R2"));
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        let vue = a.commande("show configuration").await;
        assert!(
            vue.contains("R2"),
            "show configuration doit montrer le changement : {vue:?}"
        );
        // Une autre session voit `running`, donc pas encore le changement.
        let ailleurs = autre.commande("show running-config").await;
        assert!(ailleurs.contains("R1"), "running affiché : {ailleurs:?}");
        assert!(
            !ailleurs.contains("R2"),
            "le changement n'est pas encore dans running"
        );
        assert_eq!(b.coeur.nb_envois(), 0);
    }

    #[tokio::test]
    async fn commit_atteint_running_et_equipement() {
        // exigence: NSO-CLI-MODE-04, BRIEF-SIG-3
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R2").await;
        assert_eq!(
            lire(&b.coeur.running(), NOM).as_deref(),
            Some("R1"),
            "rien avant commit"
        );
        let sortie = t.ligne("commit").await;
        assert!(sortie.trim_end().ends_with(t.invite().trim_end()));
        assert_eq!(
            lire(&b.coeur.running(), NOM).as_deref(),
            Some("R2"),
            "running change"
        );
        assert_eq!(b.coeur.nb_envois(), 1, "l'équipement simulé a reçu le plan");
        assert!(b.coeur.g().envois[0].charge.contains("R2"));
        let e = b.coeur.g();
        assert_eq!(e.historique.len(), 1, "une transaction dans l'historique");
        assert_eq!(e.historique[0].auteur, "admin");
        assert!(
            e.historique[0].message.starts_with("cli commit"),
            "message de commit : {:?}",
            e.historique[0].message
        );
        let appel = &e.appliques[e.appliques.len() - 1];
        assert_eq!(appel.auteur, "admin");
        assert!(!appel.sans_effet);
        drop(e);
        assert!(
            t.en_configuration(),
            "on reste en configuration après commit"
        );
    }

    #[tokio::test]
    async fn commit_echec_garde_la_copie() {
        // exigence: NSO-CLI-CONFIG-04
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R2").await;
        b.coeur.refuser_equipement(true);
        let sortie = t.ligne("commit").await;
        assert!(
            sortie.contains("REFUS-EQUIPEMENT"),
            "le message d'erreur doit être affiché : {sortie:?}"
        );
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(b.coeur.nb_envois(), 0, "l'équipement n'a rien reçu");
        assert_eq!(b.coeur.historique_len(), 0);
        assert_eq!(
            lire(&b.coeur.candidate(), NOM).as_deref(),
            Some("R2"),
            "copie gardée"
        );
        assert!(t.en_configuration());
        // La copie gardée est utilisable : le commit suivant réussit.
        b.coeur.refuser_equipement(false);
        t.ligne("commit").await;
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R2"));
        assert_eq!(b.coeur.nb_envois(), 1);
    }

    #[tokio::test]
    async fn commit_dry_run_egal_a_l_envoye() {
        // exigence: NSO-CLI-CONFIG-03, BRIEF-SIG-1
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R9").await;
        t.ligne("ex top item a mtu 1300").await;
        let montre = t.commande("commit dry-run").await;
        assert!(
            montre.contains("R9"),
            "le plan affiché doit montrer la nouvelle valeur : {montre:?}"
        );
        assert!(montre.contains("1300"));
        // Rien n'est envoyé, rien ne change.
        assert_eq!(b.coeur.nb_envois(), 0);
        assert_eq!(b.coeur.historique_len(), 0);
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(lire(&b.coeur.candidate(), NOM).as_deref(), Some("R9"));
        // Un `commit` juste après envoie exactement ce qui a été montré.
        t.ligne("commit").await;
        let e = b.coeur.g();
        assert_eq!(e.envois.len(), 1);
        let envoye = &e.envois[0];
        assert!(envoye.charge.contains("R9") && envoye.charge.contains("1300"));
        // Tous les plans montrés ou envoyés ont la même empreinte que celui qui est appliqué.
        for appel in &e.appliques {
            assert_eq!(
                appel.empreinte, envoye.empreinte,
                "plan différent de celui qui est envoyé"
            );
        }
        for plan in &e.plans {
            assert_eq!(*plan, envoye.empreinte, "second plan différent");
        }
        drop(e);
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R9"));
    }

    #[tokio::test]
    async fn commit_check() {
        // exigence: NSO-CLI-CONFIG-05
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        // Copie valide : la vérification passe, rien n'est appliqué.
        t.ligne("ex top name R2").await;
        let ok = t.commande("commit check").await;
        assert!(!ok.contains("must"));
        assert!(
            b.coeur.nb_appels("valider") >= 1,
            "la validation du cœur est appelée"
        );
        assert_eq!(b.coeur.nb_envois(), 0);
        assert_eq!(b.coeur.historique_len(), 0);
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        // Copie invalide (valeur sous le minimum) : erreur avec le chemin, copie gardée.
        t.ligne("ex top item a mtu 100").await;
        let mauvais = t.commande("commit check").await;
        let avec_chemin = mauvais.contains("[id='a']")
            || mauvais.contains("{a}")
            || mauvais.matches("mtu").count() >= 1 && mauvais.contains("item");
        assert!(avec_chemin, "l'erreur doit citer le chemin : {mauvais:?}");
        // `validate` donne le même verdict.
        let valide = t.commande("validate").await;
        let avec_chemin2 = valide.contains("[id='a']")
            || valide.contains("{a}")
            || valide.matches("mtu").count() >= 1 && valide.contains("item");
        assert!(avec_chemin2, "validate doit citer le chemin : {valide:?}");
        assert_eq!(b.coeur.nb_envois(), 0);
        assert_eq!(
            lire(&b.coeur.candidate(), "/ex-cli:ex/top/item[id='a']/mtu").as_deref(),
            Some("100")
        );
        assert_eq!(
            lire(&b.coeur.running(), "/ex-cli:ex/top/item[id='a']/mtu").as_deref(),
            Some("1500")
        );
    }

    #[tokio::test]
    async fn commit_confirme() {
        // exigence: NSO-CLI-CONFIG-07
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        // Sans confirmation : retour automatique après le délai (90 s, temps simulé).
        t.ligne("ex top name R2").await;
        t.ligne("commit confirmed 90").await;
        {
            let e = b.coeur.g();
            let appel = &e.appliques[e.appliques.len() - 1];
            let Some(c) = &appel.options.confirme else {
                panic!("le commit doit être demandé confirmé");
            };
            assert_eq!(
                c.delai,
                Duration::from_secs(90),
                "délai en secondes (contrat)"
            );
            assert!(c.persist.is_none());
        }
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R2"));
        assert_eq!(b.coeur.nb_envois(), 1);
        b.coeur.avancer(91);
        assert_eq!(b.coeur.g().retours_auto, 1, "retour automatique fait");
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(b.coeur.g().confirmations, 0, "la CLI n'a rien confirmé");
        // Avec `commit` avant la fin : la configuration reste.
        t.ligne("abort").await;
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R3").await;
        t.ligne("commit confirmed 90").await;
        b.coeur.avancer(30);
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R3"));
        t.ligne("commit").await;
        assert_eq!(b.coeur.g().confirmations, 1, "le commit confirme");
        b.coeur.avancer(200);
        assert_eq!(
            b.coeur.g().retours_auto,
            1,
            "pas de nouveau retour automatique"
        );
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R3"));
        // Sans valeur, le délai est celui du contrat : 600 s.
        t.ligne("ex top name R4").await;
        t.ligne("commit confirmed").await;
        {
            let e = b.coeur.g();
            let appel = &e.appliques[e.appliques.len() - 1];
            let Some(c) = &appel.options.confirme else {
                panic!("le commit doit être demandé confirmé");
            };
            assert_eq!(c.delai, Duration::from_secs(600));
        }
        t.ligne("commit").await;
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R4"));
    }

    #[tokio::test]
    async fn abort_et_revert() {
        // exigence: NSO-CLI-CONFIG-08
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R2").await;
        // `revert` : copie remise à `running`, on reste en configuration.
        t.ligne("revert").await;
        assert!(t.en_configuration(), "revert garde le mode configuration");
        assert_eq!(lire(&b.coeur.candidate(), NOM).as_deref(), Some("R1"));
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        // `abort` : copie jetée, retour au mode opérationnel.
        t.ligne("ex top name R3").await;
        assert_eq!(lire(&b.coeur.candidate(), NOM).as_deref(), Some("R3"));
        t.ligne("abort").await;
        assert!(t.en_operationnel(), "abort ramène au mode opérationnel");
        assert_eq!(lire(&b.coeur.candidate(), NOM).as_deref(), Some("R1"));
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(b.coeur.nb_envois(), 0);
        assert_eq!(b.coeur.historique_len(), 0);
    }

    #[tokio::test]
    async fn commit_conflit_entre_copies() {
        // exigence: NSO-CLI-CONFIG-04
        // `candidate` est partagé (contrat) : le conflit est une écriture d'une autre porte sur
        // `running` pendant la copie de travail. Le `commit` échoue avec l'erreur de copie périmée,
        // rien n'est écrasé, la copie est gardée.
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name A1").await;
        b.coeur.ecriture_directe(NOM, "AUTRE");
        let sortie = t.ligne("commit").await;
        assert!(
            sortie.contains("CANDIDATE-PERIME"),
            "le conflit doit être signalé : {sortie:?}"
        );
        assert_eq!(
            lire(&b.coeur.running(), NOM).as_deref(),
            Some("AUTRE"),
            "pas d'écrasement silencieux"
        );
        assert_eq!(b.coeur.nb_envois(), 0);
        assert_eq!(
            lire(&b.coeur.candidate(), NOM).as_deref(),
            Some("A1"),
            "copie gardée"
        );
        assert!(t.en_configuration());
    }

    #[tokio::test]
    async fn commit_refuse_par_verrou_netconf() {
        // exigence: RFC6241-7.5-MUST-3
        // Bout en bout : une autre session (NETCONF) tient le verrou de `running` ; le `commit` de la
        // CLI est refusé avec un message qui cite la session qui tient le verrou.
        let s = demarrer(Banc::avec_config()).await;
        // Plusieurs sessions d'attente pour que le numéro du détenteur soit reconnaissable.
        let identite_netconf = Identite::nouvelle(
            "netconfuser",
            Methode::MotDePasse,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Porte::Netconf,
        );
        let mut gardees = Vec::new();
        for _ in 0..6 {
            match s.banc.ctx.sessions.ouvrir(&identite_netconf, Horodatage(0)) {
                Ok(o) => gardees.push(o),
                Err(e) => panic!("session d'attente impossible : {e}"),
            }
        }
        let Some(detenteur) = gardees.last().map(|o| o.info.id) else {
            panic!("aucune session d'attente");
        };
        let pose = s.banc.coeur.poser_verrou_interne(
            &identite_netconf.clone().avec_session(detenteur),
            Datastore::Running,
        );
        assert!(pose.is_ok());
        let (handle, accepte) = connecter(s.adresse(), "admin", &s.banc.secret).await;
        assert!(accepte);
        let (mut canal, _) = ouvrir_shell(&handle).await;
        ssh_ligne(&mut canal, "configure").await;
        ssh_ligne(&mut canal, "ex top name R2").await;
        let l = ssh_ligne(&mut canal, "commit").await;
        assert!(
            l.texte.contains(&detenteur.to_string()),
            "le message doit citer la session qui tient le verrou ({detenteur}) : {:?}",
            l.texte
        );
        assert!(
            l.texte.contains("netconfuser"),
            "et son utilisateur : {:?}",
            l.texte
        );
        assert_eq!(lire(&s.banc.coeur.running(), NOM).as_deref(), Some("R1"));
        assert_eq!(s.banc.coeur.nb_envois(), 0);
        assert_eq!(lire(&s.banc.coeur.candidate(), NOM).as_deref(), Some("R2"));
        s.serveur.arreter().await;
    }

    #[tokio::test]
    async fn commandes_edit_delete_rename_copy_insert_move() {
        // exigence: NSO-CLI-CONFIG-13
        // Départ : `item` a (1500), b (1400). Rien n'atteint `running` avant `commit`.
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("copy ex top item a c").await;
        let c = b.coeur.candidate();
        assert!(cles(&c, "item").contains(&"c".to_owned()), "copy crée c");
        assert_eq!(
            lire(&c, "/ex-cli:ex/top/item[id='c']/mtu").as_deref(),
            Some("1500"),
            "copy recopie le contenu"
        );
        assert!(cles(&c, "item").contains(&"a".to_owned()), "copy garde a");
        t.ligne("rename ex top item b d").await;
        let c = b.coeur.candidate();
        assert!(
            !cles(&c, "item").contains(&"b".to_owned()),
            "rename retire b"
        );
        assert_eq!(
            lire(&c, "/ex-cli:ex/top/item[id='d']/mtu").as_deref(),
            Some("1400"),
            "rename garde le contenu"
        );
        // Liste ordonnée par l'utilisateur : `insert` crée en tête, `move` déplace.
        t.ligne("insert ex top item e first").await;
        assert_eq!(
            cles(&b.coeur.candidate(), "item")
                .first()
                .map(String::as_str),
            Some("e")
        );
        t.ligne("move ex top item c first").await;
        assert_eq!(
            cles(&b.coeur.candidate(), "item")
                .first()
                .map(String::as_str),
            Some("c")
        );
        t.ligne("delete ex top item a").await;
        let c = b.coeur.candidate();
        assert_eq!(
            cles(&c, "item"),
            vec!["c", "e", "d"],
            "ordre final de la liste"
        );
        assert!(lire(&c, "/ex-cli:ex/top/item[id='a']/mtu").is_none());
        // `running` n'a rien vu avant `commit`.
        assert_eq!(cles(&b.coeur.running(), "item"), vec!["a", "b"]);
        assert_eq!(b.coeur.nb_envois(), 0);
        t.ligne("commit").await;
        assert_eq!(cles(&b.coeur.running(), "item"), vec!["c", "e", "d"]);
    }

    #[tokio::test]
    async fn commit_and_quit_comment_label() {
        // exigence: NSO-CLI-CONFIG-16, NSO-CLI-CONFIG-06
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R2").await;
        t.ligne("commit and-quit").await;
        assert!(t.en_operationnel(), "and-quit revient au mode opérationnel");
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R2"));
        assert_eq!(b.coeur.historique_len(), 1);
        // Commentaire et étiquette dans le message de l'historique.
        t.ligne("configure").await;
        t.ligne("ex top name R3").await;
        t.ligne("commit comment demo-commentaire label etiquette-A")
            .await;
        let e = b.coeur.g();
        assert_eq!(e.historique.len(), 2);
        let message = &e.historique[1].message;
        assert!(
            message.contains("demo-commentaire"),
            "commentaire absent : {message:?}"
        );
        assert!(
            message.contains("etiquette-A"),
            "étiquette absente : {message:?}"
        );
        assert!(message.starts_with("cli commit"));
        let appel = &e.appliques[e.appliques.len() - 1];
        assert_eq!(
            appel.options.commentaire.as_deref(),
            Some("demo-commentaire")
        );
        assert_eq!(appel.options.etiquette.as_deref(), Some("etiquette-A"));
    }

    #[tokio::test]
    async fn revert_sous_un_chemin() {
        // exigence: NSO-CLI-CONFIG-08
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        let mtu_a = "/ex-cli:ex/top/item[id='a']/mtu";
        let descr_a = "/ex-cli:ex/top/item[id='a']/descr";
        t.ligne("ex top name R2").await;
        t.ligne("ex top item a mtu 1300").await;
        t.ligne("ex top item a descr zzz").await;
        // `revert` suivi d'un chemin : seuls les changements sous ce chemin sont annulés.
        t.ligne("revert ex top item a").await;
        let c = b.coeur.candidate();
        assert_eq!(lire(&c, mtu_a).as_deref(), Some("1500"), "mtu revenu");
        assert!(lire(&c, descr_a).is_none(), "descr retiré");
        assert_eq!(lire(&c, NOM).as_deref(), Some("R2"), "le reste est gardé");
        assert!(t.en_configuration());
        // Relatif au sous-mode courant.
        t.ligne("ex top item a").await;
        t.ligne("mtu 1200").await;
        t.ligne("descr yyy").await;
        t.ligne("revert mtu").await;
        let c = b.coeur.candidate();
        assert_eq!(
            lire(&c, mtu_a).as_deref(),
            Some("1500"),
            "revert relatif au sous-mode"
        );
        assert_eq!(
            lire(&c, descr_a).as_deref(),
            Some("yyy"),
            "descr non touché"
        );
        assert_eq!(lire(&c, NOM).as_deref(), Some("R2"));
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
    }

    #[tokio::test]
    async fn intervalle_applique_a_chaque_instance() {
        // exigence: NSO-CLI-INTERVALLE-05
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top slot 1..3 mtu 1400").await;
        let c = b.coeur.candidate();
        for n in 1..=3 {
            assert_eq!(
                lire(&c, &format!("/ex-cli:ex/top/slot[num='{n}']/mtu")).as_deref(),
                Some("1400"),
                "instance {n} oubliée"
            );
        }
        assert_eq!(
            cles(&c, "slot"),
            vec!["1", "2", "3"],
            "ni plus ni moins que l'intervalle"
        );
        assert!(
            cles(&b.coeur.running(), "slot").is_empty(),
            "rien dans running avant commit"
        );
        // Une seule transaction au `commit`.
        let avant = b.coeur.historique_len();
        t.ligne("commit").await;
        assert_eq!(b.coeur.historique_len(), avant + 1, "une seule transaction");
        assert_eq!(b.coeur.nb_envois(), 1);
        assert_eq!(cles(&b.coeur.running(), "slot"), vec!["1", "2", "3"]);
    }

    // ================================================================== AFFICHAGE

    /// Configuration de démonstration plus riche pour les affichages.
    fn banc_affichage() -> Banc {
        Banc::avec_config()
    }

    fn indentation(ligne: &str) -> usize {
        ligne.len() - ligne.trim_start().len()
    }

    #[tokio::test]
    async fn affichage_running_config() {
        // exigence: NSO-CLI-AFFICHAGE-01, NSO-CLI-MODE-07
        let b = banc_affichage();
        let mut t = b.terminal("admin").await;
        let s = t.commande("show running-config ex top").await;
        let lignes: Vec<&str> = s.lines().collect();
        // Une ligne par feuille.
        assert!(
            lignes
                .iter()
                .any(|l| l.contains("name") && l.contains("R1")),
            "ligne de la feuille name : {s:?}"
        );
        let l_mtu = lignes
            .iter()
            .find(|l| l.contains("mtu") && l.contains("1500"));
        let l_item = lignes.iter().find(|l| {
            let mots: Vec<&str> = l.split_whitespace().collect();
            mots.contains(&"item") && mots.contains(&"a") && !mots.contains(&"mtu")
        });
        let (Some(l_mtu), Some(l_item)) = (l_mtu, l_item) else {
            panic!("lignes de l'entrée item a attendues : {s:?}");
        };
        // Indentation par niveau : la feuille est plus à droite que son entrée.
        assert!(
            indentation(l_mtu) > indentation(l_item),
            "indentation : {s:?}"
        );
        // `!` entre les blocs.
        assert!(
            lignes.iter().any(|l| l.trim() == "!"),
            "séparateur `!` : {s:?}"
        );
        // `do` : une commande opérationnelle depuis la configuration, sans quitter le mode.
        let mut c = en_config(&b, "bob").await;
        let via_do = c.commande("do show running-config ex top").await;
        assert!(
            via_do.contains("R1") && via_do.contains("1500"),
            "do : {via_do:?}"
        );
        assert!(c.en_configuration(), "do ne change pas le mode");
    }

    #[tokio::test]
    async fn affichage_aller_retour() {
        // exigence: NSO-CLI-AFFICHAGE-01
        let source = banc_affichage();
        let mut t = source.terminal("admin").await;
        let s = t.commande("show running-config").await;
        assert!(s.contains("R1"));
        // Rejouer la sortie en mode configuration sur un cœur vide : même configuration.
        let cible = Banc::nouveau();
        let mut c = en_config(&cible, "admin").await;
        for ligne in s.lines() {
            let l = ligne.trim_end();
            if l.trim().is_empty() || l.trim() == "!" {
                continue;
            }
            if indentation(l) == 0 {
                c.ligne("top").await;
            }
            c.ligne(l.trim()).await;
        }
        c.ligne("top").await;
        c.ligne("commit").await;
        let attendu = source.coeur.running();
        let obtenu = cible.coeur.running();
        assert!(!obtenu.est_vide(), "la configuration rejouée est vide");
        let d = match diff(&attendu, &obtenu) {
            Ok(d) => d,
            Err(e) => panic!("diff impossible : {e}"),
        };
        assert!(
            d.est_vide(),
            "aller-retour : différences {:?}",
            d.changements().len()
        );
    }

    /// Le texte entre la première occurrence de `debut` et la dernière de `fin`.
    fn entre(s: &str, debut: char, fin: char) -> Option<String> {
        let i = s.find(debut)?;
        let j = s.rfind(fin)?;
        (j >= i).then(|| s[i..=j].to_owned())
    }

    /// Vrai si le texte est du XML bien formé (balises équilibrées).
    fn xml_bien_forme(texte: &str) -> bool {
        use quick_xml::Reader;
        use quick_xml::events::Event;
        let mut lecteur = Reader::from_str(texte);
        let mut pile: Vec<String> = Vec::new();
        loop {
            match lecteur.read_event() {
                Ok(Event::Start(e)) => pile.push(e.name().into_inner().to_owned()),
                Ok(Event::End(e)) => {
                    let nom = e.name().into_inner().to_owned();
                    if pile.pop().as_deref() != Some(nom.as_str()) {
                        return false;
                    }
                }
                Ok(Event::Eof) => return pile.is_empty(),
                Ok(_) => {}
                Err(_) => return false,
            }
        }
    }

    fn chercher<'a>(v: &'a serde_json::Value, cle: &str) -> Option<&'a serde_json::Value> {
        match v {
            serde_json::Value::Object(m) => m
                .get(cle)
                .or_else(|| m.values().find_map(|x| chercher(x, cle))),
            serde_json::Value::Array(a) => a.iter().find_map(|x| chercher(x, cle)),
            _ => None,
        }
    }

    #[tokio::test]
    async fn affichage_display_xml_et_json() {
        // exigence: NSO-CLI-AFFICHAGE-08
        let b = banc_affichage();
        let mut t = b.terminal("admin").await;
        let xml = t.commande("show running-config ex top | display xml").await;
        let Some(xml) = entre(&xml, '<', '>') else {
            panic!("aucun XML dans la sortie : {xml:?}");
        };
        assert!(xml_bien_forme(&xml), "XML mal formé : {xml:?}");
        assert!(
            xml.contains("urn:nos:test:ex-cli"),
            "espace de noms : {xml:?}"
        );
        assert!(
            xml.contains("<name") && xml.contains("R1"),
            "feuille name : {xml:?}"
        );
        assert!(xml.contains("1500"));
        let json = t
            .commande("show running-config ex top | display json")
            .await;
        let Some(json) = entre(&json, '{', '}') else {
            panic!("aucun JSON dans la sortie : {json:?}");
        };
        let v: serde_json::Value = match serde_json::from_str(&json) {
            Ok(v) => v,
            Err(e) => panic!("JSON invalide ({e}) : {json:?}"),
        };
        // RFC 7951 : le nœud de premier niveau est qualifié par le nom du module.
        assert!(
            v.get("ex-cli:ex").is_some(),
            "membre qualifié ex-cli:ex : {json:?}"
        );
        assert_eq!(chercher(&v, "name"), Some(&serde_json::json!("R1")));
        assert_eq!(
            chercher(&v, "mtu"),
            Some(&serde_json::json!(1500)),
            "uint16 en nombre"
        );
    }

    #[tokio::test]
    async fn affichage_donnees_d_etat() {
        // exigence: NSO-CLI-MODE-05
        let b = banc_affichage();
        let mut t = b.terminal("admin").await;
        let etat = t.commande("show ex top etat").await;
        assert!(
            etat.contains("42"),
            "données config false attendues : {etat:?}"
        );
        assert!(
            b.coeur.nb_appels("lire_etat") >= 1,
            "les données d'état viennent du cœur"
        );
        // La configuration n'en contient pas.
        let conf = t.commande("show running-config ex top").await;
        assert!(
            !conf.contains("42"),
            "l'état n'est pas de la configuration : {conf:?}"
        );
        assert!(conf.contains("R1"));
    }

    /// Cœur avec 120 `slot` : `mtu` de la forme 2000 + numéro.
    fn banc_long() -> Banc {
        let b = Banc::avec_config();
        let mut a = config_initiale();
        for n in 1..=120 {
            creer(&mut a, &format!("/ex-cli:ex/top/slot[num='{n}']"));
            poser(
                &mut a,
                &format!("/ex-cli:ex/top/slot[num='{n}']/mtu"),
                &(2000 + n).to_string(),
            );
        }
        b.coeur.precharger(a);
        b
    }

    #[tokio::test]
    async fn affichage_pagination_more_nomore() {
        // exigence: NSO-CLI-PIPE-07
        let b = banc_long();
        // Terminal de 24 lignes : la sortie longue est paginée.
        let mut t = b.terminal("admin").await;
        let page = t.commande("show running-config").await;
        let premiere = t.ligne("").await;
        drop(premiere);
        assert!(page.contains("2001"), "début de la sortie : {page:?}");
        assert!(!page.contains("2120"), "la sortie doit être paginée");
        // Les pages suivantes arrivent à la touche espace.
        let mut tout = page.clone();
        for _ in 0..60 {
            if tout.contains("2120") {
                break;
            }
            tout.push_str(&t.envoyer(b" ").await);
        }
        assert!(tout.contains("2120"), "la fin doit arriver page après page");
        t.envoyer(&[0x03]).await;
        // `| nomore` supprime la pagination.
        let mut t2 = b.terminal("bob").await;
        let tout2 = t2.commande("show running-config | nomore").await;
        assert!(
            tout2.contains("2001") && tout2.contains("2120"),
            "nomore : tout d'un coup"
        );
        // Sans terminal (hauteur inconnue) : pas de pagination.
        let sans = ParametresTerminal {
            type_terminal: "dumb".to_owned(),
            colonnes: 0,
            lignes: 0,
        };
        let mut t3 = b.terminal_avec("carol", sans).await;
        let tout3 = t3.commande("show running-config").await;
        assert!(
            tout3.contains("2001") && tout3.contains("2120"),
            "sans terminal : pas de pagination"
        );
    }

    #[tokio::test]
    async fn affichage_show_configuration_full_et_running() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let b = banc_affichage();
        let mut t = en_config(&b, "admin").await;
        t.ligne("ex top name R2").await;
        let changements = t.commande("show configuration").await;
        let complete = t.commande("show full-configuration").await;
        let en_service = t.commande("show configuration running").await;
        // Les changements en cours : la nouvelle valeur, pas le reste.
        assert!(changements.contains("R2"), "changements : {changements:?}");
        assert!(
            !changements.contains("1500"),
            "seulement les changements : {changements:?}"
        );
        // La configuration complète avec les changements locaux.
        assert!(
            complete.contains("R2") && complete.contains("1500"),
            "complète : {complete:?}"
        );
        assert!(!complete.contains("R1"));
        // La configuration sans les changements.
        assert!(
            en_service.contains("R1") && en_service.contains("1500"),
            "running : {en_service:?}"
        );
        assert!(!en_service.contains("R2"));
        assert_ne!(changements, complete);
        assert_ne!(complete, en_service);
        assert_ne!(changements, en_service);
    }

    #[tokio::test]
    async fn affichage_show_cli() {
        // exigence: NSO-CLI-AFFICHAGE-09
        let b = Banc::nouveau();
        let params = ParametresTerminal {
            type_terminal: "xterm".to_owned(),
            colonnes: 132,
            lignes: 43,
        };
        let mut t = b.terminal_avec("admin", params).await;
        let s = t.commande("show cli").await.to_lowercase();
        assert!(s.contains("132"), "largeur d'écran : {s:?}");
        assert!(s.contains("43"), "longueur d'écran : {s:?}");
        assert!(s.contains("histor"), "historique : {s:?}");
        assert!(
            s.contains("idle")
                || s.contains("inactiv")
                || s.contains("timeout")
                || s.contains("délai"),
            "délai d'inactivité : {s:?}"
        );
        assert!(
            s.contains("pagin") || s.contains("more"),
            "pagination : {s:?}"
        );
        assert!(
            s.contains("complet") || s.contains("space") || s.contains("espace"),
            "complétion à l'espace : {s:?}"
        );
    }

    // ================================================================== ÉDITION DE LIGNE

    #[tokio::test]
    async fn edition_touches_de_ligne() {
        // exigence: NSO-CLI-EDITION-02, NSO-CLI-EDITION-03, NSO-CLI-EDITION-04
        let b = Banc::nouveau();
        let mut t = b.terminal("admin").await;
        // Ctrl-A : début de ligne ; on complète « figure » en « configure ».
        t.envoyer(b"figure").await;
        t.envoyer(&[0x01]).await;
        t.envoyer(b"con").await;
        t.envoyer(b"\r").await;
        assert!(t.en_configuration(), "Ctrl-A puis saisie : configure");
        t.ligne("exit").await;
        assert!(t.en_operationnel());
        // Ctrl-E : fin de ligne.
        t.envoyer(b"confi").await;
        t.envoyer(&[0x01, 0x05]).await;
        t.envoyer(b"gure\r").await;
        assert!(t.en_configuration(), "Ctrl-A puis Ctrl-E : fin de ligne");
        t.ligne("exit").await;
        // Retour arrière.
        t.envoyer(b"configurex").await;
        t.envoyer(&[0x7f]).await;
        t.envoyer(b"\r").await;
        assert!(t.en_configuration(), "retour arrière");
        t.ligne("exit").await;
        // Flèche gauche puis insertion au milieu.
        t.envoyer(b"configre").await;
        t.envoyer(b"\x1b[D\x1b[D").await;
        t.envoyer(b"u").await;
        t.envoyer(b"\r").await;
        assert!(t.en_configuration(), "flèche gauche");
        t.ligne("exit").await;
        // Ctrl-W : efface le mot précédent.
        t.envoyer(b"configure bogus").await;
        t.envoyer(&[0x17]).await;
        t.envoyer(b"\r").await;
        assert!(t.en_configuration(), "Ctrl-W efface le dernier mot");
        t.ligne("exit").await;
        // Ctrl-U : efface la ligne.
        t.envoyer(b"xyz").await;
        t.envoyer(&[0x15]).await;
        t.ligne("configure").await;
        assert!(t.en_configuration(), "Ctrl-U efface la ligne");
        t.ligne("exit").await;
        // Flèche haut : commande précédente (l'historique opérationnel finit par `configure`).
        let rappel = t.envoyer(b"\x1b[A").await;
        assert!(rappel.contains("configure"), "flèche haut : {rappel:?}");
        t.envoyer(b"\r").await;
        assert!(t.en_configuration(), "la commande rappelée est exécutée");
        t.ligne("exit").await;
        // Ctrl-P : même effet que la flèche haut.
        let rappel = t.envoyer(&[0x10]).await;
        assert!(rappel.contains("configure"), "Ctrl-P : {rappel:?}");
        t.envoyer(&[0x15]).await;
        // Ctrl-N : commande suivante ; en bas de l'historique la ligne est vide.
        t.envoyer(&[0x10]).await;
        t.envoyer(&[0x0e]).await;
        t.envoyer(b"\r").await;
        assert!(t.en_operationnel(), "Ctrl-N revient à la ligne vide");
        assert!(!t.ferme);
    }

    #[tokio::test]
    async fn edition_tab_et_point_d_interrogation() {
        // exigence: NSO-CLI-COMPLETION-01
        let b = Banc::avec_config();
        let mut t = b.terminal("admin").await;
        // `?` : aide sans valider la ligne.
        let aide = t.envoyer(b"conf?").await;
        assert!(
            aide.contains("configure"),
            "l'aide liste les commandes possibles : {aide:?}"
        );
        assert!(t.en_operationnel(), "l'aide ne valide pas la ligne");
        // La ligne est gardée (sans `?`) : Entrée l'exécute comme abréviation unique.
        t.envoyer(b"\r").await;
        assert!(t.en_configuration(), "la ligne `conf` est restée en place");
        t.ligne("exit").await;
        // Tab : complète un mot unique.
        let c = t.envoyer(b"conf\t").await;
        assert!(c.contains("igure"), "Tab complète en `configure` : {c:?}");
        t.envoyer(b"\r").await;
        assert!(t.en_configuration());
        // En configuration : Tab sur un préfixe de nœud YANG complète, `?` liste les enfants.
        let c2 = t.envoyer(b"ex to\t").await;
        assert!(c2.contains('p'), "complétion de `top` : {c2:?}");
        t.envoyer(&[0x15]).await;
        let enfants = t.envoyer(b"ex top ?").await;
        for mot in ["name", "description", "item", "slot"] {
            assert!(enfants.contains(mot), "l'aide liste {mot} : {enfants:?}");
        }
        t.envoyer(&[0x15]).await;
        assert!(t.en_configuration());
        assert_eq!(b.coeur.nb_envois(), 0);
    }

    #[tokio::test]
    async fn historique_show_history() {
        // exigence: NSO-CLI-EDITION-07
        let b = Banc::nouveau();
        let mut t = b.terminal("admin").await;
        t.ligne("help").await;
        t.ligne("who").await;
        let tout = t.commande("show history").await;
        assert!(tout.contains("help"), "première commande : {tout:?}");
        assert!(tout.contains("who"), "deuxième commande : {tout:?}");
        let ligne = tout.lines().find(|l| l.contains("help"));
        let Some(ligne) = ligne else {
            panic!("ligne de `help` attendue : {tout:?}");
        };
        assert!(
            ligne.chars().any(|c| c.is_ascii_digit()),
            "la ligne porte une date : {ligne:?}"
        );
        // Un argument limite le nombre de lignes.
        let une = t.commande("show history 1").await;
        assert!(
            !une.contains("help"),
            "show history 1 ne rend que la dernière : {une:?}"
        );
        assert!(!une.trim().is_empty());
    }

    #[tokio::test]
    async fn historique_par_mode() {
        // exigence: NSO-CLI-EDITION-01
        let b = Banc::nouveau();
        let mut t = b.terminal("admin").await;
        t.ligne("who").await;
        t.ligne("configure").await;
        t.ligne("validate").await;
        // En configuration : seul l'historique de configuration est lisible.
        let haut = t.envoyer(b"\x1b[A").await;
        assert!(
            haut.contains("validate"),
            "historique de configuration : {haut:?}"
        );
        assert!(
            !haut.contains("who"),
            "l'historique opérationnel n'est pas lisible ici : {haut:?}"
        );
        t.envoyer(&[0x15]).await;
        t.ligne("exit").await;
        assert!(t.en_operationnel());
        // En opérationnel : la dernière commande est `configure`, pas `validate`.
        let haut = t.envoyer(b"\x1b[A").await;
        assert!(
            haut.contains("configure"),
            "historique opérationnel : {haut:?}"
        );
        assert!(
            !haut.contains("validate"),
            "l'historique de configuration n'est pas lisible ici"
        );
        t.envoyer(b"\x1b[A").await;
        let encore = t.envoyer(b"\x1b[A").await;
        assert!(!encore.contains("validate"));
        t.envoyer(&[0x15]).await;
        // Il est retrouvé à l'entrée suivante en configuration.
        t.ligne("configure").await;
        let haut = t.envoyer(b"\x1b[A").await;
        assert!(
            haut.contains("validate"),
            "retrouvé aux entrées suivantes : {haut:?}"
        );
    }

    #[tokio::test]
    async fn session_who_et_logout() {
        // exigence: NSO-CLI-COMMANDE-08
        // Bout en bout : deux sessions SSH ; `who` les liste, la courante porte `*` ;
        // `logout session <n>` ferme l'autre et libère son verrou.
        let s = demarrer(Banc::avec_config()).await;
        let (h_a, ok_a) = connecter(s.adresse(), "alice", &s.banc.secret).await;
        assert!(ok_a);
        let (mut c_a, _) = ouvrir_shell(&h_a).await;
        let (h_b, ok_b) = connecter(s.adresse(), "bob", &s.banc.secret).await;
        assert!(ok_b);
        let (mut c_b, _) = ouvrir_shell(&h_b).await;
        let sessions = s.banc.ctx.sessions.lister();
        assert_eq!(sessions.len(), 2);
        let Some(id_b) = sessions
            .iter()
            .find(|i| i.identite.nom == "bob")
            .map(|i| i.id)
        else {
            panic!("la session de bob doit être au registre");
        };
        let qui = ssh_ligne(&mut c_a, "who").await.texte;
        let l_alice: Vec<&str> = qui
            .lines()
            .filter(|l| l.contains("alice") && l.contains('*'))
            .collect();
        let l_bob: Vec<&str> = qui.lines().filter(|l| l.contains("bob")).collect();
        assert!(!l_alice.is_empty(), "la session courante porte * : {qui:?}");
        assert!(!l_bob.is_empty(), "bob est listé : {qui:?}");
        assert!(
            l_bob.iter().all(|l| !l.contains('*')),
            "seule la courante porte * : {qui:?}"
        );
        // Bob tient un verrou (comme une session NETCONF le ferait).
        let identite_b = Identite::nouvelle(
            "bob",
            Methode::MotDePasse,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Porte::Cli,
        )
        .avec_session(id_b);
        assert!(
            s.banc
                .coeur
                .poser_verrou_interne(&identite_b, Datastore::Candidate)
                .is_ok()
        );
        ssh_ligne(&mut c_a, &format!("logout session {id_b}")).await;
        let l = lire_jusqua(&mut c_b, DELAI, |_| false).await;
        assert!(l.ferme, "la session visée doit être fermée");
        let registre = s.banc.ctx.sessions.clone();
        assert!(
            attendre(|| registre.nombre() == 1).await,
            "bob sort du registre"
        );
        let coeur = s.banc.coeur.clone();
        assert!(
            attendre(|| coeur.verrou_de(Datastore::Candidate).is_none()).await,
            "le verrou de la session fermée est libéré"
        );
        assert!(coeur.g().terminees.contains(&id_b));
        s.serveur.arreter().await;
    }

    // ================================================================== ROBUSTESSE

    /// Envoie des octets quelconques, puis force la sortie : Ctrl-C, Ctrl-U et `exit` jusqu'à la
    /// fermeture. Rend `true` si la session finit par se fermer.
    async fn rafale_puis_sortie(octets: &[u8]) -> bool {
        let b = Banc::avec_config();
        let mut t = b.terminal("admin").await;
        for morceau in octets.chunks(7) {
            let sortie = t.session.recevoir_octets(morceau).await;
            if sortie.fermer {
                return true;
            }
        }
        for _ in 0..12 {
            let _ = t.session.recevoir_octets(&[0x03, 0x15]).await;
            let sortie = t.session.recevoir_octets(b"exit\r").await;
            if sortie.fermer {
                return true;
            }
        }
        false
    }

    fn octet_de_terminal() -> impl Strategy<Value = u8> {
        prop_oneof![
            4 => any::<u8>(),
            2 => Just(0x1b_u8),
            2 => Just(b'['),
            1 => Just(b'\r'),
            1 => Just(b'?'),
            1 => Just(b'\t'),
            1 => Just(0x7f_u8),
            1 => Just(0xff_u8),
            2 => 0x20_u8..0x7f_u8,
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 12, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn octets_aleatoires_sans_panique(octets in proptest::collection::vec(octet_de_terminal(), 0..300)) {
            // exigence: BRIEF-TEST-7
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => panic!("exécuteur indisponible : {e}"),
            };
            let ferme = rt.block_on(rafale_puis_sortie(&octets));
            prop_assert!(ferme, "une ligne `exit` finale doit fermer la session");
        }
    }

    #[tokio::test]
    async fn collage_de_10000_lignes() {
        // exigence: BRIEF-TEST-7
        let b = Banc::avec_config();
        let mut t = en_config(&b, "admin").await;
        let mut colle = String::new();
        for i in 1..=10_000_u32 {
            if i % 2 == 1 {
                colle.push_str(&format!("ex top name n{i}\r"));
            } else {
                colle.push_str(&format!("ex top description v{i}\r"));
            }
        }
        let sortie = t.envoyer(colle.as_bytes()).await;
        assert!(!t.ferme);
        assert!(t.en_configuration(), "la session reste en configuration");
        assert!(sortie.trim_end().ends_with(t.invite().trim_end()));
        // Toutes traitées, dans l'ordre : la dernière écriture de chaque feuille gagne.
        let c = b.coeur.candidate();
        assert_eq!(lire(&c, NOM).as_deref(), Some("n9999"));
        assert_eq!(lire(&c, DESCRIPTION).as_deref(), Some("v10000"));
        assert_eq!(lire(&b.coeur.running(), NOM).as_deref(), Some("R1"));
        // La session répond encore normalement.
        t.ligne("commit").await;
        assert_eq!(
            lire(&b.coeur.running(), DESCRIPTION).as_deref(),
            Some("v10000")
        );
    }
}
