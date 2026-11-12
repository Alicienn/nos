//! Tests d'acceptation verrouillés (WP219T) : commandes de J2 de `nos-north` (transactions sur
//! plusieurs équipements, commit confirmé, inventaire modifiable, historique dans le temps, retour).
//!
//! Écrits contre le CONTRAT WP203 (`commandes.rs`, proposition §7) et le simulateur J2 de
//! `nos-testkit`, joint par SSH. Les commandes passent par `executer_j2` (arguments, sortie standard
//! et sortie d'erreur en paramètres), sur un magasin en mémoire. Le moteur des tests
//! (`MoteurBancJ2`) assemble les vrais modules `nos-store`, `nos-devices`, `nos-txn` et `nos-connect`
//! (le vrai assemblage est celui de `nos-server`, WP221).
//!
//! Heure : une horloge de test unique (`HorlogeTest`), fixe à `1700000000000` (2023-11-14T22:13:20Z),
//! que le banc fait avancer ensemble avec l'horloge manuelle des simulateurs. Aucun délai réel.
//!
//! Identifiants : l'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`). Les simulateurs
//! acceptent comme utilisateur et mot de passe les **valeurs** de deux variables d'environnement
//! déjà présentes ; les tests qui ont besoin de valeurs reconnaissables ou de la clé maîtresse se
//! relancent dans un **processus enfant** (`Command::env`, un seul test `--exact`), même méthode que
//! WP125T et WP215T. Aucun secret n'est écrit dans ce fichier.
//!
//! Les tests de la table des codes de sortie (`ErreurTxn` -> code) sont verts dès le squelette
//! (`erreurs.rs` est complet) : `rouge.sh` les rejetterait, ils ne sont pas dans ce fichier.
//!
//! Écarts avec la spec WP219T (le contrat WP203 fait foi) : voir `agentwork/reports/wp219t.md`.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::hash_map::RandomState;
    use std::future::Future;
    use std::hash::{BuildHasher, Hasher};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::netconf_client::{
        Connecteur, ConnecteurNetconf, ObservateurEchanges, SessionEquipement,
    };
    use nos_connect::netconf_transport::CibleSsh;
    use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
    use nos_connect::schemas::CacheSchemas;
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::diff::{Difference, diff};
    use nos_devices::ecarts::{RapportEcarts, verifier_ecarts as verifier_ecarts_equipement};
    use nos_devices::erreurs::ErreurEquipement;
    use nos_devices::identifiants::{CleMaitresse, chiffrer};
    use nos_devices::inventaire::{
        Equipement, Inventaire, ModificationEquipement, SourceIdentifiants, encoder_fiche,
    };
    use nos_devices::synchro::{
        RapportSynchro, charger_modeles as charger_modeles_equipement,
        synchroniser_depuis as synchroniser_depuis_equipement,
    };
    use nos_north::commandes::{
        BlocEquipement, CodeSortie, CommandeJ2, DelaiConfirme, FiltreHistorique, FormatSortie,
        LigneChemin, Modification, Moteur, MoteurTransactions, NatureChangement, RetourPrepare,
        aide, aide_j2, analyser_arguments, analyser_arguments_j2, analyser_instant,
        est_commit_marqueur, executer, executer_j2, formater_horodatage, separer_globales_j2,
    };
    use nos_north::erreurs::ErreurNord;
    use nos_store::erreurs::ErreurStockage;
    use nos_store::historique::{
        DetailCommit, FiltreJournal, FiltreTemps, NatureChangement as NatureChangementStore,
        ResumeCommit,
    };
    use nos_store::moteur::{
        ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    };
    use nos_store::retour::PorteeRetour;
    use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, CleHote, CleHotePartagee, ConfigSimulateur,
        MessageJournal, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
    };
    use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml};
    use nos_txn::application::appliquer_plan as appliquer_plan_equipement;
    use nos_txn::application::{OptionsApplication, RapportApplication};
    use nos_txn::confirme::{
        ConfirmationEnCours, OptionsConfirmation, RapportConfirmation, annuler, confirmer,
        etat_confirmations,
    };
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan, preparer_plan};
    use nos_txn::suivi::{
        IdTransaction, TransactionInachevee, cloturer_transactions_inachevees,
        transactions_inachevees,
    };
    use nos_txn::transaction::{
        CibleRetour as CibleRetourTxn, ContexteTransaction, FournisseurEquipement, Horloge,
        OptionsTransaction, PlanTransaction, RapportReprise, RapportTransaction, Transaction,
        message_debut_cible, reprendre_transactions, transactions_multiples_inachevees,
    };
    use nos_txn::verrous::GestionnaireVerrous;
    use nos_yang::contexte::ContexteYang;
    use proptest::prelude::{ProptestConfig, Strategy, prop_assert_eq, proptest};

    const NS: &str = "urn:example:conf";
    const MODULE: &str = "ex-conf";
    const NOM_PROFIL: &str = "profil-j2-test";
    const DESC_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/description";
    const MTU_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/mtu";
    const ETH1: &str = "/ex-conf:conf/interface[nom='eth1']";
    /// Heure de test : 2023-11-14T22:13:20Z.
    const T0: u64 = 1_700_000_000_000;
    const VAR_ENFANT: &str = "NOS_J2_ENFANT";
    const VAR_CLE: &str = "NOS_CLE_MAITRESSE";
    const VAR_CLE_FICHIER: &str = "NOS_CLE_MAITRESSE_FICHIER";

    const YANG: &str = r#"module ex-conf {
  yang-version 1.1;
  namespace "urn:example:conf";
  prefix ex;
  revision 2024-01-01;

  container conf {
    leaf description { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu {
        type uint16;
        must ". >= 576" {
          error-message "mtu trop petit";
        }
      }
    }
  }
}
"#;

    // ------------------------------------------------------------------ aides : données

    fn aleatoire() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    fn feuille(nom: &str, valeur: &str) -> NoeudXml {
        NoeudXml::element(Some(NS), nom).avec_texte(valeur)
    }

    fn interface(nom: &str, description: &str, mtu: Option<&str>) -> NoeudXml {
        let mut n = NoeudXml::element(Some(NS), "interface")
            .avec_enfant(feuille("nom", nom))
            .avec_enfant(feuille("description", description));
        if let Some(m) = mtu {
            n = n.avec_enfant(feuille("mtu", m));
        }
        n
    }

    fn desc_initiale(equipement: &str) -> String {
        format!("ancienne-{equipement}")
    }

    /// `<data>` d'un équipement simulé : la description de `eth0` est le paramètre.
    fn config_sim(description_eth0: &str) -> NoeudXml {
        NoeudXml::element(Some(NS_NETCONF_BASE), "data").avec_enfant(
            NoeudXml::element(Some(NS), "conf")
                .avec_enfant(feuille("description", "initiale"))
                .avec_enfant(interface("eth0", description_eth0, Some("1500")))
                .avec_enfant(interface("eth1", "autre", None)),
        )
    }

    fn a(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

    fn set(chemin: &str, valeur: &str) -> String {
        format!("{chemin}={valeur}")
    }

    fn id(nom: &str) -> IdEquipement {
        IdEquipement::nouveau(nom).expect("identifiant d'équipement valide")
    }

    fn chemin(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin valide")
    }

    /// Instant de test : `secondes` après `T0`, écrit en ISO 8601 avec `Z`.
    fn iso(secondes: u64) -> String {
        formater_horodatage(Horodatage(T0 + 1_000 * secondes))
    }

    /// Premier nombre qui suit le dernier `mot` suivi de chiffres.
    fn nombre_apres(texte: &str, mot: &str) -> Option<u64> {
        let mut trouve = None;
        for (i, _) in texte.match_indices(mot) {
            let reste = &texte[i + mot.len()..];
            let chiffres: String = reste.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = chiffres.parse::<u64>() {
                trouve = Some(n);
            }
        }
        trouve
    }

    /// Valeur d'un champ `préfixe valeur` sur une ligne de la sortie (`empreinte : ...`).
    fn champ(texte: &str, prefixe: &str) -> Option<String> {
        texte
            .lines()
            .find_map(|l| l.strip_prefix(prefixe).map(|s| s.trim().to_owned()))
    }

    /// Numéros de commit des lignes de `historique`, dans l'ordre d'affichage.
    fn numeros(sortie: &str) -> Vec<u64> {
        sortie
            .lines()
            .filter_map(|l| l.split("  ").next().and_then(|n| n.trim().parse().ok()))
            .collect()
    }

    /// 64 chiffres hexadécimaux.
    fn est_hex64(texte: &str) -> bool {
        texte.len() == 64 && texte.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Identifiant (16 chiffres hexadécimaux) de la ligne `transaction <id> : ...` de la sortie.
    fn id_de_sortie(sortie: &str) -> String {
        for ligne in sortie.lines() {
            if let Some(reste) = ligne.strip_prefix("transaction ")
                && let Some(mot) = reste.split_whitespace().next()
                && mot.len() == 16
                && mot.chars().all(|c| c.is_ascii_hexdigit())
            {
                return mot.to_owned();
            }
        }
        String::new()
    }

    /// Version de la ligne `transaction <id> : appliquée (version <n> ; ...)`.
    fn version_appliquee(sortie: &str) -> u64 {
        sortie
            .lines()
            .find(|l| l.contains(" : appliquée (version "))
            .and_then(|l| nombre_apres(l, "(version "))
            .unwrap_or(0)
    }

    fn base64(octets: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut texte = String::new();
        for morceau in octets.chunks(3) {
            let b0 = u32::from(morceau[0]);
            let b1 = u32::from(*morceau.get(1).unwrap_or(&0));
            let b2 = u32::from(*morceau.get(2).unwrap_or(&0));
            let bloc = (b0 << 16) | (b1 << 8) | b2;
            for (i, decalage) in [18, 12, 6, 0].into_iter().enumerate() {
                if i <= morceau.len() {
                    texte.push(char::from(ALPHABET[((bloc >> decalage) & 63) as usize]));
                } else {
                    texte.push('=');
                }
            }
        }
        texte
    }

    fn contient_octets(meule: &[u8], aiguille: &[u8]) -> bool {
        !aiguille.is_empty() && meule.windows(aiguille.len()).any(|w| w == aiguille)
    }

    /// Arguments d'un bloc par équipement : `--equipement <nom> --set <desc eth0>=<valeur>`.
    fn blocs(modifs: &[(&str, &str)]) -> Vec<String> {
        let mut v = Vec::new();
        for (nom, valeur) in modifs {
            v.push("--equipement".to_owned());
            v.push((*nom).to_owned());
            v.push("--set".to_owned());
            v.push(set(DESC_ETH0, valeur));
        }
        v
    }

    /// `prefixe` + `blocs` + `extra`.
    fn cmd(prefixe: &[&str], blocs: Vec<String>, extra: &[&str]) -> Vec<String> {
        let mut v = a(prefixe);
        v.extend(blocs);
        v.extend(a(extra));
        v
    }

    fn yaml_profil(reponse_s: u32) -> String {
        format!(
            r#"nom: {NOM_PROFIL}
marque: exemple
modele: simulateur
famille: test
niveau_support: simulateur
reconnaissance:
  - "urn:ietf:params:netconf:base:1.1"
modules:
  source: get-schema
  depart: ["{MODULE}"]
datastore_cible: candidate
filtres_lecture:
  - '<conf xmlns="{NS}"/>'
delais:
  connexion_s: 5
  reponse_s: {reponse_s}
mode_defauts: explicit
"#
        )
    }

    /// (variable utilisateur, valeur) et (variable mot de passe, valeur) : des variables présentes,
    /// ou, dans le processus enfant des tests de secrets, les deux variables posées par le parent.
    fn deux_variables() -> ((String, String), (String, String)) {
        if let (Ok(u), Ok(p)) = (
            std::env::var("NOS_J2_SECRET_U"),
            std::env::var("NOS_J2_SECRET_P"),
        ) {
            return (
                ("NOS_J2_SECRET_U".to_owned(), u),
                ("NOS_J2_SECRET_P".to_owned(), p),
            );
        }
        let choisir = |candidates: &[&str]| -> (String, String) {
            for nom in candidates {
                if let Ok(v) = std::env::var(nom)
                    && v.len() >= 4
                {
                    return ((*nom).to_owned(), v);
                }
            }
            panic!("aucune variable d'environnement parmi {candidates:?}");
        };
        (
            choisir(&["USER", "LOGNAME", "USERNAME"]),
            choisir(&["PATH", "HOME", "PWD"]),
        )
    }

    // ------------------------------------------------------------------ aides : moteur

    struct Dossier(PathBuf);

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Connecteur qui compte les ouvertures de session.
    struct ConnecteurCompte {
        interne: ConnecteurNetconf,
        compteur: Arc<AtomicUsize>,
    }

    impl Connecteur for ConnecteurCompte {
        type Session = <ConnecteurNetconf as Connecteur>::Session;

        fn ouvrir(
            &self,
            cible: &CibleSsh,
            observateur: Option<Arc<dyn ObservateurEchanges>>,
        ) -> impl Future<Output = Result<Self::Session, ErreurConnexion>> + Send {
            self.compteur.fetch_add(1, Ordering::SeqCst);
            self.interne.ouvrir(cible, observateur)
        }
    }

    /// Horloge de test commune : fixe, réglée par le banc.
    struct HorlogeTest {
        ms: AtomicU64,
    }

    impl Horloge for HorlogeTest {
        fn maintenant(&self) -> Horodatage {
            Horodatage(self.ms.load(Ordering::SeqCst))
        }
    }

    /// Modèles et réglages des équipements du banc (un seul schéma, un seul profil).
    struct FournisseurBanc {
        schema: Arc<Mutex<Option<Arc<ContexteYang>>>>,
        profil: ProfilEquipement,
    }

    impl FournisseurEquipement for FournisseurBanc {
        fn schema(&self, equipement: &Equipement) -> Result<Arc<ContexteYang>, ErreurTxn> {
            let schema = self.schema.lock().ok().and_then(|g| g.clone());
            schema.ok_or_else(|| {
                ErreurTxn::Equipement(Box::new(ErreurEquipement::ProfilIncompatible {
                    equipement: equipement.id.clone(),
                    raison: "modèles non chargés : lancer sync-from ou charger-modeles".to_owned(),
                }))
            })
        }

        fn reglages(&self, equipement: &Equipement) -> Result<ReglagesEffectifs, ErreurTxn> {
            equipement
                .reglages_hors_ligne(&self.profil)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))
        }
    }

    fn ee(e: ErreurEquipement) -> ErreurNord {
        ErreurNord::Equipement(Box::new(e))
    }

    fn et(e: ErreurTxn) -> ErreurNord {
        ErreurNord::Transaction(Box::new(e))
    }

    fn es(e: ErreurStockage) -> ErreurNord {
        ErreurNord::Stockage(Box::new(e))
    }

    /// Une transaction planifiée avec le délai de confirmation et le jeton demandés.
    type TransactionPlanifiee = (Transaction, Option<Duration>, Option<String>);

    /// Le moteur des tests : les vrais modules, une horloge de test, un connecteur qui compte.
    struct MoteurBancJ2 {
        magasin: Magasin,
        connecteur: ConnecteurCompte,
        profil: ProfilEquipement,
        dossier_cache: PathBuf,
        schema: Arc<Mutex<Option<Arc<ContexteYang>>>>,
        horloge: Arc<HorlogeTest>,
        verrous: GestionnaireVerrous,
        fournisseur: FournisseurBanc,
        /// Transactions planifiées (entre `planifier_transaction` et `appliquer_transaction`).
        transactions: Mutex<BTreeMap<IdTransaction, TransactionPlanifiee>>,
        /// Changement concurrent à écrire dans la copie juste avant l'application (conflit).
        concurrent: Mutex<Option<(IdEquipement, String)>>,
        _cache: Dossier,
    }

    impl MoteurBancJ2 {
        /// Moteur sans simulateur (le banc en ajoute) ; `compteur` compte les connexions.
        fn nouveau(compteur: Arc<AtomicUsize>, reponse_s: u32) -> MoteurBancJ2 {
            let profil = ProfilEquipement::depuis_yaml(&yaml_profil(reponse_s)).expect("profil");
            let dossier =
                Dossier(std::env::temp_dir().join(format!("wp219t-cache-{}", aleatoire())));
            let schema = Arc::new(Mutex::new(None));
            MoteurBancJ2 {
                magasin: Magasin::en_memoire().expect("magasin"),
                connecteur: ConnecteurCompte {
                    interne: ConnecteurNetconf::pour_profil(profil.clone()),
                    compteur,
                },
                fournisseur: FournisseurBanc {
                    schema: Arc::clone(&schema),
                    profil: profil.clone(),
                },
                profil,
                dossier_cache: dossier.0.clone(),
                schema,
                horloge: Arc::new(HorlogeTest {
                    ms: AtomicU64::new(T0),
                }),
                verrous: GestionnaireVerrous::nouveau(),
                transactions: Mutex::new(BTreeMap::new()),
                concurrent: Mutex::new(None),
                _cache: dossier,
            }
        }

        fn maintenant(&self) -> Horodatage {
            self.horloge.maintenant()
        }

        fn schema_charge(&self) -> Option<Arc<ContexteYang>> {
            self.schema.lock().ok().and_then(|g| g.clone())
        }

        fn equipement(&self, id: &IdEquipement) -> Result<Equipement, ErreurNord> {
            Inventaire::sur(&self.magasin)
                .obtenir(id)
                .map_err(ee)?
                .ok_or_else(|| ee(ErreurEquipement::EquipementInconnu { id: id.clone() }))
        }

        fn connexion(id: &IdEquipement, e: ErreurConnexion) -> ErreurNord {
            ee(ErreurEquipement::depuis_connexion(id.clone(), e))
        }

        async fn schema_ou_charger(
            &self,
            id: &IdEquipement,
            auteur: &str,
        ) -> Result<Arc<ContexteYang>, ErreurNord> {
            match self.schema_charge() {
                Some(s) => Ok(s),
                None => self.charger_modeles(id, auteur).await,
            }
        }

        fn ctx(&self) -> ContexteTransaction<'_, ConnecteurCompte> {
            ContexteTransaction::nouveau(
                &self.magasin,
                &self.connecteur,
                &self.verrous,
                &self.fournisseur,
                self.horloge.as_ref(),
            )
        }

        /// Écrit, dans la copie de `id`, le changement d'un autre client (nouvelle description).
        fn ecrire_concurrent(&self, id: &IdEquipement, description: &str) {
            let schema = self.schema_charge().expect("modèles chargés");
            let avant = self
                .magasin
                .lire_config(id, &schema)
                .expect("lecture de la copie")
                .expect("copie présente");
            let mut apres = avant.arbre.clone();
            apres
                .definir_texte(&chemin(DESC_ETH0), description)
                .expect("valeur");
            let difference = diff(&avant.arbre, &apres).expect("différence");
            self.magasin
                .valider_commit(NouveauCommit {
                    auteur: "autre".to_owned(),
                    message: "changement concurrent".to_owned(),
                    horodatage: self.maintenant(),
                    changements: vec![ChangementEquipement::Config {
                        equipement: id.clone(),
                        base: Some(avant.version),
                        difference,
                    }],
                })
                .expect("commit concurrent");
        }

        /// Écrit un commit-marqueur de début (format J2) : une transaction ouverte, sans changement.
        fn marquer_debut_j2(&self, id: &IdEquipement, n: u64) {
            let schema = self.schema_charge().expect("modèles chargés");
            let base = self
                .magasin
                .lire_config(id, &schema)
                .expect("lecture")
                .map(|c| c.version);
            let tx = IdTransaction::depuis_valeur(n);
            let message = message_debut_cible(
                tx,
                id,
                &EmpreintePlan::depuis_octets([n as u8; 32]),
                &EmpreintePlan::depuis_octets([(n as u8).wrapping_add(1); 32]),
            );
            self.magasin
                .valider_commit(NouveauCommit {
                    auteur: "testeur".to_owned(),
                    message,
                    horodatage: self.maintenant(),
                    changements: vec![ChangementEquipement::Config {
                        equipement: id.clone(),
                        base,
                        difference: Difference::vide(schema),
                    }],
                })
                .expect("commit-marqueur");
        }
    }

    impl Moteur for MoteurBancJ2 {
        fn auteur_par_defaut(&self) -> String {
            "testeur".to_owned()
        }

        async fn lister_equipements(&self) -> Result<Vec<Equipement>, ErreurNord> {
            Inventaire::sur(&self.magasin).lister().map_err(ee)
        }

        async fn ajouter_equipement(
            &self,
            equipement: Equipement,
            auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            Inventaire::sur(&self.magasin)
                .ajouter(
                    equipement,
                    std::slice::from_ref(&self.profil.nom),
                    auteur,
                    self.maintenant(),
                )
                .map_err(ee)
        }

        async fn retirer_equipement(
            &self,
            id: &IdEquipement,
            auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            Inventaire::sur(&self.magasin)
                .retirer(id, auteur, self.maintenant())
                .map_err(ee)
        }

        async fn charger_modeles(
            &self,
            id: &IdEquipement,
            auteur: &str,
        ) -> Result<Arc<ContexteYang>, ErreurNord> {
            let eq = self.equipement(id)?;
            let cible = Inventaire::cible_ssh(&eq).map_err(ee)?;
            let mut session = self
                .connecteur
                .ouvrir(&cible, None)
                .await
                .map_err(|e| Self::connexion(id, e))?;
            let mut cache = CacheSchemas::nouveau(self.dossier_cache.clone())
                .map_err(|e| Self::connexion(id, e))?;
            let schema =
                charger_modeles_equipement(id, &mut session, &self.profil, &mut cache).await;
            let capacites = session.capacites().toutes.clone();
            let _ = session.fermer().await;
            let schema = schema.map_err(ee)?;
            Inventaire::sur(&self.magasin)
                .memoriser_capacites(id, &capacites, auteur, self.maintenant())
                .map_err(ee)?;
            if let Ok(mut g) = self.schema.lock() {
                *g = Some(Arc::clone(&schema));
            }
            Ok(schema)
        }

        async fn modeles(&self, id: &IdEquipement) -> Result<Arc<ContexteYang>, ErreurNord> {
            self.schema_charge().ok_or_else(|| {
                ee(ErreurEquipement::ProfilIncompatible {
                    equipement: id.clone(),
                    raison: "modèles non chargés : lancer sync-from ou charger-modeles".to_owned(),
                })
            })
        }

        async fn synchroniser_depuis(
            &self,
            id: &IdEquipement,
            auteur: &str,
        ) -> Result<RapportSynchro, ErreurNord> {
            let eq = self.equipement(id)?;
            let schema = self.schema_ou_charger(id, auteur).await?;
            synchroniser_depuis_equipement(
                &self.connecteur,
                &eq,
                None,
                &schema,
                &self.magasin,
                auteur,
                self.maintenant(),
            )
            .await
            .map_err(ee)
        }

        async fn cloturer_transactions(
            &self,
            id: &IdEquipement,
            auteur: &str,
            raison: &str,
        ) -> Result<Vec<NumeroCommit>, ErreurNord> {
            cloturer_transactions_inachevees(&self.magasin, id, auteur, self.maintenant(), raison)
                .map_err(et)
        }

        async fn transactions_a_resoudre(
            &self,
            id: &IdEquipement,
        ) -> Result<Vec<TransactionInachevee>, ErreurNord> {
            transactions_inachevees(&self.magasin, Some(id)).map_err(et)
        }

        async fn verifier_ecarts(&self, id: &IdEquipement) -> Result<RapportEcarts, ErreurNord> {
            let eq = self.equipement(id)?;
            let schema = self.schema_ou_charger(id, "testeur").await?;
            verifier_ecarts_equipement(&self.connecteur, &eq, None, &schema, &self.magasin)
                .await
                .map_err(ee)
        }

        async fn lire_config(
            &self,
            id: &IdEquipement,
            version: Option<NumeroCommit>,
        ) -> Result<Option<ArbreDonnees>, ErreurNord> {
            let schema = self.modeles(id).await?;
            match version {
                None => Ok(self
                    .magasin
                    .lire_config(id, &schema)
                    .map_err(es)?
                    .map(|c| c.arbre)),
                Some(n) => self.magasin.lire_version(id, n, &schema).map_err(es),
            }
        }

        async fn calculer_plan(
            &self,
            id: &IdEquipement,
            cible: CibleModification,
        ) -> Result<Plan, ErreurNord> {
            let eq = self.equipement(id)?;
            let schema = self.modeles(id).await?;
            let reglages = eq
                .reglages_hors_ligne(&self.profil)
                .map_err(|e| et(ErreurTxn::Equipement(Box::new(e))))?;
            preparer_plan(
                id,
                cible,
                &Inventaire::sur(&self.magasin),
                &self.magasin,
                &schema,
                &reglages,
            )
            .map_err(et)
        }

        async fn appliquer_plan(
            &self,
            plan: &Plan,
            empreinte: Option<EmpreintePlan>,
            message: &str,
            auteur: &str,
        ) -> Result<RapportApplication, ErreurNord> {
            let eq = self.equipement(&plan.equipement)?;
            let schema = self.modeles(&plan.equipement).await?;
            let reglages = eq
                .reglages_hors_ligne(&self.profil)
                .map_err(|e| et(ErreurTxn::Equipement(Box::new(e))))?;
            let mut options =
                OptionsApplication::nouvelles(auteur, message, self.maintenant(), schema, reglages);
            options.empreinte_attendue = empreinte;
            appliquer_plan_equipement(plan, &self.connecteur, &eq, &self.magasin, &options)
                .await
                .map_err(et)
        }

        async fn journal(
            &self,
            equipement: Option<&IdEquipement>,
        ) -> Result<Vec<ResumeCommit>, ErreurNord> {
            self.magasin
                .journal(&FiltreJournal {
                    equipement: equipement.cloned(),
                    depuis: None,
                    limite: None,
                })
                .map_err(es)
        }

        async fn detail_commit(
            &self,
            numero: NumeroCommit,
        ) -> Result<Option<DetailCommit>, ErreurNord> {
            let schema = self.schema_charge().ok_or_else(|| ErreurNord::Usage {
                message: "modèles non chargés".to_owned(),
            })?;
            self.magasin.detail_commit(numero, &schema).map_err(es)
        }
    }

    impl MoteurTransactions for MoteurBancJ2 {
        async fn planifier_transaction(
            &self,
            cibles: Vec<(IdEquipement, CibleModification)>,
            confirme: Option<Duration>,
            persist: Option<String>,
        ) -> Result<PlanTransaction, ErreurNord> {
            let mut transaction = Transaction::nouvelle();
            for (equipement, cible) in cibles {
                transaction.modifier(equipement, cible).map_err(et)?;
            }
            let mut options = OptionsTransaction::nouvelles(&self.auteur_par_defaut(), "");
            options.confirme = confirme;
            options.persist.clone_from(&persist);
            let plan = transaction.planifier(&self.ctx(), &options).map_err(et)?;
            if let Ok(mut m) = self.transactions.lock() {
                m.insert(plan.id, (transaction, confirme, persist));
            }
            Ok(plan)
        }

        async fn appliquer_transaction(
            &self,
            plan: &PlanTransaction,
            empreinte: Option<EmpreintePlan>,
            message: &str,
            auteur: &str,
        ) -> Result<RapportTransaction, ErreurNord> {
            let entree = self
                .transactions
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&plan.id));
            let (transaction, confirme, persist) = entree.ok_or_else(|| ErreurNord::Usage {
                message: "plan inconnu du moteur de test".to_owned(),
            })?;
            let concurrent = self.concurrent.lock().ok().and_then(|mut g| g.take());
            if let Some((equipement, description)) = concurrent {
                self.ecrire_concurrent(&equipement, &description);
            }
            let mut options = OptionsTransaction::nouvelles(auteur, message);
            options.empreinte_attendue = empreinte;
            options.confirme = confirme;
            options.persist = persist;
            transaction
                .appliquer(&self.ctx(), plan, &options)
                .await
                .map_err(et)
        }

        async fn confirmer_transaction(
            &self,
            id: Option<IdTransaction>,
            persist_id: Option<&str>,
            message: Option<&str>,
            auteur: &str,
        ) -> Result<RapportConfirmation, ErreurNord> {
            let mut options = OptionsConfirmation::nouvelles(auteur);
            options.message = message.map(str::to_owned);
            options.persist_id = persist_id.map(str::to_owned);
            confirmer(&self.ctx(), id, &options).await.map_err(et)
        }

        async fn annuler_transaction(
            &self,
            id: Option<IdTransaction>,
            persist_id: Option<&str>,
            auteur: &str,
        ) -> Result<RapportConfirmation, ErreurNord> {
            let mut options = OptionsConfirmation::nouvelles(auteur);
            options.persist_id = persist_id.map(str::to_owned);
            annuler(&self.ctx(), id, &options).await.map_err(et)
        }

        async fn etat_transactions(&self) -> Result<Vec<ConfirmationEnCours>, ErreurNord> {
            etat_confirmations(&self.magasin, self.maintenant()).map_err(et)
        }

        async fn reprendre_transactions(
            &self,
            auteur: &str,
            ecraser: bool,
        ) -> Result<RapportReprise, ErreurNord> {
            reprendre_transactions(&self.ctx(), auteur, ecraser)
                .await
                .map_err(et)
        }

        async fn modifier_equipement(
            &self,
            id: &IdEquipement,
            modification: ModificationEquipement,
            auteur: &str,
        ) -> Result<Option<NumeroCommit>, ErreurNord> {
            Inventaire::sur(&self.magasin)
                .modifier(
                    id,
                    modification,
                    std::slice::from_ref(&self.profil.nom),
                    auteur,
                    self.maintenant(),
                )
                .map_err(ee)
        }

        async fn enregistrer_identifiants(
            &self,
            id: &IdEquipement,
            var_utilisateur: &str,
            var_mot_de_passe: &str,
            auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            let lire = |variable: &str| -> Result<String, ErreurNord> {
                match std::env::var(variable) {
                    Ok(v) if !v.is_empty() => Ok(v),
                    _ => Err(ee(ErreurEquipement::IdentifiantsAbsents {
                        equipement: id.clone(),
                        variable: variable.to_owned(),
                    })),
                }
            };
            let utilisateur = lire(var_utilisateur)?;
            let mot_de_passe = lire(var_mot_de_passe)?;
            let cle = CleMaitresse::depuis_environnement().map_err(ee)?;
            let chiffres = chiffrer(&utilisateur, &mot_de_passe, &cle, id).map_err(ee)?;
            let modification = ModificationEquipement {
                identifiants: Some(SourceIdentifiants::Chiffres(chiffres)),
                ..ModificationEquipement::default()
            };
            let numero = self.modifier_equipement(id, modification, auteur).await?;
            numero.ok_or_else(|| ErreurNord::Usage {
                message: "identifiants inchangés".to_owned(),
            })
        }

        async fn lire_config_a(
            &self,
            id: &IdEquipement,
            instant: Horodatage,
        ) -> Result<Option<ArbreDonnees>, ErreurNord> {
            self.equipement(id)?;
            let schema = self.modeles(id).await?;
            self.magasin
                .lire_version_a(id, instant, &schema)
                .map_err(es)
        }

        async fn journal_filtre(
            &self,
            filtre: &FiltreHistorique,
        ) -> Result<Vec<ResumeCommit>, ErreurNord> {
            self.magasin
                .versions_entre(&FiltreTemps {
                    depuis: filtre.depuis,
                    jusqu_a: filtre.jusqu_a,
                    equipement: filtre.equipement.clone(),
                    auteur: filtre.auteur.clone(),
                    ..FiltreTemps::default()
                })
                .map_err(es)
        }

        async fn historique_du_chemin(
            &self,
            filtre: &FiltreHistorique,
        ) -> Result<Vec<LigneChemin>, ErreurNord> {
            let (Some(equipement), Some(chemin)) = (&filtre.equipement, &filtre.chemin) else {
                return Err(ErreurNord::Usage {
                    message: "--chemin exige --equipement".to_owned(),
                });
            };
            let schema = self.modeles(equipement).await?;
            let (normalise, _) = chemin
                .resoudre(&schema)
                .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            let lignes = self
                .magasin
                .historique_chemin(
                    equipement,
                    &normalise,
                    &FiltreTemps {
                        depuis: filtre.depuis,
                        jusqu_a: filtre.jusqu_a,
                        auteur: filtre.auteur.clone(),
                        ..FiltreTemps::default()
                    },
                    &schema,
                )
                .map_err(es)?;
            Ok(lignes
                .into_iter()
                .map(|l| LigneChemin {
                    commit: l.commit,
                    nature: match l.nature {
                        NatureChangementStore::Creation => NatureChangement::Creation,
                        NatureChangementStore::Modification => NatureChangement::Modification,
                        NatureChangementStore::Suppression => NatureChangement::Suppression,
                    },
                })
                .collect())
        }

        async fn preparer_retour(
            &self,
            cible: NumeroCommit,
            equipements: &[IdEquipement],
        ) -> Result<RetourPrepare, ErreurNord> {
            for equipement in equipements {
                self.equipement(equipement)?;
            }
            let portee = if equipements.is_empty() {
                PorteeRetour::Tout
            } else {
                PorteeRetour::Equipements(equipements.to_vec())
            };
            // Tous les équipements du banc partagent un seul schéma.
            let schema = self.schema_charge().ok_or_else(|| ErreurNord::Usage {
                message: "modèles non chargés : lancer sync-from ou charger-modeles".to_owned(),
            })?;
            let preparation = match self.magasin.preparer_retour(cible, &portee, &schema) {
                Ok(p) => p,
                Err(ErreurStockage::CommitInconnu { .. }) => {
                    return Err(ErreurNord::Usage {
                        message: format!("version {cible} inconnue"),
                    });
                }
                Err(e) => return Err(es(e)),
            };
            Ok(RetourPrepare {
                cible,
                blocs: preparation
                    .equipements
                    .into_iter()
                    .map(|e| CibleRetourTxn {
                        equipement: e.equipement,
                        cible: e.cible,
                        base: e.version_actuelle,
                    })
                    .collect(),
                ignores: preparation
                    .ignores
                    .into_iter()
                    .map(|i| {
                        (
                            i.equipement,
                            format!("pas de configuration à la version {cible}"),
                        )
                    })
                    .collect(),
            })
        }
    }

    // ------------------------------------------------------------------ aides : banc

    /// Résultat d'une commande.
    struct Sortie {
        code: CodeSortie,
        out: String,
        err: String,
    }

    async fn lancer_sur(moteur: &MoteurBancJ2, args: &[String]) -> Sortie {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = executer_j2(args, moteur, &mut out, &mut err).await;
        Sortie {
            code,
            out: String::from_utf8_lossy(&out).into_owned(),
            err: String::from_utf8_lossy(&err).into_owned(),
        }
    }

    struct Banc {
        sims: BTreeMap<String, PoigneeSimulateur>,
        moteur: MoteurBancJ2,
        compteur: Arc<AtomicUsize>,
        cle_hote: Arc<CleHotePartagee>,
        /// Secondes écoulées depuis `T0` (horloge du moteur et horloges manuelles des simulateurs).
        ecoule: AtomicU64,
        variable_utilisateur: String,
        variable_mot_de_passe: String,
        valeur_utilisateur: String,
        valeur_mot_de_passe: String,
    }

    async fn demarrer_sim(
        nom: &str,
        cle: &Arc<CleHotePartagee>,
        utilisateur: &str,
        mot_de_passe: &str,
        pannes: Vec<Panne>,
    ) -> PoigneeSimulateur {
        let mut config = ConfigSimulateur::nouvelle_j2(
            &format!("sim-wp219t-{nom}"),
            AuthentificationSim::MotDePasse {
                utilisateur: utilisateur.to_owned(),
                mot_de_passe: mot_de_passe.to_owned(),
            },
        );
        config.cle_hote = CleHote::Partagee(Arc::clone(cle));
        config.horloge_manuelle = true;
        config.modules = vec![ModuleYang {
            nom: MODULE.to_owned(),
            revision: "2024-01-01".to_owned(),
            espace_noms: NS.to_owned(),
            texte: YANG.to_owned(),
        }];
        config.capacites_supplementaires =
            vec![format!("{NS}?module={MODULE}&revision=2024-01-01")];
        config.config_initiale = Some(Arc::new(config_sim(&desc_initiale(nom))));
        config.comportements.pannes = pannes;
        Simulateur::demarrer(config).await.expect("simulateur")
    }

    impl Banc {
        /// Simulateurs J2 pour les noms donnés ; aucun équipement n'est encore déclaré.
        async fn demarrer(noms: &[&str]) -> Banc {
            let ((nom_u, val_u), (nom_p, val_p)) = deux_variables();
            let cle_hote = Arc::new(CleHotePartagee::generer().expect("clé d'hôte"));
            let mut sims = BTreeMap::new();
            for nom in noms {
                let sim = demarrer_sim(nom, &cle_hote, &val_u, &val_p, Vec::new()).await;
                sims.insert((*nom).to_owned(), sim);
            }
            let compteur = Arc::new(AtomicUsize::new(0));
            Banc {
                sims,
                moteur: MoteurBancJ2::nouveau(Arc::clone(&compteur), 10),
                compteur,
                cle_hote,
                ecoule: AtomicU64::new(0),
                variable_utilisateur: nom_u,
                variable_mot_de_passe: nom_p,
                valeur_utilisateur: val_u,
                valeur_mot_de_passe: val_p,
            }
        }

        /// `r1` et `r2` déclarés et synchronisés.
        async fn pret() -> Banc {
            let banc = Banc::demarrer(&["r1", "r2"]).await;
            banc.ajouter("r1").await;
            banc.ajouter("r2").await;
            banc
        }

        /// Déclare l'équipement (adresse de son simulateur) puis le synchronise ; rend la version de
        /// la synchronisation.
        async fn ajouter(&self, nom: &str) -> u64 {
            let sim = self.sim(nom);
            let port = sim.adresse().port().to_string();
            let empreinte = sim.empreinte_cle_hote();
            let s = self
                .lancer(&[
                    "equipement",
                    nom,
                    "ajouter",
                    "--hote",
                    "127.0.0.1",
                    "--port",
                    &port,
                    "--profil",
                    NOM_PROFIL,
                    "--empreinte-hote",
                    &empreinte,
                    "--var-utilisateur",
                    &self.variable_utilisateur,
                    "--var-mot-de-passe",
                    &self.variable_mot_de_passe,
                ])
                .await;
            assert_eq!(s.code, CodeSortie::Succes, "ajouter {nom} : {}", s.err);
            let s = self.lancer(&["equipement", nom, "sync-from"]).await;
            assert_eq!(s.code, CodeSortie::Succes, "sync-from {nom} : {}", s.err);
            nombre_apres(&s.out, "version ").expect("version de la synchronisation")
        }

        fn sim(&self, nom: &str) -> &PoigneeSimulateur {
            self.sims.get(nom).expect("simulateur du banc")
        }

        async fn lancer(&self, l: &[&str]) -> Sortie {
            lancer_sur(&self.moteur, &a(l)).await
        }

        async fn lancer_v(&self, args: Vec<String>) -> Sortie {
            lancer_sur(&self.moteur, &args).await
        }

        /// Place l'horloge du moteur et celle des simulateurs à `T0` + `secondes` (jamais en arrière).
        fn regler(&self, secondes: u64) {
            let avant = self.ecoule.swap(secondes, Ordering::SeqCst);
            self.moteur
                .horloge
                .ms
                .store(T0 + 1_000 * secondes, Ordering::SeqCst);
            if secondes > avant {
                for sim in self.sims.values() {
                    sim.avancer(Duration::from_secs(secondes - avant));
                }
            }
        }

        fn connexions(&self) -> usize {
            self.compteur.load(Ordering::SeqCst)
        }

        fn dernier(&self) -> u64 {
            self.moteur
                .magasin
                .dernier_commit()
                .expect("dernier commit")
                .map_or(0, |n| n.0)
        }

        /// Tout le journal, du plus récent au plus ancien.
        fn journal(&self) -> Vec<ResumeCommit> {
            self.moteur
                .magasin
                .journal(&FiltreJournal::default())
                .expect("journal")
        }

        /// Commits de config réels (message de succès avec identifiant de transaction) après `n`.
        fn commits_succes_apres(&self, n: u64) -> Vec<ResumeCommit> {
            self.journal()
                .into_iter()
                .filter(|c| c.numero.0 > n && IdTransaction::depuis_message(&c.message).is_some())
                .collect()
        }

        /// Messages d'écriture reçus par les simulateurs (`lock`, `edit-config`, `commit`).
        fn ecritures_recues(&self) -> Vec<MessageJournal> {
            self.sims
                .values()
                .flat_map(PoigneeSimulateur::journal)
                .filter(|m| m.sens == Sens::Recu && !m.xml.contains("<hello"))
                .filter(|m| {
                    ["lock>", "lock/>", "edit-config", "commit"]
                        .iter()
                        .any(|mot| m.xml.contains(mot))
                })
                .collect()
        }

        /// Configuration `running` de l'équipement simulé, en XML.
        fn running(&self, nom: &str) -> String {
            self.sim(nom).config(Datastore::Running).serialiser()
        }

        /// Plan de référence calculé par le moteur pour les descriptions données (config voulue).
        async fn plan_reference(&self, modifs: &[(&str, &str)]) -> PlanTransaction {
            let mut cibles = Vec::new();
            for (nom, description) in modifs {
                let identifiant = id(nom);
                let mut voulue = self
                    .moteur
                    .lire_config(&identifiant, None)
                    .await
                    .expect("lecture de la copie")
                    .expect("copie présente");
                voulue
                    .definir_texte(&chemin(DESC_ETH0), description)
                    .expect("valeur");
                cibles.push((identifiant, CibleModification::Voulue(voulue)));
            }
            self.moteur
                .planifier_transaction(cibles, None, None)
                .await
                .expect("plan de référence")
        }

        /// Fait pointer `nom` vers un nouveau simulateur (même clé, mêmes identifiants) qui a les pannes
        /// données : la synchronisation de départ a été faite sur l'ancien, sans panne.
        async fn rediriger_vers_sim_en_panne(&mut self, nom: &str, pannes: Vec<Panne>) {
            let sim = demarrer_sim(
                nom,
                &self.cle_hote,
                &self.valeur_utilisateur,
                &self.valeur_mot_de_passe,
                pannes,
            )
            .await;
            let port = sim.adresse().port().to_string();
            let s = self
                .lancer(&["equipement", nom, "modifier", "--port", &port])
                .await;
            assert_eq!(s.code, CodeSortie::Succes, "modifier {nom} : {}", s.err);
            self.sims.insert(nom.to_owned(), sim);
        }
    }

    fn panne_commit_coupe_puis_connexions_refusees() -> Vec<Panne> {
        vec![
            Panne {
                declencheur: Declencheur::Operation("commit".to_owned()),
                effet: Effet::CouperConnexion,
                repetition: Repetition::UneFois,
            },
            Panne {
                declencheur: Declencheur::ApresConnexions(1),
                effet: Effet::RefuserConnexion,
                repetition: Repetition::Toujours,
            },
        ]
    }

    // ------------------------------------------------------------------ aides : processus enfant

    /// Relance ce binaire de test sur un seul test (`--exact`), avec le mode et l'environnement donnés.
    fn lancer_enfant(
        test: &str,
        mode: &str,
        env: &[(&str, &str)],
        sans: &[&str],
    ) -> std::process::Output {
        let exe = std::env::current_exe().expect("chemin du binaire de test");
        let mut commande = std::process::Command::new(exe);
        commande
            .arg(format!("tests::{test}"))
            .args(["--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_ENFANT, mode);
        for (nom, valeur) in env {
            commande.env(nom, valeur);
        }
        for nom in sans {
            commande.env_remove(nom);
        }
        commande.output().expect("lancement du processus enfant")
    }

    fn texte_enfant(sortie: &std::process::Output) -> String {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&sortie.stdout),
            String::from_utf8_lossy(&sortie.stderr)
        )
    }

    /// Clé maîtresse de test (32 octets) en base 64, et valeurs secrètes reconnaissables.
    fn secrets_de_test() -> (String, String, String) {
        let hex = format!(
            "{}{}{}{}",
            aleatoire(),
            aleatoire(),
            aleatoire(),
            aleatoire()
        );
        let cle = base64(&hex.as_bytes()[..32]);
        (
            cle,
            format!("Zu9-{}-secret", aleatoire()),
            format!("Zp9-{}-secret", aleatoire()),
        )
    }

    fn contient_un_secret(texte: &str, secrets: &[&str]) -> bool {
        secrets.iter().any(|s| !s.is_empty() && texte.contains(s))
    }

    /// Corps exécuté dans le processus enfant : `equipement r1 identifiants` (voir le test parent).
    async fn corps_enfant_identifiants(mode: &str) {
        let compteur = Arc::new(AtomicUsize::new(0));
        let moteur = MoteurBancJ2::nouveau(compteur, 10);
        let ajout = lancer_sur(
            &moteur,
            &a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                "2022",
                "--profil",
                NOM_PROFIL,
                "--empreinte-hote",
                "SHA256:abc",
                "--var-utilisateur",
                "NOS_J2_ANC_U",
                "--var-mot-de-passe",
                "NOS_J2_ANC_P",
            ]),
        )
        .await;
        assert_eq!(ajout.code, CodeSortie::Succes, "ajouter : {}", ajout.err);
        let utilisateur = std::env::var("NOS_J2_V_U").unwrap_or_default();
        let mot_de_passe = std::env::var("NOS_J2_V_P").unwrap_or_default();
        let cle = std::env::var(VAR_CLE).unwrap_or_default();
        let secrets = [utilisateur.as_str(), mot_de_passe.as_str(), cle.as_str()];
        let avant = moteur.magasin.dernier_commit().expect("dernier commit");
        let s = lancer_sur(
            &moteur,
            &a(&[
                "equipement",
                "r1",
                "identifiants",
                "--var-utilisateur",
                "NOS_J2_V_U",
                "--var-mot-de-passe",
                "NOS_J2_V_P",
            ]),
        )
        .await;
        let liste = lancer_sur(&moteur, &a(&["equipements"])).await;
        let histo = lancer_sur(&moteur, &a(&["historique", "--equipement", "r1"])).await;
        let fiche = Inventaire::sur(&moteur.magasin)
            .obtenir(&id("r1"))
            .expect("lecture de la fiche")
            .expect("fiche présente");
        let apres = moteur.magasin.dernier_commit().expect("dernier commit");
        // Aucune sortie, aucune erreur, aucun `Debug` ni octet de la fiche ne contient un secret.
        for (nom, texte) in [
            ("sortie", &s.out),
            ("erreur", &s.err),
            ("equipements", &liste.out),
            ("historique", &histo.out),
            ("debug", &format!("{fiche:?}")),
        ] {
            assert!(
                !contient_un_secret(texte, &secrets),
                "un secret apparaît dans : {nom}"
            );
        }
        let octets = encoder_fiche(&fiche);
        for secret in secrets {
            assert!(
                !contient_octets(&octets, secret.as_bytes()),
                "un secret est dans les octets de la fiche"
            );
        }
        match mode {
            "ok" => {
                assert_eq!(s.code, CodeSortie::Succes, "identifiants : {}", s.err);
                assert_eq!(s.out, "r1 : identifiants enregistrés (chiffrés)\n");
                assert!(s.err.is_empty(), "erreur : {}", s.err);
                assert!(
                    matches!(fiche.identifiants, SourceIdentifiants::Chiffres(_)),
                    "la fiche doit porter des identifiants chiffrés"
                );
                assert_ne!(avant, apres, "un commit d'inventaire était attendu");
            }
            "sans_cle" => {
                assert_eq!(s.code, CodeSortie::Equipement, "erreur : {}", s.err);
                assert!(
                    s.err.contains(VAR_CLE),
                    "la variable de la clé n'est pas nommée : {}",
                    s.err
                );
                assert!(s.out.is_empty());
                assert_eq!(avant, apres, "rien ne devait être écrit");
                assert!(matches!(
                    fiche.identifiants,
                    SourceIdentifiants::Environnement { .. }
                ));
            }
            "sans_variable" => {
                assert_eq!(s.code, CodeSortie::Equipement, "erreur : {}", s.err);
                assert!(
                    s.err.contains("NOS_J2_V_P"),
                    "la variable absente n'est pas nommée : {}",
                    s.err
                );
                assert!(s.out.is_empty());
                assert_eq!(avant, apres, "rien ne devait être écrit");
                assert!(matches!(
                    fiche.identifiants,
                    SourceIdentifiants::Environnement { .. }
                ));
            }
            autre => panic!("mode d'enfant inconnu : {autre}"),
        }
    }

    /// Corps exécuté dans le processus enfant : `equipements` avant et après l'enregistrement.
    async fn corps_enfant_equipements() {
        let compteur = Arc::new(AtomicUsize::new(0));
        let moteur = MoteurBancJ2::nouveau(compteur, 10);
        let ajout = lancer_sur(
            &moteur,
            &a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                "2022",
                "--profil",
                NOM_PROFIL,
                "--empreinte-hote",
                "SHA256:abc",
                "--var-utilisateur",
                "NOS_J2_ANC_U",
                "--var-mot-de-passe",
                "NOS_J2_ANC_P",
            ]),
        )
        .await;
        assert_eq!(ajout.code, CodeSortie::Succes, "ajouter : {}", ajout.err);
        let avant = lancer_sur(&moteur, &a(&["equipements"])).await;
        let ident = lancer_sur(
            &moteur,
            &a(&[
                "equipement",
                "r1",
                "identifiants",
                "--var-utilisateur",
                "NOS_J2_V_U",
                "--var-mot-de-passe",
                "NOS_J2_V_P",
            ]),
        )
        .await;
        assert_eq!(
            ident.code,
            CodeSortie::Succes,
            "identifiants : {}",
            ident.err
        );
        let apres = lancer_sur(&moteur, &a(&["equipements"])).await;
        let ligne = format!("r1  127.0.0.1:2022  {NOM_PROFIL}\n");
        assert_eq!(avant.out, ligne);
        assert_eq!(apres.out, ligne);
        let utilisateur = std::env::var("NOS_J2_V_U").unwrap_or_default();
        let mot_de_passe = std::env::var("NOS_J2_V_P").unwrap_or_default();
        for texte in [&avant.out, &apres.out, &avant.err, &apres.err] {
            assert!(!texte.contains("NOS_J2_"), "un nom de variable est affiché");
            assert!(
                !contient_un_secret(texte, &[utilisateur.as_str(), mot_de_passe.as_str()]),
                "une valeur d'identifiant est affichée"
            );
        }
    }

    /// Applique une modification de `r1` seul (description de `eth0`).
    async fn appliquer_r1(banc: &Banc, description: &str, extra: &[&str]) -> Sortie {
        banc.lancer_v(cmd(
            &["transaction", "appliquer"],
            blocs(&[("r1", description)]),
            extra,
        ))
        .await
    }

    /// `r1` et `r2` synchronisés (version `v1`), puis une transaction qui change les deux
    /// (`x1-r1`, `x1-r2`) à `T0` + 100 s, puis, si demandé, `r3` ajouté (donc sans configuration à
    /// `v1`). Rend le banc, `v1` et la version de la transaction.
    async fn banc_retour(avec_r3: bool) -> (Banc, u64, u64) {
        let banc = Banc::demarrer(&["r1", "r2", "r3"]).await;
        banc.ajouter("r1").await;
        banc.ajouter("r2").await;
        let v1 = banc.dernier();
        banc.regler(100);
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "x1-r1"), ("r2", "x1-r2")]),
                &["--message", "x1"],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "transaction : {}", s.err);
        let version = version_appliquee(&s.out);
        if avec_r3 {
            banc.ajouter("r3").await;
        }
        (banc, v1, version)
    }

    fn usage(res: Result<CommandeJ2, ErreurNord>) -> String {
        match res {
            Err(ErreurNord::Usage { message }) => message,
            autre => panic!("ErreurNord::Usage attendue, obtenu {autre:?}"),
        }
    }

    // ------------------------------------------------------------------ tests : analyse

    // exigence: NSO-TXN-DRYRUN-01
    #[test]
    fn j2_analyse_blocs_equipement() {
        let args = a(&[
            "transaction",
            "appliquer",
            "--equipement",
            "r1",
            "--set",
            &set(DESC_ETH0, "1"),
            "--equipement",
            "r2",
            "--delete",
            ETH1,
            "--message",
            "deploy",
        ]);
        match analyser_arguments_j2(&args) {
            Ok(CommandeJ2::TransactionAppliquer {
                blocs: les_blocs,
                empreinte,
                message,
                auteur,
                confirme,
                persist,
            }) => {
                assert_eq!(les_blocs.len(), 2, "un bloc par --equipement");
                assert_eq!(
                    les_blocs[0],
                    BlocEquipement {
                        id: id("r1"),
                        modifications: vec![Modification::Definir {
                            chemin: chemin(DESC_ETH0),
                            valeur: "1".to_owned()
                        }],
                    }
                );
                assert_eq!(
                    les_blocs[1],
                    BlocEquipement {
                        id: id("r2"),
                        modifications: vec![Modification::Supprimer {
                            chemin: chemin(ETH1)
                        }],
                    }
                );
                assert_eq!(message, Some("deploy".to_owned()));
                assert!(empreinte.is_none() && auteur.is_none());
                assert!(confirme.is_none() && persist.is_none());
            }
            autre => panic!("transaction appliquer : {autre:?}"),
        }
        // Plusieurs modifications d'un bloc gardent l'ordre de la ligne ; le même équipement dans
        // deux blocs donne deux blocs (c'est `Transaction::modifier` qui le refuse).
        let args = a(&[
            "transaction",
            "plan",
            "--equipement",
            "r1",
            "--set",
            &set(DESC_ETH0, "a"),
            "--delete",
            ETH1,
            "--equipement",
            "r1",
            "--set",
            &set(MTU_ETH0, "1400"),
            "--format",
            "xml",
        ]);
        match analyser_arguments_j2(&args) {
            Ok(CommandeJ2::TransactionPlan {
                blocs: les_blocs,
                format,
            }) => {
                assert_eq!(les_blocs.len(), 2);
                assert_eq!(les_blocs[0].modifications.len(), 2);
                assert!(matches!(
                    les_blocs[0].modifications[1],
                    Modification::Supprimer { .. }
                ));
                assert_eq!(les_blocs[1].id, id("r1"));
                assert_eq!(format, FormatSortie::Xml);
            }
            autre => panic!("transaction plan : {autre:?}"),
        }
        // Options de `transaction appliquer`.
        let e = EmpreintePlan::depuis_octets([7; 32]);
        let base = blocs(&[("r1", "a")]);
        let essais: Vec<(Vec<&str>, Option<DelaiConfirme>)> = vec![
            (vec!["--confirme"], Some(DelaiConfirme::Defaut)),
            (vec!["--confirme", "90"], Some(DelaiConfirme::Secondes(90))),
            (
                vec!["--confirme", "--persist", "jeton-1"],
                Some(DelaiConfirme::Defaut),
            ),
            (vec!["--persist", "jeton-1"], None),
        ];
        for (extra, attendu) in essais {
            let mut v = cmd(&["transaction", "appliquer"], base.clone(), &extra);
            v.extend(a(&["--empreinte", &e.to_string(), "--auteur", "alice"]));
            match analyser_arguments_j2(&v) {
                Ok(CommandeJ2::TransactionAppliquer {
                    confirme,
                    persist,
                    empreinte,
                    auteur,
                    ..
                }) => {
                    assert_eq!(confirme, attendu, "arguments {extra:?}");
                    assert_eq!(persist.is_some(), extra.contains(&"--persist"));
                    assert_eq!(empreinte, Some(e));
                    assert_eq!(auteur, Some("alice".to_owned()));
                }
                autre => panic!("transaction appliquer {extra:?} : {autre:?}"),
            }
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn j2_analyse_usage_erreurs() {
        let b = blocs(&[("r1", "a")]);
        let cas: Vec<(Vec<String>, Vec<&str>)> = vec![
            (
                a(&["transaction", "appliquer", "--equipement", "r1"]),
                vec![],
            ),
            (
                a(&["transaction", "appliquer", "--set", &set(DESC_ETH0, "a")]),
                vec!["--set", "--equipement"],
            ),
            (
                cmd(
                    &["transaction", "appliquer"],
                    b.clone(),
                    &["--confirme", "abc"],
                ),
                vec!["--confirme"],
            ),
            (
                cmd(
                    &["transaction", "appliquer"],
                    b.clone(),
                    &["--confirme", "0"],
                ),
                vec!["--confirme"],
            ),
            (
                cmd(&["transaction", "plan"], b.clone(), &["--bidule"]),
                vec!["--bidule"],
            ),
            (
                cmd(&["transaction", "appliquer"], b.clone(), &["--message"]),
                vec!["--message"],
            ),
            (
                cmd(
                    &["transaction", "appliquer"],
                    b.clone(),
                    &["--persist", "a b"],
                ),
                vec!["--persist"],
            ),
            (
                cmd(&["transaction", "plan"], b.clone(), &["--format", "yaml"]),
                vec!["--format"],
            ),
            (a(&["transaction", "plan"]), vec![]),
            (a(&["transaction"]), vec![]),
            (a(&["transaction", "bidule"]), vec!["bidule"]),
            (a(&["retour"]), vec!["retour", "numéro", "numero"]),
            (a(&["retour", "0"]), vec!["retour", "numéro", "numero"]),
            (a(&["retour", "abc"]), vec!["retour", "numéro", "numero"]),
            (a(&["retour", "3", "--equipement"]), vec!["--equipement"]),
            (
                a(&["historique", "--chemin", DESC_ETH0]),
                vec!["--chemin", "--equipement"],
            ),
            (a(&["historique", "--depuis"]), vec!["--depuis"]),
            (a(&["equipement", "r1", "modifier"]), vec![]),
            (
                a(&["equipement", "r1", "modifier", "--port", "abc"]),
                vec!["--port"],
            ),
            (
                a(&[
                    "equipement",
                    "r1",
                    "identifiants",
                    "--var-utilisateur",
                    "VAR_U",
                ]),
                vec!["--var-mot-de-passe"],
            ),
            (
                a(&[
                    "equipement",
                    "r1",
                    "show-config",
                    "--a",
                    "2023-11-14T22:13:20Z",
                    "--version",
                    "3",
                ]),
                vec!["--a", "--version"],
            ),
        ];
        for (args, fragments) in cas {
            let message = usage(analyser_arguments_j2(&args));
            assert!(!message.is_empty(), "message vide pour {args:?}");
            assert!(
                fragments.is_empty() || fragments.iter().any(|f| message.contains(f)),
                "le message « {message} » ne nomme pas l'argument fautif de {args:?}"
            );
        }
        // Les options globales de J2 : entier >= 1, une seule fois ; `--delai-verrou 0` accepté.
        for args in [
            a(&["--parallelisme", "0", "transaction", "etat"]),
            a(&["--parallelisme", "2000", "transaction", "etat"]),
            a(&["--delai-decision", "abc", "transaction", "etat"]),
            a(&[
                "--delai-decision",
                "60",
                "--delai-decision",
                "70",
                "transaction",
                "etat",
            ]),
            a(&["--delai-preparation"]),
        ] {
            match separer_globales_j2(&args) {
                Err(ErreurNord::Usage { message }) => assert!(message.contains("--")),
                autre => panic!(
                    "Usage attendue pour {args:?}, obtenu {:?}",
                    autre.map(|_| ())
                ),
            }
        }
        let args = a(&[
            "--delai-verrou",
            "0",
            "--delai-preparation",
            "5",
            "--parallelisme",
            "8",
            "--metriques-fichier",
            "m.txt",
            "transaction",
            "etat",
        ]);
        match separer_globales_j2(&args) {
            Ok((globales, reste)) => {
                assert_eq!(globales.delai_verrou, Some(Duration::ZERO));
                assert_eq!(globales.delai_preparation, Some(Duration::from_secs(5)));
                assert_eq!(globales.parallelisme, Some(8));
                assert_eq!(globales.metriques_fichier, Some(PathBuf::from("m.txt")));
                assert_eq!(reste, &a(&["transaction", "etat"])[..]);
            }
            Err(e) => panic!("options globales valides refusées : {e}"),
        }
    }

    // exigence: NSO-CLI-AFFICHAGE-06
    #[test]
    fn j2_analyse_instants_iso8601() {
        let t = Horodatage(T0);
        assert_eq!(analyser_instant("2023-11-14T22:13:20Z").ok(), Some(t));
        assert_eq!(analyser_instant("2023-11-14T23:13:20+01:00").ok(), Some(t));
        assert_eq!(analyser_instant("2023-11-14T20:13:20-02:00").ok(), Some(t));
        assert_eq!(
            analyser_instant("2023-11-14T22:13:20.250Z").ok(),
            Some(Horodatage(T0 + 250))
        );
        for mauvais in [
            "2023-11-14",
            "14/11/2023",
            "2023-13-01T00:00:00Z",
            "2023-11-14T22:13:20",
            "",
        ] {
            match analyser_instant(mauvais) {
                Err(ErreurNord::Usage { message }) => assert!(
                    message.contains("AAAA-MM-JJThh:mm:ss"),
                    "le message ne cite pas la forme attendue : {message}"
                ),
                autre => panic!("Usage attendue pour « {mauvais} », obtenu {autre:?}"),
            }
        }
        // Les mêmes règles par les arguments : bornes de `historique`, instant de `show-config`.
        let args = a(&[
            "historique",
            "--depuis",
            "2023-11-14T23:13:20+01:00",
            "--jusqu-a",
            "2023-11-14T22:13:20.250Z",
        ]);
        match analyser_arguments_j2(&args) {
            Ok(CommandeJ2::HistoriqueJ2 { filtre }) => {
                assert_eq!(filtre.depuis, Some(t));
                assert_eq!(filtre.jusqu_a, Some(Horodatage(T0 + 250)));
            }
            autre => panic!("historique : {autre:?}"),
        }
        let message = usage(analyser_arguments_j2(&a(&[
            "historique",
            "--depuis",
            "2023-11-14",
        ])));
        assert!(
            message.contains("AAAA-MM-JJThh:mm:ss"),
            "message : {message}"
        );
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn j2_analyse_options_sans_valeur_recopiee() {
        let secret = format!("Zq9-{}-secret", aleatoire());
        let b = blocs(&[("r1", "a")]);
        let mauvaises: Vec<Vec<String>> = vec![
            cmd(
                &["transaction", "appliquer"],
                b.clone(),
                &["--confirme", &secret],
            ),
            cmd(
                &["transaction", "appliquer"],
                b.clone(),
                &["--persist", &format!("{secret}!")],
            ),
            cmd(&["transaction", "plan"], b.clone(), &["--format", &secret]),
            cmd(&["transaction", "plan"], b.clone(), &["--bidule", &secret]),
            a(&["transaction", "confirmer", &secret]),
            a(&["transaction", "etat", &secret]),
            a(&["retour", &secret]),
            a(&["historique", "--depuis", &secret]),
            a(&["historique", "--jusqu-a", &secret]),
            a(&["historique", "--limite", &secret]),
            a(&["equipement", "r1", "modifier", "--port", &secret]),
            a(&["equipement", "r1", "show-config", "--a", &secret]),
            a(&["equipement", "r1", "show-config", "--version", &secret]),
            a(&["equipement", "r1", "identifiants", "--bidule", &secret]),
        ];
        for args in mauvaises {
            match analyser_arguments_j2(&args) {
                Err(e @ ErreurNord::Usage { .. }) => {
                    assert!(!e.to_string().contains(&secret), "valeur recopiée : {e}");
                    assert!(
                        !format!("{e:?}").contains(&secret),
                        "valeur recopiée dans Debug"
                    );
                }
                autre => panic!("Usage attendue pour {args:?}, obtenu {autre:?}"),
            }
        }
        let globales = a(&["--delai-preparation", &secret, "transaction", "etat"]);
        match separer_globales_j2(&globales) {
            Err(e) => assert!(!e.to_string().contains(&secret), "valeur recopiée : {e}"),
            Ok(_) => panic!("une valeur non numérique doit être refusée"),
        }
        // Une commande valide ne porte pas les valeurs dans son `Debug`.
        let ok = analyser_arguments_j2(&cmd(
            &["transaction", "appliquer"],
            blocs(&[("r1", &secret)]),
            &["--message", &secret, "--auteur", &secret],
        ));
        match ok {
            Ok(c) => assert!(
                !format!("{c:?}").contains(&secret),
                "Debug recopie une valeur"
            ),
            Err(e) => panic!("commande valide refusée : {e}"),
        }
    }

    // exigence: NSO-CLI-CONFIG-09
    #[test]
    fn j2_aide_contient_les_commandes_j2() {
        let texte = aide_j2();
        for ligne in [
            "nos-server [globales] transaction plan <bloc>... [--format texte|xml]",
            "nos-server [globales] transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<secondes>]] [--persist <jeton>]",
            "nos-server [globales] transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]",
            "nos-server [globales] transaction etat [<id>]",
            "nos-server [globales] transaction reprendre [--auteur <nom>] [--ecraser]",
            "nos-server [globales] equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]",
            "nos-server [globales] equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]",
            "nos-server [globales] equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]",
            "nos-server [globales] historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--marqueurs]",
            "nos-server [globales] retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]",
            "<bloc> := --equipement <id> <modification>...",
        ] {
            assert!(
                texte.contains(ligne),
                "ligne de grammaire absente : {ligne}"
            );
        }
        // Les lignes de J1 y sont toujours ; aucune option qui prend un secret.
        for ligne in aide().lines().map(str::trim).filter(|l| !l.is_empty()) {
            assert!(texte.contains(ligne), "ligne de J1 absente : {ligne}");
        }
        for option in ["--mot-de-passe", "--password", "--secret", "--otlp"] {
            assert!(
                !texte.contains(option),
                "option inattendue dans l'aide : {option}"
            );
        }
    }

    // exigence: NSO-CLI-CONFIG-09
    #[test]
    fn j2_analyse_commandes_simples() {
        let tx = IdTransaction::depuis_valeur(0x67a1_c2d3);
        let cas: Vec<(Vec<&str>, CommandeJ2)> = vec![
            (
                vec![
                    "transaction",
                    "confirmer",
                    "0000000067a1c2d3",
                    "--persist-id",
                    "nos-x",
                    "--message",
                    "m",
                    "--auteur",
                    "bob",
                ],
                CommandeJ2::TransactionConfirmer {
                    id: Some(tx),
                    persist_id: Some("nos-x".to_owned()),
                    message: Some("m".to_owned()),
                    auteur: Some("bob".to_owned()),
                },
            ),
            (
                vec!["transaction", "confirmer"],
                CommandeJ2::TransactionConfirmer {
                    id: None,
                    persist_id: None,
                    message: None,
                    auteur: None,
                },
            ),
            (
                vec!["transaction", "annuler", "0000000067a1c2d3"],
                CommandeJ2::TransactionAnnuler {
                    id: Some(tx),
                    persist_id: None,
                    auteur: None,
                },
            ),
            (
                vec!["transaction", "etat"],
                CommandeJ2::TransactionEtat { id: None },
            ),
            (
                vec!["transaction", "etat", "0000000067a1c2d3"],
                CommandeJ2::TransactionEtat { id: Some(tx) },
            ),
            (
                vec!["transaction", "reprendre", "--ecraser", "--auteur", "bob"],
                CommandeJ2::TransactionReprendre {
                    auteur: Some("bob".to_owned()),
                    ecraser: true,
                },
            ),
            (
                vec![
                    "equipement",
                    "r1",
                    "modifier",
                    "--hote",
                    "h",
                    "--port",
                    "2022",
                    "--profil",
                    "p",
                    "--empreinte-hote",
                    "e",
                    "--auteur",
                    "a",
                ],
                CommandeJ2::EquipementModifier {
                    id: id("r1"),
                    hote: Some("h".to_owned()),
                    port: Some(2022),
                    profil: Some("p".to_owned()),
                    empreinte_hote: Some("e".to_owned()),
                    auteur: Some("a".to_owned()),
                },
            ),
            (
                vec![
                    "equipement",
                    "r1",
                    "identifiants",
                    "--var-utilisateur",
                    "VAR_U",
                    "--var-mot-de-passe",
                    "VAR_P",
                ],
                CommandeJ2::EquipementIdentifiants {
                    id: id("r1"),
                    var_utilisateur: "VAR_U".to_owned(),
                    var_mot_de_passe: "VAR_P".to_owned(),
                    auteur: None,
                },
            ),
            (
                vec![
                    "equipement",
                    "r1",
                    "show-config",
                    "--a",
                    "2023-11-14T22:13:20Z",
                ],
                CommandeJ2::ShowConfigJ2 {
                    id: id("r1"),
                    chemin: None,
                    a: Some(Horodatage(T0)),
                    version: None,
                },
            ),
            (
                vec!["equipement", "r1", "show-config", ETH1, "--version", "3"],
                CommandeJ2::ShowConfigJ2 {
                    id: id("r1"),
                    chemin: Some(chemin(ETH1)),
                    a: None,
                    version: Some(NumeroCommit(3)),
                },
            ),
            (
                vec![
                    "retour",
                    "3",
                    "--equipement",
                    "r1",
                    "--equipement",
                    "r2",
                    "--plan",
                    "--message",
                    "m",
                    "--auteur",
                    "a",
                ],
                CommandeJ2::Retour {
                    numero: NumeroCommit(3),
                    equipements: vec![id("r1"), id("r2")],
                    plan: true,
                    message: Some("m".to_owned()),
                    auteur: Some("a".to_owned()),
                },
            ),
            (
                vec!["retour", "3"],
                CommandeJ2::Retour {
                    numero: NumeroCommit(3),
                    equipements: vec![],
                    plan: false,
                    message: None,
                    auteur: None,
                },
            ),
            (
                vec![
                    "historique",
                    "--equipement",
                    "r1",
                    "--depuis",
                    "2023-11-14T22:13:20Z",
                    "--jusqu-a",
                    "2023-11-14T22:13:21Z",
                    "--auteur",
                    "bob",
                    "--chemin",
                    DESC_ETH0,
                    "--limite",
                    "5",
                    "--marqueurs",
                ],
                CommandeJ2::HistoriqueJ2 {
                    filtre: FiltreHistorique {
                        depuis: Some(Horodatage(T0)),
                        jusqu_a: Some(Horodatage(T0 + 1_000)),
                        equipement: Some(id("r1")),
                        auteur: Some("bob".to_owned()),
                        chemin: Some(chemin(DESC_ETH0)),
                        limite: Some(5),
                        marqueurs: true,
                    },
                },
            ),
        ];
        for (args, attendu) in cas {
            match analyser_arguments_j2(&a(&args)) {
                Ok(obtenu) => assert_eq!(obtenu, attendu, "arguments {args:?}"),
                Err(e) => panic!("arguments {args:?} refusés : {e}"),
            }
        }
        // Une commande de J1 sans option J2 est rendue dans `CommandeJ2::J1`.
        for args in [
            vec!["equipements"],
            vec!["equipement", "r1", "sync-from"],
            vec!["historique", "--equipement", "r1"],
        ] {
            let j1 = analyser_arguments(&a(&args)).expect("commande de J1 valide");
            assert_eq!(
                analyser_arguments_j2(&a(&args)).ok(),
                Some(CommandeJ2::J1(j1))
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: NSO-CLI-AFFICHAGE-06
        #[test]
        fn j2_prop_instant_aller_retour(secondes in 0u64..4_000_000_000u64) {
            let horodatage = Horodatage(secondes * 1_000);
            let texte = formater_horodatage(horodatage);
            prop_assert_eq!(analyser_instant(&texte).ok(), Some(horodatage));
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn j2_prop_arguments_hostiles_sans_panique(
            args in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::sample::select(vec![
                        "transaction", "appliquer", "plan", "etat", "retour", "historique", "equipement",
                        "--equipement", "--set", "--delete", "--confirme", "--depuis", "--a", "--version",
                        "r1", "0", "-1", "99999999999999999999", "2023-11-14T22:13:20Z", "",
                    ])
                    .prop_map(str::to_owned),
                    "\\PC{0,10}",
                ],
                0..9,
            )
        ) {
            if let Err(e) = analyser_arguments_j2(&args) {
                prop_assert_eq!(e.code_sortie(), CodeSortie::Usage);
            }
        }
    }

    // ------------------------------------------------------------------ tests : transaction

    // exigence: NSO-TXN-DRYRUN-01
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_transaction_plan_deux_equipements() {
        let banc = Banc::pret().await;
        let (avant, connexions) = (banc.dernier(), banc.connexions());
        let modifs = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        let reference = banc.plan_reference(&modifs).await;
        let s = banc
            .lancer_v(cmd(&["transaction", "plan"], blocs(&modifs), &[]))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert_eq!(s.out.lines().next(), Some("transaction : 2 équipement(s)"));
        let empreinte = champ(&s.out, "empreinte : ").unwrap_or_default();
        assert!(est_hex64(&empreinte), "empreinte : {empreinte}");
        assert_eq!(empreinte, reference.empreinte.to_string());
        assert_eq!(s.out.lines().nth(2), Some(""), "ligne vide après l'en-tête");
        let (p1, p2) = (s.out.find("--- r1\n"), s.out.find("--- r2\n"));
        assert!(
            p1.is_some() && p2.is_some() && p1 < p2,
            "sections : {}",
            s.out
        );
        // Le texte est celui de `PlanTransaction::afficher` (natif compris : BRIEF-SIG-1).
        assert_eq!(s.out.trim_end(), reference.afficher().trim_end());
        assert!(s.out.contains("nouvelle-r1") && s.out.contains("nouvelle-r2"));
        // Rien n'a bougé : aucune connexion, aucun commit, aucun message d'écriture.
        assert_eq!(banc.connexions(), connexions, "plan ne se connecte pas");
        assert_eq!(banc.dernier(), avant, "plan n'écrit aucun commit");
        assert!(banc.ecritures_recues().is_empty());
    }

    // exigence: NSO-CLI-CONFIG-06
    // exigence: BRIEF-SIG-1
    // exigence: NSO-TXN-PARAM-03
    #[tokio::test]
    async fn j2_transaction_appliquer_resume() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let modifs = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        let plan = banc
            .lancer_v(cmd(&["transaction", "plan"], blocs(&modifs), &[]))
            .await;
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&modifs),
                &["--message", "deploy 1", "--auteur", "alice"],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        // Le plan affiché est celui de `plan` ; il précède le résumé.
        assert!(s.out.starts_with(plan.out.trim_end()), "sortie : {}", s.out);
        let ident = id_de_sortie(&s.out);
        assert_eq!(ident.len(), 16, "identifiant de transaction : {}", s.out);
        let version = version_appliquee(&s.out);
        assert!(version > avant, "version : {version}");
        let ligne =
            format!("transaction {ident} : appliquée (version {version} ; 2 équipement(s))");
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        assert!(
            s.out.lines().any(|l| l == "r1 : appliqué"),
            "sortie : {}",
            s.out
        );
        assert!(
            s.out.lines().any(|l| l == "r2 : appliqué"),
            "sortie : {}",
            s.out
        );
        // L'identifiant est celui du commit final (dernière ligne du message), son auteur et son
        // message sont ceux demandés.
        let journal = banc.journal();
        let dernier = journal.first().expect("un commit");
        assert_eq!(dernier.numero.0, version);
        assert_eq!(dernier.auteur, "alice");
        assert_eq!(dernier.message.lines().next(), Some("deploy 1"));
        assert_eq!(dernier.equipements, vec![id("r1"), id("r2")]);
        assert_eq!(
            IdTransaction::depuis_message(&dernier.message).map(|i| i.to_string()),
            Some(ident)
        );
        // Les équipements ont la nouvelle config, la copie aussi.
        assert!(banc.running("r1").contains("nouvelle-r1"));
        assert!(banc.running("r2").contains("nouvelle-r2"));
        let r1 = banc.lancer(&["equipement", "r1", "show-config"]).await;
        assert!(r1.out.contains("nouvelle-r1"), "copie de r1 : {}", r1.out);
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn j2_transaction_appliquer_plan_vide() {
        let banc = Banc::pret().await;
        let (avant, connexions) = (banc.dernier(), banc.connexions());
        // Les valeurs demandées sont celles qui existent déjà : aucun effet.
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "ancienne-r1"), ("r2", "ancienne-r2")]),
                &[],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(
            s.out.contains("aucun changement : rien n'a été envoyé"),
            "sortie : {}",
            s.out
        );
        assert_eq!(banc.connexions(), connexions, "aucune connexion");
        assert_eq!(banc.dernier(), avant, "aucun commit, pas même un marqueur");
        assert!(banc.ecritures_recues().is_empty());
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[tokio::test]
    async fn j2_transaction_refus_validation() {
        let banc = Banc::pret().await;
        let (avant, connexions) = (banc.dernier(), banc.connexions());
        let mut args = a(&["transaction", "appliquer"]);
        args.extend(blocs(&[("r1", "nouvelle-r1")]));
        args.extend(a(&["--equipement", "r2", "--set", &set(MTU_ETH0, "100")]));
        let s = banc.lancer_v(args).await;
        assert_eq!(
            s.code,
            CodeSortie::ValidationRefusee,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.starts_with("erreur : "), "erreur : {}", s.err);
        assert!(
            s.err.contains("r2"),
            "l'équipement n'est pas nommé : {}",
            s.err
        );
        assert!(
            s.err.contains("interface[nom='eth0']/mtu"),
            "le chemin n'est pas nommé : {}",
            s.err
        );
        assert!(
            s.err.contains("mtu trop petit") || s.err.contains(". >= 576"),
            "la règle n'est pas nommée : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        assert_eq!(banc.connexions(), connexions, "aucune connexion");
        assert_eq!(banc.dernier(), avant, "aucun commit");
        assert!(banc.ecritures_recues().is_empty());
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_transaction_conflit_code_5() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let modifs = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        // Un autre client change la copie de `r1` entre le plan et l'application.
        if let Ok(mut g) = banc.moteur.concurrent.lock() {
            *g = Some((id("r1"), "concurrente".to_owned()));
        }
        let s = banc
            .lancer_v(cmd(&["transaction", "appliquer"], blocs(&modifs), &[]))
            .await;
        assert_eq!(
            s.code,
            CodeSortie::PlanPerime,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.starts_with("erreur : "), "erreur : {}", s.err);
        assert!(
            s.err.contains("r1"),
            "l'équipement en conflit n'est pas nommé : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        // Rien n'est parti vers les équipements ; le seul commit de plus est celui de l'autre client.
        assert!(
            banc.ecritures_recues().is_empty(),
            "rien ne devait être envoyé"
        );
        assert!(
            banc.commits_succes_apres(avant).is_empty(),
            "aucun commit de transaction"
        );
        assert!(banc.running("r1").contains("ancienne-r1"));
    }

    // exigence: NSO-CLI-CONFIG-09
    #[tokio::test]
    async fn j2_transaction_abandon_incomplet_code_10() {
        let mut banc = Banc::pret().await;
        // `r2` coupe la connexion au `commit`, puis refuse toute reconnexion : l'abandon ne peut pas
        // le ramener à la copie.
        banc.rediriger_vers_sim_en_panne("r2", panne_commit_coupe_puis_connexions_refusees())
            .await;
        let avant = banc.dernier();
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &[],
            ))
            .await;
        assert_eq!(
            s.code,
            CodeSortie::EffetInconnu,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.contains("erreur : "), "erreur : {}", s.err);
        assert!(
            s.err.lines().any(|l| l
                == "r2 : à résoudre (lancer equipement r2 sync-from ou transaction reprendre)"),
            "équipement à résoudre non listé : {}",
            s.err
        );
        assert!(
            !s.err.contains("r1 : à résoudre"),
            "r1 est revenu à la copie : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        assert!(
            banc.commits_succes_apres(avant).is_empty(),
            "aucun commit de config"
        );
        // `r1` a été ramené à la copie.
        assert!(banc.running("r1").contains("ancienne-r1"));
        assert!(!banc.running("r1").contains("nouvelle-r1"));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_transaction_empreinte_differente() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let a_appliquer = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        let autre_plan = banc
            .lancer_v(cmd(
                &["transaction", "plan"],
                blocs(&[("r1", "autre-r1"), ("r2", "autre-r2")]),
                &[],
            ))
            .await;
        let empreinte_autre = champ(&autre_plan.out, "empreinte : ").unwrap_or_default();
        let plan = banc
            .lancer_v(cmd(&["transaction", "plan"], blocs(&a_appliquer), &[]))
            .await;
        let empreinte_plan = champ(&plan.out, "empreinte : ").unwrap_or_default();
        assert!(est_hex64(&empreinte_autre) && est_hex64(&empreinte_plan));
        assert_ne!(empreinte_autre, empreinte_plan);
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&a_appliquer),
                &["--empreinte", &empreinte_autre],
            ))
            .await;
        assert_eq!(
            s.code,
            CodeSortie::PlanPerime,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(
            s.err.contains(&empreinte_autre),
            "empreinte attendue absente : {}",
            s.err
        );
        assert!(
            s.err.contains(&empreinte_plan),
            "empreinte calculée absente : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        assert!(
            banc.ecritures_recues().is_empty(),
            "rien ne devait être envoyé"
        );
        assert_eq!(banc.dernier(), avant, "aucun commit");
        // La bonne empreinte passe.
        let bonne = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&a_appliquer),
                &["--empreinte", &empreinte_plan],
            ))
            .await;
        assert_eq!(bonne.code, CodeSortie::Succes, "{}", bonne.err);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_confirme_en_attente() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        let ident = id_de_sortie(&s.out);
        assert_eq!(ident.len(), 16, "identifiant : {}", s.out);
        let ligne = format!(
            "transaction {ident} : en attente de confirmation jusqu'à 2023-11-14T22:14:50Z (jeton nos-{ident} ; 2 équipement(s))"
        );
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        assert!(!s.out.contains("appliquée"));
        // Pas de commit de config ; les équipements ont la config provisoire et attendent.
        assert!(
            banc.commits_succes_apres(avant).is_empty(),
            "aucun commit de config"
        );
        for nom in ["r1", "r2"] {
            assert!(banc.running(nom).contains(&format!("nouvelle-{nom}")));
            assert!(
                banc.sim(nom).confirmation_en_attente().is_some(),
                "{nom} attend"
            );
        }
    }

    // exigence: NSO-CLI-CONFIG-07
    #[tokio::test]
    async fn j2_transaction_confirmer() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        let ident = id_de_sortie(&s.out);
        let c = banc.lancer(&["transaction", "confirmer", &ident]).await;
        assert_eq!(c.code, CodeSortie::Succes, "{}", c.err);
        let version = nombre_apres(&c.out, "(version ").unwrap_or(0);
        assert_eq!(
            c.out,
            format!("transaction {ident} : confirmée (version {version})\n")
        );
        // Un seul commit de config pour les deux équipements, sous l'identifiant de la transaction.
        let commits = banc.commits_succes_apres(avant);
        assert_eq!(commits.len(), 1, "un commit de config exactement");
        assert_eq!(commits[0].numero.0, version);
        assert_eq!(commits[0].equipements, vec![id("r1"), id("r2")]);
        assert_eq!(
            IdTransaction::depuis_message(&commits[0].message).map(|i| i.to_string()),
            Some(ident)
        );
        // Les équipements gardent la config même après l'échéance.
        banc.regler(200);
        for nom in ["r1", "r2"] {
            assert!(banc.running(nom).contains(&format!("nouvelle-{nom}")));
            assert!(banc.sim(nom).confirmation_en_attente().is_none());
        }
    }

    // exigence: NSO-CLI-CONFIG-07
    #[tokio::test]
    async fn j2_transaction_annuler() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        let ident = id_de_sortie(&s.out);
        let c = banc.lancer(&["transaction", "annuler", &ident]).await;
        assert_eq!(c.code, CodeSortie::Succes, "{}", c.err);
        assert_eq!(c.out, format!("transaction {ident} : annulée\n"));
        for nom in ["r1", "r2"] {
            assert!(
                banc.running(nom).contains(&format!("ancienne-{nom}")),
                "{nom} est revenu"
            );
            assert!(banc.sim(nom).confirmation_en_attente().is_none());
        }
        assert!(
            banc.commits_succes_apres(avant).is_empty(),
            "aucun commit de config"
        );
        // Une confirmation après l'annulation est une erreur et ne change rien.
        let tard = banc.lancer(&["transaction", "confirmer", &ident]).await;
        assert_ne!(tard.code, CodeSortie::Succes, "sortie : {}", tard.out);
        assert!(tard.err.starts_with("erreur : "), "erreur : {}", tard.err);
        assert!(banc.commits_succes_apres(avant).is_empty());
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_etat() {
        let banc = Banc::demarrer(&["r1", "r2", "r3"]).await;
        for nom in ["r1", "r2", "r3"] {
            banc.ajouter(nom).await;
        }
        let vide = banc.lancer(&["transaction", "etat"]).await;
        assert_eq!(vide.code, CodeSortie::Succes, "{}", vide.err);
        assert_eq!(vide.out, "aucune confirmation en attente\n");
        // A : r1 et r3, 30 s ; B : r2, 90 s. À 40 s, A est échue et B attend encore.
        let a_tx = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "a-r1"), ("r3", "a-r3")]),
                &["--confirme", "30"],
            ))
            .await;
        let b_tx = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r2", "b-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(a_tx.code, CodeSortie::Succes, "{}", a_tx.err);
        assert_eq!(b_tx.code, CodeSortie::Succes, "{}", b_tx.err);
        let (ida, idb) = (id_de_sortie(&a_tx.out), id_de_sortie(&b_tx.out));
        banc.regler(40);
        let connexions = banc.connexions();
        let ligne_a = format!("{ida}  expirée  jusqu'à {}  r1,r3", iso(30));
        let ligne_b = format!("{idb}  en attente  jusqu'à {}  r2", iso(90));
        let s = banc.lancer(&["transaction", "etat"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert_eq!(
            s.out,
            format!("{ligne_a}\n{ligne_b}\n"),
            "triées par échéance"
        );
        let seule = banc.lancer(&["transaction", "etat", &idb]).await;
        assert_eq!(seule.code, CodeSortie::Succes, "{}", seule.err);
        assert_eq!(seule.out, format!("{ligne_b}\n"));
        let inconnue = banc
            .lancer(&["transaction", "etat", "00000000deadbeef"])
            .await;
        assert_eq!(
            inconnue.code,
            CodeSortie::EquipementInconnu,
            "{}",
            inconnue.out
        );
        assert_eq!(banc.connexions(), connexions, "etat ne se connecte pas");
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_reprendre() {
        let banc = Banc::pret().await;
        // Arrêt brutal simulé : deux marqueurs de début, sans fin, pour la même transaction.
        banc.moteur.marquer_debut_j2(&id("r1"), 0x67a1_c2d9);
        banc.moteur.marquer_debut_j2(&id("r2"), 0x67a1_c2d9);
        let ouvertes =
            transactions_multiples_inachevees(&banc.moteur.magasin).expect("lecture des marqueurs");
        assert!(!ouvertes.is_empty(), "la transaction doit être ouverte");
        let s = banc.lancer(&["transaction", "reprendre"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "sortie : {} {}", s.out, s.err);
        let ligne = "transaction 0000000067a1c2d9 : reprise (retour à la copie : r1, r2)";
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        // Plus rien d'ouvert : `etat` ne la montre pas, une deuxième reprise ne trouve rien.
        let etat = banc.lancer(&["transaction", "etat"]).await;
        assert!(
            !etat.out.contains("0000000067a1c2d9"),
            "etat : {}",
            etat.out
        );
        let encore =
            transactions_multiples_inachevees(&banc.moteur.magasin).expect("lecture des marqueurs");
        assert!(
            encore.is_empty(),
            "la transaction doit être close : {encore:?}"
        );
        let deux = banc.lancer(&["transaction", "reprendre"]).await;
        assert_eq!(deux.code, CodeSortie::Succes, "{}", deux.err);
        assert_eq!(deux.out, "aucune transaction à reprendre\n");
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_persist_et_persist_id() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        let s = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90", "--persist", "mon-jeton.1"],
            ))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        let ident = id_de_sortie(&s.out);
        let ligne = format!(
            "transaction {ident} : en attente de confirmation jusqu'à 2023-11-14T22:14:50Z (jeton mon-jeton.1 ; 2 équipement(s))"
        );
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        // Un mauvais jeton est refusé (code 2), ne change rien et laisse l'attente valable.
        let mauvais = banc
            .lancer(&[
                "transaction",
                "confirmer",
                &ident,
                "--persist-id",
                "autre-jeton",
            ])
            .await;
        assert_eq!(mauvais.code, CodeSortie::Usage, "sortie : {}", mauvais.out);
        assert!(
            mauvais.err.starts_with("erreur : "),
            "erreur : {}",
            mauvais.err
        );
        assert!(
            !mauvais.err.contains("autre-jeton"),
            "la valeur du jeton est recopiée : {}",
            mauvais.err
        );
        assert!(
            banc.commits_succes_apres(avant).is_empty(),
            "aucun commit de config"
        );
        let etat = banc.lancer(&["transaction", "etat", &ident]).await;
        assert_eq!(etat.code, CodeSortie::Succes, "{}", etat.err);
        assert_eq!(
            etat.out,
            format!(
                "{ident}  en attente  jusqu'à {}  r1,r2
",
                iso(90)
            )
        );
        // Le bon jeton confirme.
        let bon = banc
            .lancer(&[
                "transaction",
                "confirmer",
                &ident,
                "--persist-id",
                "mon-jeton.1",
            ])
            .await;
        assert_eq!(bon.code, CodeSortie::Succes, "{}", bon.err);
        assert!(
            bon.out
                .starts_with(&format!("transaction {ident} : confirmée (version ")),
            "sortie : {}",
            bon.out
        );
        assert_eq!(banc.commits_succes_apres(avant).len(), 1);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_reprendre_ecraser() {
        let banc = Banc::pret().await;
        // Transaction ouverte (arrêt brutal simulé) sur `r1`, dont la cible ne correspond à rien ;
        // puis un changement manuel sur l'équipement.
        banc.moteur.marquer_debut_j2(&id("r1"), 0x67a1_c2e1);
        banc.sim("r1")
            .remplacer_config(Datastore::Running, config_sim("manuelle"));
        banc.sim("r1")
            .remplacer_config(Datastore::Candidate, config_sim("manuelle"));
        let s = banc.lancer(&["transaction", "reprendre"]).await;
        assert_eq!(
            s.code,
            CodeSortie::EffetInconnu,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.contains("r1"), "équipement non nommé : {}", s.err);
        assert!(
            s.err.contains("changement manuel"),
            "changement manuel non signalé : {}",
            s.err
        );
        // Rien n'est écrasé : l'équipement garde son changement, la transaction reste ouverte.
        assert!(banc.running("r1").contains("manuelle"));
        let ouvertes =
            transactions_multiples_inachevees(&banc.moteur.magasin).expect("lecture des marqueurs");
        assert!(!ouvertes.is_empty(), "la transaction doit rester ouverte");
        // Avec `--ecraser` : retour à la copie, transaction close.
        let e = banc
            .lancer(&["transaction", "reprendre", "--ecraser"])
            .await;
        assert_eq!(e.code, CodeSortie::Succes, "sortie : {} {}", e.out, e.err);
        assert!(
            e.out.contains("transaction 0000000067a1c2e1 : reprise"),
            "sortie : {}",
            e.out
        );
        assert!(banc.running("r1").contains("ancienne-r1"));
        assert!(!banc.running("r1").contains("manuelle"));
        let encore =
            transactions_multiples_inachevees(&banc.moteur.magasin).expect("lecture des marqueurs");
        assert!(
            encore.is_empty(),
            "la transaction doit être close : {encore:?}"
        );
    }

    // ------------------------------------------------------------------ tests : inventaire

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_equipement_modifier() {
        let banc = Banc::pret().await;
        let (avant, connexions) = (banc.dernier(), banc.connexions());
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "modifier",
                "--hote",
                "192.0.2.99",
                "--port",
                "2022",
                "--auteur",
                "carol",
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        let numero = banc.dernier();
        assert!(numero > avant, "un commit d'inventaire était attendu");
        assert_eq!(s.out, format!("r1 : modifié (commit {numero})\n"));
        assert_eq!(
            banc.journal().first().map(|c| c.auteur.as_str()),
            Some("carol")
        );
        let liste = banc.lancer(&["equipements"]).await;
        assert!(
            liste
                .out
                .lines()
                .any(|l| l == format!("r1  192.0.2.99:2022  {NOM_PROFIL}")),
            "equipements : {}",
            liste.out
        );
        // Sans changement : `inchangé`, aucun commit.
        let deux = banc
            .lancer(&["equipement", "r1", "modifier", "--port", "2022"])
            .await;
        assert_eq!(deux.code, CodeSortie::Succes, "{}", deux.err);
        assert_eq!(deux.out, "r1 : inchangé\n");
        assert_eq!(banc.dernier(), numero, "aucun commit");
        // Équipement inconnu : 9 ; port hors bornes : 2.
        let inconnu = banc
            .lancer(&["equipement", "r9", "modifier", "--port", "22"])
            .await;
        assert_eq!(
            inconnu.code,
            CodeSortie::EquipementInconnu,
            "{}",
            inconnu.err
        );
        let port = banc
            .lancer(&["equipement", "r1", "modifier", "--port", "0"])
            .await;
        assert_eq!(port.code, CodeSortie::Usage, "{}", port.err);
        assert_eq!(banc.connexions(), connexions, "modifier ne se connecte pas");
    }

    // exigence: BRIEF-SEC-2
    #[tokio::test]
    async fn j2_equipement_identifiants_chiffres_sans_affichage() {
        if let Ok(mode) = std::env::var(VAR_ENFANT) {
            corps_enfant_identifiants(&mode).await;
            return;
        }
        let (cle, utilisateur, mot_de_passe) = secrets_de_test();
        let env = [
            (VAR_CLE, cle.as_str()),
            ("NOS_J2_V_U", utilisateur.as_str()),
            ("NOS_J2_V_P", mot_de_passe.as_str()),
        ];
        let cas: [(&str, Vec<&str>); 3] = [
            ("ok", vec![VAR_CLE_FICHIER]),
            ("sans_cle", vec![VAR_CLE, VAR_CLE_FICHIER]),
            ("sans_variable", vec!["NOS_J2_V_P", VAR_CLE_FICHIER]),
        ];
        for (mode, sans) in cas {
            let sortie = lancer_enfant(
                "j2_equipement_identifiants_chiffres_sans_affichage",
                mode,
                &env,
                &sans,
            );
            let texte = texte_enfant(&sortie);
            assert!(
                sortie.status.success(),
                "le processus enfant (mode {mode}) a échoué : {texte}"
            );
            assert!(
                texte.contains("1 passed"),
                "le test enfant n'a pas tourné (mode {mode})"
            );
            assert!(
                !contient_un_secret(
                    &texte,
                    &[cle.as_str(), utilisateur.as_str(), mot_de_passe.as_str()]
                ),
                "un secret apparaît dans la sortie de l'enfant (mode {mode})"
            );
        }
    }

    // exigence: BRIEF-SEC-2
    #[tokio::test]
    async fn j2_equipements_jamais_d_identifiant() {
        if std::env::var(VAR_ENFANT).is_ok() {
            corps_enfant_equipements().await;
            return;
        }
        let (cle, utilisateur, mot_de_passe) = secrets_de_test();
        let env = [
            (VAR_CLE, cle.as_str()),
            ("NOS_J2_V_U", utilisateur.as_str()),
            ("NOS_J2_V_P", mot_de_passe.as_str()),
        ];
        let sortie = lancer_enfant(
            "j2_equipements_jamais_d_identifiant",
            "equipements",
            &env,
            &[VAR_CLE_FICHIER],
        );
        let texte = texte_enfant(&sortie);
        assert!(
            sortie.status.success(),
            "le processus enfant a échoué : {texte}"
        );
        assert!(texte.contains("1 passed"), "le test enfant n'a pas tourné");
        assert!(!contient_un_secret(
            &texte,
            &[cle.as_str(), utilisateur.as_str(), mot_de_passe.as_str()]
        ));
    }

    // ------------------------------------------------------------------ tests : historique

    // exigence: NSO-CLI-AFFICHAGE-06
    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_historique_depuis_jusqu_a() {
        let banc = Banc::pret().await;
        for (t, v) in [(100, "v1"), (200, "v2"), (300, "v3")] {
            banc.regler(t);
            let s = appliquer_r1(&banc, v, &["--message", v]).await;
            assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        }
        // Lignes attendues : les commits de transaction de la fenêtre (marqueurs masqués), du plus
        // récent au plus ancien, au format de `ligne_historique`.
        let attendu = |depuis: u64, jusqu_a: u64| -> String {
            banc.journal()
                .iter()
                .filter(|c| {
                    c.horodatage.0 >= T0 + 1_000 * depuis
                        && c.horodatage.0 <= T0 + 1_000 * jusqu_a
                        && IdTransaction::depuis_message(&c.message).is_some()
                })
                .map(|c| format!("{}\n", nos_north::commandes::ligne_historique(c)))
                .collect()
        };
        let fenetre = banc
            .lancer_v(a(&[
                "historique",
                "--depuis",
                &iso(150),
                "--jusqu-a",
                &iso(250),
            ]))
            .await;
        assert_eq!(fenetre.code, CodeSortie::Succes, "{}", fenetre.err);
        assert_eq!(fenetre.out, attendu(150, 250));
        assert_eq!(
            fenetre.out.lines().count(),
            1,
            "seule la version v2 : {}",
            fenetre.out
        );
        // Bornes incluses.
        let borne = banc
            .lancer_v(a(&[
                "historique",
                "--depuis",
                &iso(200),
                "--jusqu-a",
                &iso(200),
            ]))
            .await;
        assert_eq!(borne.out, attendu(200, 200));
        assert_eq!(
            borne.out.lines().count(),
            1,
            "bornes incluses : {}",
            borne.out
        );
        // Du plus récent au plus ancien.
        let tout = banc
            .lancer_v(a(&["historique", "--depuis", &iso(100)]))
            .await;
        assert_eq!(tout.out, attendu(100, 1_000));
        let n = numeros(&tout.out);
        assert_eq!(n.len(), 3, "trois transactions : {}", tout.out);
        assert!(n[0] > n[1] && n[1] > n[2], "ordre : {n:?}");
        // Fenêtre vide : sortie vide, code 0.
        let vide = banc
            .lancer_v(a(&[
                "historique",
                "--depuis",
                &iso(210),
                "--jusqu-a",
                &iso(220),
            ]))
            .await;
        assert_eq!(vide.code, CodeSortie::Succes, "{}", vide.err);
        assert!(vide.out.is_empty(), "sortie : {}", vide.out);
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_historique_auteur_et_chemin() {
        let banc = Banc::demarrer(&["r1", "r2"]).await;
        let sync_r1 = banc.ajouter("r1").await;
        banc.ajouter("r2").await;
        banc.regler(100);
        let t1 = appliquer_r1(&banc, "v1", &["--auteur", "alice"]).await;
        banc.regler(200);
        let t2 = appliquer_r1(&banc, "v2", &["--auteur", "bob"]).await;
        banc.regler(300);
        let t3 = banc
            .lancer_v(a(&[
                "transaction",
                "appliquer",
                "--equipement",
                "r1",
                "--delete",
                DESC_ETH0,
                "--auteur",
                "carol",
            ]))
            .await;
        for t in [&t1, &t2, &t3] {
            assert_eq!(t.code, CodeSortie::Succes, "{}", t.err);
        }
        let (n1, n2, n3) = (
            version_appliquee(&t1.out),
            version_appliquee(&t2.out),
            version_appliquee(&t3.out),
        );
        // Seuls les commits de `bob`.
        let bob = banc.lancer(&["historique", "--auteur", "bob"]).await;
        assert_eq!(bob.code, CodeSortie::Succes, "{}", bob.err);
        assert_eq!(numeros(&bob.out), vec![n2], "sortie : {}", bob.out);
        assert!(bob.out.contains("  bob  "), "sortie : {}", bob.out);
        // Une ligne par changement du chemin, du plus récent au plus ancien.
        let s = banc
            .lancer(&["historique", "--equipement", "r1", "--chemin", DESC_ETH0])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        let attendu = format!(
            "commit {n3}  suppression  carol  {}\ncommit {n2}  modification  bob  {}\ncommit {n1}  modification  alice  {}\ncommit {sync_r1}  création  testeur  {}\n",
            iso(300),
            iso(200),
            iso(100),
            iso(0)
        );
        assert_eq!(s.out, attendu);
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_historique_masque_les_marqueurs() {
        let banc = Banc::pret().await;
        let avant = banc.dernier();
        banc.regler(100);
        let t = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &[],
            ))
            .await;
        assert_eq!(t.code, CodeSortie::Succes, "{}", t.err);
        let version = version_appliquee(&t.out);
        // Marqueurs : les commits de la transaction qui ne sont pas le commit final.
        let marqueurs: Vec<u64> = banc
            .journal()
            .iter()
            .filter(|c| c.numero.0 > avant && c.numero.0 != version)
            .map(|c| c.numero.0)
            .collect();
        assert!(
            marqueurs.len() >= 2,
            "un marqueur de début par équipement : {marqueurs:?}"
        );
        let masque = banc
            .lancer_v(a(&["historique", "--depuis", &iso(50)]))
            .await;
        assert_eq!(masque.code, CodeSortie::Succes, "{}", masque.err);
        let n = numeros(&masque.out);
        assert!(n.contains(&version), "commit final absent : {}", masque.out);
        assert!(
            marqueurs.iter().all(|m| !n.contains(m)),
            "marqueurs visibles : {}",
            masque.out
        );
        // Visibles avec `--marqueurs`.
        let visibles = banc
            .lancer_v(a(&["historique", "--depuis", &iso(50), "--marqueurs"]))
            .await;
        let n = numeros(&visibles.out);
        assert!(n.contains(&version));
        assert!(
            marqueurs.iter().all(|m| n.contains(m)),
            "marqueurs absents : {}",
            visibles.out
        );
        // Visibles aussi avec `--equipement` (règle de J1).
        let pour_r1 = banc
            .lancer_v(a(&[
                "historique",
                "--equipement",
                "r1",
                "--depuis",
                &iso(50),
            ]))
            .await;
        let n = numeros(&pour_r1.out);
        for c in banc
            .journal()
            .iter()
            .filter(|c| marqueurs.contains(&c.numero.0))
        {
            if c.equipements.contains(&id("r1")) {
                assert!(
                    n.contains(&c.numero.0),
                    "marqueur de r1 absent : {}",
                    pour_r1.out
                );
            }
        }
        // Le texte de la ligne de commit final n'est pas un marqueur de J1.
        assert!(!est_commit_marqueur(
            &banc
                .journal()
                .first()
                .map(|c| c.message.clone())
                .unwrap_or_default()
        ));
    }

    // ------------------------------------------------------------------ tests : show-config

    // exigence: NSO-CLI-AFFICHAGE-05
    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_show_config_a_un_instant() {
        let banc = Banc::pret().await;
        let x0 = banc.lancer(&["equipement", "r1", "show-config"]).await;
        assert!(x0.out.contains("ancienne-r1"), "copie : {}", x0.out);
        banc.regler(100);
        assert_eq!(
            appliquer_r1(&banc, "v1", &[]).await.code,
            CodeSortie::Succes
        );
        let x1 = banc.lancer(&["equipement", "r1", "show-config"]).await;
        assert!(x1.out.contains("v1") && x1.out != x0.out);
        banc.regler(200);
        assert_eq!(
            appliquer_r1(&banc, "v2", &[]).await.code,
            CodeSortie::Succes
        );
        let connexions = banc.connexions();
        // Entre la première et la deuxième transaction : la version `v1`, contenu exact.
        let s = banc
            .lancer_v(a(&["equipement", "r1", "show-config", "--a", &iso(150)]))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert_eq!(s.out, x1.out);
        // Avant la première : la config de départ.
        let t = banc
            .lancer_v(a(&["equipement", "r1", "show-config", "--a", &iso(50)]))
            .await;
        assert_eq!(t.out, x0.out);
        // Après la dernière : la version courante.
        let u = banc
            .lancer_v(a(&["equipement", "r1", "show-config", "--a", &iso(250)]))
            .await;
        assert!(u.out.contains("v2"), "sortie : {}", u.out);
        // Avant l'ajout de l'équipement : erreur claire, code 9.
        let avant_ajout = banc
            .lancer(&[
                "equipement",
                "r1",
                "show-config",
                "--a",
                "2023-01-01T00:00:00Z",
            ])
            .await;
        assert_eq!(
            avant_ajout.code,
            CodeSortie::EquipementInconnu,
            "{}",
            avant_ajout.out
        );
        assert!(
            avant_ajout
                .err
                .contains("aucune configuration à l'instant 2023-01-01T00:00:00Z"),
            "erreur : {}",
            avant_ajout.err
        );
        assert!(avant_ajout.out.is_empty());
        assert_eq!(banc.connexions(), connexions, "aucune connexion");
    }

    // exigence: NSO-CLI-AFFICHAGE-05
    #[tokio::test]
    async fn j2_show_config_version() {
        let banc = Banc::demarrer(&["r1", "r2"]).await;
        let v0 = banc.ajouter("r1").await;
        banc.ajouter("r2").await;
        let x0 = banc.lancer(&["equipement", "r1", "show-config"]).await;
        banc.regler(100);
        let t = appliquer_r1(&banc, "v1", &[]).await;
        assert_eq!(t.code, CodeSortie::Succes, "{}", t.err);
        let v1 = version_appliquee(&t.out);
        let x1 = banc.lancer(&["equipement", "r1", "show-config"]).await;
        let connexions = banc.connexions();
        let a0 = banc
            .lancer(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &v0.to_string(),
            ])
            .await;
        assert_eq!(a0.code, CodeSortie::Succes, "{}", a0.err);
        assert_eq!(a0.out, x0.out);
        let a1 = banc
            .lancer(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &v1.to_string(),
            ])
            .await;
        assert_eq!(a1.out, x1.out);
        // Sous-arbre et version.
        let sous = banc
            .lancer(&[
                "equipement",
                "r1",
                "show-config",
                ETH1,
                "--version",
                &v1.to_string(),
            ])
            .await;
        assert_eq!(sous.code, CodeSortie::Succes, "{}", sous.err);
        assert!(
            sous.out.contains("eth1") && !sous.out.contains("v1"),
            "sortie : {}",
            sous.out
        );
        // Version inconnue : Usage, le message cite la version.
        let inconnue = banc
            .lancer(&["equipement", "r1", "show-config", "--version", "999999"])
            .await;
        assert_eq!(inconnue.code, CodeSortie::Usage, "{}", inconnue.out);
        assert!(inconnue.err.contains("999999"), "erreur : {}", inconnue.err);
        assert!(inconnue.out.is_empty());
        assert_eq!(banc.connexions(), connexions, "aucune connexion");
    }

    // ------------------------------------------------------------------ tests : retour

    // exigence: NSO-TXN-ROLLBACK-05
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_retour_plan_n_applique_rien() {
        let (banc, v1, _) = banc_retour(true).await;
        let (avant, connexions) = (banc.dernier(), banc.connexions());
        let (r1, r2, r3) = (banc.running("r1"), banc.running("r2"), banc.running("r3"));
        let s = banc
            .lancer_v(a(&["retour", &v1.to_string(), "--plan"]))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "sortie : {} {}", s.out, s.err);
        // Le plan de transaction, comme `transaction plan`, puis les équipements ignorés.
        assert_eq!(s.out.lines().next(), Some("transaction : 2 équipement(s)"));
        assert!(
            s.out.contains("--- r1\n") && s.out.contains("--- r2\n"),
            "sortie : {}",
            s.out
        );
        for nom in ["r1", "r2"] {
            assert!(
                s.out.contains(&format!("- {DESC_ETH0} = x1-{nom}")),
                "ancienne valeur : {}",
                s.out
            );
            assert!(
                s.out.contains(&format!("+ {DESC_ETH0} = ancienne-{nom}")),
                "valeur visée : {}",
                s.out
            );
        }
        assert!(!s.out.contains("--- r3"), "r3 n'a pas de plan : {}", s.out);
        let ligne = format!("r3 : ignoré (pas de configuration à la version {v1})");
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        // Rien n'a bougé.
        assert_eq!(
            banc.connexions(),
            connexions,
            "retour --plan ne se connecte pas"
        );
        assert_eq!(banc.dernier(), avant, "aucun commit");
        assert!(!s.out.contains("appliquée"));
        assert_eq!(
            (banc.running("r1"), banc.running("r2"), banc.running("r3")),
            (r1, r2, r3)
        );
    }

    // exigence: NSO-CLI-CONFIG-09
    #[tokio::test]
    async fn j2_retour_applique_nouvelle_version() {
        let (banc, v1, version_tx) = banc_retour(true).await;
        let avant = banc.dernier();
        let s = banc.lancer_v(a(&["retour", &v1.to_string()])).await;
        assert_eq!(s.code, CodeSortie::Succes, "sortie : {} {}", s.out, s.err);
        let ident = id_de_sortie(&s.out);
        let version = version_appliquee(&s.out);
        assert!(version > avant, "une nouvelle version était attendue");
        let ligne =
            format!("transaction {ident} : appliquée (version {version} ; 2 équipement(s))");
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        let ignore = format!("r3 : ignoré (pas de configuration à la version {v1})");
        assert!(
            s.out.lines().any(|l| l == ignore),
            "ligne attendue « {ignore} » : {}",
            s.out
        );
        // Message par défaut ; configs des équipements = celles de la version visée.
        let dernier = banc.journal().first().cloned().expect("un commit");
        assert_eq!(dernier.numero.0, version);
        assert_eq!(
            dernier.message.lines().next(),
            Some(format!("retour vers la version {v1}").as_str())
        );
        assert!(
            banc.running("r1").contains("ancienne-r1") && !banc.running("r1").contains("x1-r1")
        );
        assert!(
            banc.running("r2").contains("ancienne-r2") && !banc.running("r2").contains("x1-r2")
        );
        // L'historique garde toutes les versions antérieures. Historique complet : `v1` est le
        // commit d'ajout de r2, qui ne touche pas r1 (`--equipement r1` ne le montre pas, WP107 § 4.11).
        let histo = banc.lancer(&["historique"]).await;
        let n = numeros(&histo.out);
        assert!(
            n.contains(&version) && n.contains(&version_tx) && n.contains(&v1),
            "historique : {}",
            histo.out
        );
        let ancienne = banc
            .lancer(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &version_tx.to_string(),
            ])
            .await;
        assert!(
            ancienne.out.contains("x1-r1"),
            "version antérieure : {}",
            ancienne.out
        );
        // Message donné : il remplace celui par défaut.
        let (banc2, w1, _) = banc_retour(false).await;
        let m = banc2
            .lancer_v(a(&[
                "retour",
                &w1.to_string(),
                "--message",
                "retour manuel",
            ]))
            .await;
        assert_eq!(m.code, CodeSortie::Succes, "{}", m.err);
        assert_eq!(
            banc2
                .journal()
                .first()
                .and_then(|c| c.message.lines().next().map(str::to_owned)),
            Some("retour manuel".to_owned())
        );
    }

    // exigence: NSO-CLI-CONFIG-11
    #[tokio::test]
    async fn j2_retour_partiel_equipements() {
        let (banc, v1, _) = banc_retour(false).await;
        let r2_avant = banc.running("r2");
        let s = banc
            .lancer_v(a(&["retour", &v1.to_string(), "--equipement", "r1"]))
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "sortie : {} {}", s.out, s.err);
        let version = version_appliquee(&s.out);
        let ident = id_de_sortie(&s.out);
        let ligne =
            format!("transaction {ident} : appliquée (version {version} ; 1 équipement(s))");
        assert!(
            s.out.lines().any(|l| l == ligne),
            "ligne attendue « {ligne} » : {}",
            s.out
        );
        // Seul `r1` revient ; `r2` garde sa config.
        assert!(banc.running("r1").contains("ancienne-r1"));
        assert_eq!(banc.running("r2"), r2_avant);
        assert!(banc.running("r2").contains("x1-r2"));
        let dernier = banc.journal().first().cloned().expect("un commit");
        assert_eq!(dernier.equipements, vec![id("r1")]);
    }

    // exigence: NSO-CLI-CONFIG-11
    #[tokio::test]
    async fn j2_retour_equipement_ignore_liste() {
        let (banc, v1, _) = banc_retour(true).await;
        let schema = banc.moteur.schema_charge().expect("modèles chargés");
        let copie_r3 = banc
            .moteur
            .magasin
            .lire_config(&id("r3"), &schema)
            .expect("lecture")
            .map(|c| c.version);
        assert!(copie_r3.is_some(), "r3 est synchronisé");
        let r3_avant = banc.running("r3");
        let s = banc.lancer_v(a(&["retour", &v1.to_string()])).await;
        assert_eq!(s.code, CodeSortie::Succes, "sortie : {} {}", s.out, s.err);
        let ignore = format!("r3 : ignoré (pas de configuration à la version {v1})");
        assert!(
            s.out.lines().any(|l| l == ignore),
            "ligne attendue « {ignore} » : {}",
            s.out
        );
        // Sa config n'est touchée ni sur l'équipement, ni dans la copie.
        assert_eq!(banc.running("r3"), r3_avant);
        assert!(banc.running("r3").contains("ancienne-r3"));
        let copie_apres = banc
            .moteur
            .magasin
            .lire_config(&id("r3"), &schema)
            .expect("lecture")
            .map(|c| c.version);
        assert_eq!(copie_apres, copie_r3);
        // Viser explicitement l'équipement ignoré : erreur d'utilisation.
        let avant = banc.dernier();
        let e = banc
            .lancer_v(a(&["retour", &v1.to_string(), "--equipement", "r3"]))
            .await;
        assert_eq!(e.code, CodeSortie::Usage, "sortie : {} {}", e.out, e.err);
        assert!(e.err.contains("r3"), "erreur : {}", e.err);
        assert_eq!(banc.dernier(), avant, "aucun commit");
    }

    // exigence: NSO-CLI-CONFIG-09
    #[tokio::test]
    async fn j2_retour_version_inconnue() {
        let banc = Banc::pret().await;
        let (avant, connexions) = (banc.dernier(), banc.connexions());
        let s = banc.lancer(&["retour", "999999"]).await;
        assert_eq!(s.code, CodeSortie::Usage, "sortie : {} {}", s.out, s.err);
        assert!(
            s.err.contains("999999"),
            "le message ne cite pas la version : {}",
            s.err
        );
        assert!(s.out.is_empty());
        assert_eq!(banc.dernier(), avant, "aucun commit");
        assert_eq!(banc.connexions(), connexions, "aucune connexion");
    }

    // ------------------------------------------------------------------ tests : transversaux

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_sortie_stable() {
        let (banc, v1, _) = banc_retour(false).await;
        // Une attente en cours pour que `etat` ait quelque chose à dire.
        let p = appliquer_r1(&banc, "attente-r1", &["--confirme", "90"]).await;
        assert_eq!(p.code, CodeSortie::Succes, "{}", p.err);
        let commandes: Vec<Vec<String>> = vec![
            cmd(
                &["transaction", "plan"],
                blocs(&[("r2", "z-r2"), ("r1", "z-r1")]),
                &[],
            ),
            a(&["transaction", "etat"]),
            a(&["historique", "--depuis", &iso(0)]),
            a(&["historique", "--equipement", "r1", "--chemin", DESC_ETH0]),
            a(&["equipement", "r1", "show-config", "--a", &iso(150)]),
            a(&["retour", &v1.to_string(), "--plan"]),
        ];
        for c in commandes {
            let un = banc.lancer_v(c.clone()).await;
            let deux = banc.lancer_v(c.clone()).await;
            assert_eq!(un.code, CodeSortie::Succes, "{c:?} : {}", un.err);
            assert!(!un.out.is_empty(), "sortie vide pour {c:?}");
            assert_eq!(un.out, deux.out, "sortie instable pour {c:?}");
            assert_eq!(un.err, deux.err, "erreurs instables pour {c:?}");
            assert_eq!(un.code, deux.code);
        }
    }

    /// Corps exécuté dans le processus enfant : toutes les commandes avec des identifiants
    /// reconnaissables ; aucune valeur d'identifiant ne doit apparaître.
    async fn corps_enfant_secrets() {
        let utilisateur =
            std::env::var("NOS_J2_SECRET_U").expect("variable de l'utilisateur de test");
        let mot_de_passe =
            std::env::var("NOS_J2_SECRET_P").expect("variable du mot de passe de test");
        let banc = Banc::demarrer(&["r1", "r2"]).await;
        banc.ajouter("r1").await;
        banc.ajouter("r2").await;
        let v1 = banc.dernier();
        let mut trace = String::new();
        let mut noter = |s: &Sortie| {
            trace.push_str(&s.out);
            trace.push_str(&s.err);
        };
        let modifs = [("r1", "s1-r1"), ("r2", "s1-r2")];
        let plan = banc
            .lancer_v(cmd(&["transaction", "plan"], blocs(&modifs), &[]))
            .await;
        noter(&plan);
        let appliquee = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&modifs),
                &["--message", "s"],
            ))
            .await;
        noter(&appliquee);
        banc.regler(100);
        let attente = appliquer_r1(&banc, "s2-r1", &["--confirme", "90"]).await;
        noter(&attente);
        let ident = id_de_sortie(&attente.out);
        let etat = banc.lancer(&["transaction", "etat"]).await;
        noter(&etat);
        let confirmee = banc.lancer(&["transaction", "confirmer", &ident]).await;
        noter(&confirmee);
        let attente2 = banc
            .lancer_v(cmd(
                &["transaction", "appliquer"],
                blocs(&[("r2", "s2-r2")]),
                &["--confirme", "60"],
            ))
            .await;
        noter(&attente2);
        let annulee = banc
            .lancer(&["transaction", "annuler", &id_de_sortie(&attente2.out)])
            .await;
        noter(&annulee);
        let reprise = banc.lancer(&["transaction", "reprendre"]).await;
        noter(&reprise);
        for sortie in [
            &plan, &appliquee, &attente, &etat, &confirmee, &attente2, &annulee, &reprise,
        ] {
            assert_eq!(
                sortie.code,
                CodeSortie::Succes,
                "une commande a échoué : {}",
                sortie.err
            );
        }
        let lectures: Vec<Vec<String>> = vec![
            a(&[
                "equipement",
                "r1",
                "modifier",
                "--profil",
                NOM_PROFIL,
                "--auteur",
                "x",
            ]),
            a(&["equipement", "r1", "show-config", "--a", &iso(150)]),
            a(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &v1.to_string(),
            ]),
            a(&["historique", "--depuis", &iso(0), "--marqueurs"]),
            a(&["historique", "--equipement", "r1", "--chemin", DESC_ETH0]),
            a(&["retour", &v1.to_string(), "--plan"]),
            a(&["retour", &v1.to_string()]),
            a(&["equipements"]),
        ];
        for c in lectures {
            let s = banc.lancer_v(c.clone()).await;
            assert_eq!(s.code, CodeSortie::Succes, "{c:?} : {}", s.err);
            noter(&s);
        }
        // Chemins d'erreur : connexion impossible (r1 pointe sur le port 1), version inconnue, usage.
        let port = banc
            .lancer(&["equipement", "r1", "modifier", "--port", "1"])
            .await;
        assert_eq!(port.code, CodeSortie::Succes, "{}", port.err);
        noter(&port);
        let erreurs: Vec<Vec<String>> = vec![
            a(&["equipement", "r1", "sync-from"]),
            cmd(&["transaction", "appliquer"], blocs(&[("r1", "e-r1")]), &[]),
            a(&["retour", "999999"]),
            a(&["transaction", "confirmer", "00000000deadbeef"]),
            a(&["transaction", "appliquer", "--equipement", "r2"]),
        ];
        for c in erreurs {
            let s = banc.lancer_v(c.clone()).await;
            assert_ne!(
                s.code,
                CodeSortie::Succes,
                "{c:?} devait échouer : {}",
                s.out
            );
            noter(&s);
        }
        assert!(!trace.is_empty());
        assert!(
            !contient_un_secret(&trace, &[utilisateur.as_str(), mot_de_passe.as_str()]),
            "une valeur d'identifiant apparaît dans une sortie ou une erreur"
        );
    }

    // exigence: BRIEF-SEC-5
    // exigence: BRIEF-SEC-2
    #[tokio::test]
    async fn j2_aucun_secret_dans_les_sorties() {
        if std::env::var(VAR_ENFANT).is_ok() {
            corps_enfant_secrets().await;
            return;
        }
        let (_cle, utilisateur, mot_de_passe) = secrets_de_test();
        let env = [
            ("NOS_J2_SECRET_U", utilisateur.as_str()),
            ("NOS_J2_SECRET_P", mot_de_passe.as_str()),
        ];
        let sortie = lancer_enfant("j2_aucun_secret_dans_les_sorties", "secrets", &env, &[]);
        let texte = texte_enfant(&sortie);
        assert!(
            sortie.status.success(),
            "le processus enfant a échoué : {texte}"
        );
        assert!(texte.contains("1 passed"), "le test enfant n'a pas tourné");
        assert!(
            !contient_un_secret(&texte, &[utilisateur.as_str(), mot_de_passe.as_str()]),
            "un secret apparaît dans la sortie de l'enfant"
        );
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_non_regression_commandes_j1() {
        let banc = Banc::pret().await;
        let modification = set(DESC_ETH0, "nouvelle-r1");
        let commandes: Vec<Vec<String>> = vec![
            a(&["equipements"]),
            a(&["equipement", "r1", "sync-from"]),
            a(&["equipement", "r1", "show-config"]),
            a(&["equipement", "r1", "plan", "--set", &modification]),
            a(&["historique"]),
            a(&["historique", "--equipement", "r1", "--limite", "2"]),
        ];
        for c in commandes {
            let (mut out_j1, mut err_j1) = (Vec::new(), Vec::new());
            let code_j1 = executer(&c, &banc.moteur, &mut out_j1, &mut err_j1).await;
            let j2 = banc.lancer_v(c.clone()).await;
            assert_eq!(j2.code, code_j1, "code de {c:?}");
            assert_eq!(j2.out.as_bytes(), out_j1.as_slice(), "sortie de {c:?}");
            assert_eq!(j2.err.as_bytes(), err_j1.as_slice(), "erreurs de {c:?}");
            assert_eq!(j2.code, CodeSortie::Succes, "{c:?} : {}", j2.err);
        }
        // Une commande inconnue : erreur d'utilisation.
        let inconnue = banc.lancer(&["bidule"]).await;
        assert_eq!(inconnue.code, CodeSortie::Usage);
        assert!(inconnue.err.contains("bidule"), "erreur : {}", inconnue.err);
        assert!(inconnue.out.is_empty());
    }
}
