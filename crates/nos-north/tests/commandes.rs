//! Tests d'acceptation verrouillés (WP125T) : interface en ligne de commande simple de J1.
//!
//! Écrits contre le contrat WP107 (`commandes.rs`, `erreurs.rs`) et le simulateur `nos-testkit`,
//! joint par SSH. Les commandes passent par `executer` (arguments, sortie standard et sortie d'erreur
//! en paramètres), sans lancer de processus, sur un magasin en mémoire. Le `Moteur` des tests est
//! assemblé ici avec les modules `nos-store`, `nos-devices`, `nos-txn` et `nos-connect` (le vrai
//! assemblage est celui de `nos-server`, WP127). Le module YANG de test est écrit dans ce fichier et
//! servi par `get-schema`.
//!
//! Identifiants : l'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`). Le simulateur accepte
//! donc, comme utilisateur et mot de passe, les **valeurs** de deux variables d'environnement déjà
//! présentes ; la fiche de l'équipement ne porte que leurs noms. Aucun secret n'est écrit dans ce
//! fichier.
//!
//! Les tests de la table des codes de sortie (`ErreurTxn` -> code, `ErreurEquipement` -> code) sont
//! verts dès le squelette (`erreurs.rs` est complet) : `rouge.sh` les rejetterait, ils ne sont donc
//! pas dans ce fichier.
//!
//! Choix de lecture (rien de non promis n'est figé) : les textes libres sont comparés par sous-chaînes
//! (sauf le natif du plan, identique aux octets) ; aucun test ne suppose une version `n + 1`.

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::future::Future;
    use std::hash::{BuildHasher, Hasher};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::netconf_client::{
        Connecteur, ConnecteurNetconf, ObservateurEchanges, SessionEquipement,
    };
    use nos_connect::netconf_transport::CibleSsh;
    use nos_connect::profil::ProfilEquipement;
    use nos_connect::schemas::CacheSchemas;
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::diff::Difference;
    use nos_devices::ecarts::{RapportEcarts, verifier_ecarts as verifier_ecarts_equipement};
    use nos_devices::erreurs::ErreurEquipement;
    use nos_devices::inventaire::{Equipement, Inventaire};
    use nos_devices::synchro::{
        RapportSynchro, charger_modeles as charger_modeles_equipement,
        synchroniser_depuis as synchroniser_depuis_equipement,
    };
    use nos_north::commandes::{CodeSortie, Commande, Moteur, aide, analyser_arguments, executer};
    use nos_north::erreurs::ErreurNord;
    use nos_store::erreurs::ErreurStockage;
    use nos_store::historique::{DetailCommit, FiltreJournal, ResumeCommit};
    use nos_store::moteur::{
        ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    };
    use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, ConfigSimulateur, MessageJournal, ModuleYang,
        PoigneeSimulateur, Sens, Simulateur,
    };
    use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, TagErreur};
    use nos_txn::application::OptionsApplication;
    use nos_txn::application::{RapportApplication, appliquer_plan as appliquer_plan_equipement};
    use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan, preparer_plan};
    use nos_txn::suivi::{
        ETENDUE_COMMIT, ETENDUE_ENVOI, IdTransaction, TransactionInachevee,
        cloturer_transactions_inachevees, message_debut, message_echec, transactions_inachevees,
    };
    use nos_yang::contexte::ContexteYang;

    const NS: &str = "urn:example:conf";
    const MODULE: &str = "ex-conf";
    const NOM_PROFIL: &str = "profil-cli-test";
    const DESC_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/description";
    const ETH1: &str = "/ex-conf:conf/interface[nom='eth1']";
    const ETH1_ABSENTE: &str = "/ex-conf:conf/interface[nom='zz']";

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
      leaf mtu { type uint16; }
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

    /// `<data>` : la description de `eth0` est le paramètre ; le reste est fixe.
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

    /// Premier nombre qui suit un mot donné (le dernier mot qui est suivi de chiffres).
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

    // ------------------------------------------------------------------ aides : banc

    struct Dossier(PathBuf);

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// (variable utilisateur, valeur) et (variable mot de passe, valeur) : des variables présentes.
    fn deux_variables() -> ((String, String), (String, String)) {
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

    fn ee(e: ErreurEquipement) -> ErreurNord {
        ErreurNord::Equipement(Box::new(e))
    }

    fn et(e: ErreurTxn) -> ErreurNord {
        ErreurNord::Transaction(Box::new(e))
    }

    fn es(e: ErreurStockage) -> ErreurNord {
        ErreurNord::Stockage(Box::new(e))
    }

    /// Le `Moteur` des tests : les vrais modules, un simulateur en face.
    struct MoteurBanc {
        magasin: Magasin,
        connecteur: ConnecteurCompte,
        profil: ProfilEquipement,
        dossier_cache: PathBuf,
        schema: Mutex<Option<Arc<ContexteYang>>>,
        horloge: AtomicU64,
    }

    impl MoteurBanc {
        fn maintenant(&self) -> Horodatage {
            Horodatage(1_700_000_000_000 + 1_000 * self.horloge.fetch_add(1, Ordering::SeqCst))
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

        fn version_config(&self, id: &IdEquipement) -> Option<NumeroCommit> {
            let schema = self.schema_charge()?;
            self.magasin
                .lire_config(id, &schema)
                .ok()
                .flatten()
                .map(|c| c.version)
        }

        /// Écrit un commit-marqueur de transaction (sans changement de config), comme `nos-txn`.
        fn ecrire_marqueur(&self, id: &IdEquipement, message: String) {
            let schema = self.schema_charge().expect("modèles chargés");
            self.magasin
                .valider_commit(NouveauCommit {
                    auteur: "testeur".to_owned(),
                    message,
                    horodatage: self.maintenant(),
                    changements: vec![ChangementEquipement::Config {
                        equipement: id.clone(),
                        base: self.version_config(id),
                        difference: Difference::vide(schema),
                    }],
                })
                .expect("commit-marqueur");
        }

        fn marquer_debut(&self, id: &IdEquipement, n: u64) {
            let tx = IdTransaction::depuis_valeur(n);
            let empreinte = EmpreintePlan::depuis_octets([n as u8; 32]);
            self.ecrire_marqueur(id, message_debut(tx, id, &empreinte));
        }

        fn marquer_echec(&self, id: &IdEquipement, n: u64, effet: EffetSurEquipement) {
            self.marquer_debut(id, n);
            self.ecrire_marqueur(id, message_echec(IdTransaction::depuis_valeur(n), effet));
        }
    }

    impl Moteur for MoteurBanc {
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

    /// Résultat d'une commande.
    struct Sortie {
        code: CodeSortie,
        out: String,
        err: String,
    }

    struct Banc {
        sim: PoigneeSimulateur,
        moteur: MoteurBanc,
        compteur: Arc<AtomicUsize>,
        id: IdEquipement,
        /// Valeur du mot de passe du simulateur (lue dans l'environnement).
        secret: String,
        variable_utilisateur: String,
        variable_mot_de_passe: String,
        /// Version du commit de la première synchronisation (après `pret`).
        version_synchro: u64,
        _cache: Dossier,
    }

    impl Banc {
        /// Simulateur + moteur ; aucun équipement déclaré.
        async fn demarrer(pannes: Vec<Panne>, reponse_s: u32) -> Banc {
            let ((nom_u, val_u), (nom_p, val_p)) = deux_variables();
            let mut config = ConfigSimulateur::nouvelle(
                "sim-wp125t",
                AuthentificationSim::MotDePasse {
                    utilisateur: val_u,
                    mot_de_passe: val_p.clone(),
                },
            );
            config.modules = vec![ModuleYang {
                nom: MODULE.to_owned(),
                revision: "2024-01-01".to_owned(),
                espace_noms: NS.to_owned(),
                texte: YANG.to_owned(),
            }];
            config.capacites_supplementaires =
                vec![format!("{NS}?module={MODULE}&revision=2024-01-01")];
            config.config_initiale = Some(Arc::new(config_sim("ancienne")));
            config.comportements.pannes = pannes;
            let sim = Simulateur::demarrer(config).await.expect("simulateur");

            let profil = ProfilEquipement::depuis_yaml(&yaml_profil(reponse_s)).expect("profil");
            let dossier =
                Dossier(std::env::temp_dir().join(format!("wp125t-cache-{}", aleatoire())));
            let compteur = Arc::new(AtomicUsize::new(0));
            let moteur = MoteurBanc {
                magasin: Magasin::en_memoire().expect("magasin"),
                connecteur: ConnecteurCompte {
                    interne: ConnecteurNetconf::pour_profil(profil.clone()),
                    compteur: Arc::clone(&compteur),
                },
                profil,
                dossier_cache: dossier.0.clone(),
                schema: Mutex::new(None),
                horloge: AtomicU64::new(0),
            };
            Banc {
                sim,
                moteur,
                compteur,
                id: IdEquipement::nouveau("r1").expect("identifiant"),
                secret: val_p,
                variable_utilisateur: nom_u,
                variable_mot_de_passe: nom_p,
                version_synchro: 0,
                _cache: dossier,
            }
        }

        async fn simple() -> Banc {
            Banc::demarrer(Vec::new(), 10).await
        }

        /// Simulateur, équipement `r1` déclaré par la commande, première synchronisation faite.
        async fn pret_avec(pannes: Vec<Panne>, reponse_s: u32) -> Banc {
            let mut banc = Banc::demarrer(pannes, reponse_s).await;
            let s = banc.ajouter_r1().await;
            assert_eq!(s.code, CodeSortie::Succes, "ajouter : {}", s.err);
            let s = banc.lancer(&["equipement", "r1", "sync-from"]).await;
            assert_eq!(s.code, CodeSortie::Succes, "sync-from : {}", s.err);
            banc.version_synchro = nombre_apres(&s.out, "version ").expect("version de la synchro");
            banc
        }

        async fn pret() -> Banc {
            Banc::pret_avec(Vec::new(), 10).await
        }

        async fn ajouter_r1(&self) -> Sortie {
            let port = self.sim.adresse().port().to_string();
            let empreinte = self.sim.empreinte_cle_hote();
            self.lancer(&[
                "equipement",
                "r1",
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
            .await
        }

        async fn lancer(&self, l: &[&str]) -> Sortie {
            let args = a(l);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = executer(&args, &self.moteur, &mut out, &mut err).await;
            Sortie {
                code,
                out: String::from_utf8_lossy(&out).into_owned(),
                err: String::from_utf8_lossy(&err).into_owned(),
            }
        }

        /// Change la config de l'équipement « hors de l'outil » (running et candidate).
        fn changer_equipement(&self, description_eth0: &str) {
            self.sim
                .remplacer_config(Datastore::Running, config_sim(description_eth0));
            self.sim
                .remplacer_config(Datastore::Candidate, config_sim(description_eth0));
        }

        fn connexions(&self) -> usize {
            self.compteur.load(Ordering::SeqCst)
        }

        /// Messages d'écriture reçus par le simulateur (`lock`, `edit-config`, `commit`).
        fn ecritures_recues(&self) -> Vec<MessageJournal> {
            self.sim
                .journal()
                .into_iter()
                .filter(|m| m.sens == Sens::Recu && !m.xml.contains("<hello"))
                .filter(|m| {
                    ["lock>", "lock/>", "edit-config", "commit"]
                        .iter()
                        .any(|mot| m.xml.contains(mot))
                })
                .collect()
        }

        async fn a_resoudre(&self) -> Vec<TransactionInachevee> {
            self.moteur
                .transactions_a_resoudre(&self.id)
                .await
                .expect("transactions à résoudre")
        }

        fn dernier_commit(&self) -> Option<NumeroCommit> {
            self.moteur
                .magasin
                .dernier_commit()
                .expect("dernier commit")
        }

        /// Plan calculé par l'API de `nos-txn` pour la description de `eth0` donnée.
        async fn plan_reference(&self, description: &str) -> Plan {
            let mut voulue = self
                .moteur
                .lire_config(&self.id, None)
                .await
                .expect("lecture de la copie")
                .expect("copie présente");
            voulue
                .definir_texte(
                    &CheminDonnees::analyser(DESC_ETH0).expect("chemin"),
                    description,
                )
                .expect("valeur");
            self.moteur
                .calculer_plan(&self.id, CibleModification::Voulue(voulue))
                .await
                .expect("plan de référence")
        }
    }

    fn panne_commit_muet() -> Vec<Panne> {
        vec![Panne {
            declencheur: Declencheur::Operation("commit".to_owned()),
            effet: Effet::Muet,
            repetition: Repetition::UneFois,
        }]
    }

    fn panne_edit_config_refuse() -> Vec<Panne> {
        vec![Panne {
            declencheur: Declencheur::Operation("edit-config".to_owned()),
            effet: Effet::ErreurRpc {
                tag: TagErreur::InvalidValue,
                message: "refus du test".to_owned(),
            },
            repetition: Repetition::Toujours,
        }]
    }

    // ------------------------------------------------------------------ tests : usage

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cmd_aide() {
        let banc = Banc::simple().await;
        let s = banc.lancer(&["aide"]).await;
        assert_eq!(s.code, CodeSortie::Succes);
        for mot in [
            "aide",
            "equipements",
            "ajouter",
            "retirer",
            "charger-modeles",
            "sync-from",
            "check-sync",
            "acquitter",
            "compare-config",
            "show-config",
            "plan",
            "appliquer",
            "historique",
            "equipement",
        ] {
            assert!(s.out.contains(mot), "l'aide ne cite pas « {mot} »");
        }
        assert!(s.err.is_empty());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cmd_inconnue() {
        let banc = Banc::simple().await;
        let s = banc.lancer(&["bidule"]).await;
        assert_eq!(s.code, CodeSortie::Usage);
        assert!(s.err.contains("bidule"), "message : {}", s.err);
        assert!(!s.out.contains("bidule"));
        assert_eq!(banc.connexions(), 0);
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn cmd_argument_manquant() {
        let banc = Banc::simple().await;
        let s = banc.lancer(&["equipement"]).await;
        assert_eq!(s.code, CodeSortie::Usage);
        assert!(s.err.contains("<id>"), "message : {}", s.err);
        assert_eq!(banc.connexions(), 0);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn cmd_equipement_ajouter_sans_mot_de_passe_en_clair() {
        let texte_aide = aide();
        assert!(texte_aide.contains("--var-mot-de-passe"));
        for option in ["--mot-de-passe", "--password", "--secret", "--motdepasse"] {
            assert!(
                !texte_aide.contains(option),
                "l'aide présente une option qui prend un secret : {option}"
            );
        }
        let secret = format!("Zq9-{}-secret", aleatoire());
        let res = analyser_arguments(&a(&[
            "equipement",
            "r1",
            "ajouter",
            "--hote",
            "192.0.2.10",
            "--profil",
            NOM_PROFIL,
            "--empreinte-hote",
            "SHA256:abc",
            "--var-utilisateur",
            "NOS_R1_U",
            "--mot-de-passe",
            &secret,
        ]));
        match res {
            Err(e @ ErreurNord::Usage { .. }) => {
                assert!(e.to_string().contains("--mot-de-passe"));
                assert!(!e.to_string().contains(&secret));
                assert!(!format!("{e:?}").contains(&secret));
            }
            Err(autre) => panic!("une erreur d'utilisation était attendue : {autre}"),
            Ok(c) => {
                assert!(
                    !format!("{c:?}").contains(&secret),
                    "la commande accepte l'option et recopie la valeur"
                );
                panic!("l'option --mot-de-passe ne doit pas exister");
            }
        }
        // La commande valide ne porte que des noms de variables, masqués dans `Debug`.
        let ok = analyser_arguments(&a(&[
            "equipement",
            "r1",
            "ajouter",
            "--hote",
            "192.0.2.10",
            "--profil",
            NOM_PROFIL,
            "--empreinte-hote",
            "SHA256:abc",
            "--var-utilisateur",
            "NOS_R1_U",
            "--var-mot-de-passe",
            "NOS_R1_P",
        ]))
        .expect("commande valide");
        assert!(matches!(ok, Commande::Ajouter { .. }));
        assert!(!format!("{ok:?}").contains("NOS_R1_P"));
    }

    // ------------------------------------------------------------------ tests : équipements

    // exigence: NSO-CLI-AFFICHAGE-01
    #[tokio::test]
    async fn cmd_equipement_ajouter_lister() {
        let banc = Banc::simple().await;
        let s = banc.ajouter_r1().await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("r1"));
        let l = banc.lancer(&["equipements"]).await;
        assert_eq!(l.code, CodeSortie::Succes);
        assert!(l.out.contains("r1"));
        assert!(l.out.contains("127.0.0.1"));
        assert!(l.out.contains(&banc.sim.adresse().port().to_string()));
        assert!(l.out.contains(NOM_PROFIL));
        // Le synonyme donne la même liste ; l'ajout en double est une erreur (code 9).
        let l2 = banc.lancer(&["equipement", "lister"]).await;
        assert_eq!(l2.out, l.out);
        let d = banc.ajouter_r1().await;
        assert_eq!(d.code, CodeSortie::EquipementInconnu);
        assert_eq!(banc.connexions(), 0);
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn cmd_synchroniser() {
        let banc = Banc::simple().await;
        assert_eq!(banc.ajouter_r1().await.code, CodeSortie::Succes);
        let s = banc.lancer(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("r1"));
        assert!(s.out.contains("synchronisé"), "sortie : {}", s.out);
        let s2 = banc.lancer(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s2.code, CodeSortie::Succes, "{}", s2.err);
        assert!(s2.out.contains("inchangé"), "sortie : {}", s2.out);
        assert!(!s2.out.contains("synchronisé"));
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn cmd_synchroniser_inconnu() {
        let banc = Banc::simple().await;
        let s = banc.lancer(&["equipement", "r9", "sync-from"]).await;
        assert_eq!(s.code, CodeSortie::EquipementInconnu);
        assert!(s.err.contains("r9"), "message : {}", s.err);
        assert!(s.err.contains("inconnu"), "message : {}", s.err);
        assert!(s.out.is_empty());
        assert_eq!(banc.connexions(), 0);
    }

    // ------------------------------------------------------------------ tests : show-config

    // exigence: NSO-CLI-AFFICHAGE-01
    #[tokio::test]
    async fn cmd_config_montrer() {
        let banc = Banc::pret().await;
        let avant = banc.connexions();
        let s = banc.lancer(&["equipement", "r1", "show-config"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        for valeur in ["initiale", "eth0", "ancienne", "1500", "eth1", "autre"] {
            assert!(s.out.contains(valeur), "« {valeur} » absent : {}", s.out);
        }
        assert_eq!(banc.connexions(), avant, "show-config ne se connecte pas");
    }

    // exigence: NSO-CLI-AFFICHAGE-01
    #[tokio::test]
    async fn cmd_config_montrer_chemin() {
        let banc = Banc::pret().await;
        let s = banc
            .lancer(&["equipement", "r1", "show-config", ETH1])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("eth1"));
        assert!(s.out.contains("autre"));
        for absent in ["eth0", "ancienne", "initiale", "1500"] {
            assert!(
                !s.out.contains(absent),
                "« {absent} » ne doit pas apparaître"
            );
        }
        let inconnu = banc
            .lancer(&["equipement", "r1", "show-config", ETH1_ABSENTE])
            .await;
        assert_eq!(inconnu.code, CodeSortie::Usage);
        assert!(inconnu.out.is_empty());
        assert!(!inconnu.err.is_empty());
    }

    // ------------------------------------------------------------------ tests : plan

    // exigence: NSO-TXN-DRYRUN-02
    // exigence: NSO-TXN-DRYRUN-03
    // exigence: NSO-CLI-CONFIG-03
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn cmd_plan_affiche_natif_et_resume() {
        let banc = Banc::pret().await;
        let reference = banc.plan_reference("nouvelle").await;
        let natif = String::from_utf8(reference.natif().to_vec()).expect("natif en UTF-8");
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("r1"));
        assert!(
            s.out
                .contains(&format!("version de base : {}", reference.version_base)),
            "sortie : {}",
            s.out
        );
        assert_eq!(
            champ(&s.out, "empreinte : "),
            Some(reference.empreinte.to_string())
        );
        assert!(s.out.contains(&natif), "natif absent : {}", s.out);
        for ligne in reference.resume().lines() {
            assert!(s.out.contains(ligne), "ligne du résumé absente : {ligne}");
        }
        assert!(s.out.contains("interface[nom='eth0']/description"));
        // Format xml : seulement les octets du natif.
        let x = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--format",
                "xml",
            ])
            .await;
        assert_eq!(x.code, CodeSortie::Succes, "{}", x.err);
        assert_eq!(x.out.as_bytes(), reference.natif());
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn cmd_plan_vide() {
        let banc = Banc::pret().await;
        // La valeur demandée est celle qui existe déjà : aucun effet.
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "ancienne"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("aucun changement"), "sortie : {}", s.out);
        // `appliquer` d'un plan vide n'envoie rien et n'écrit rien.
        let avant = (banc.dernier_commit(), banc.connexions());
        let ap = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "ancienne"),
            ])
            .await;
        assert_eq!(ap.code, CodeSortie::Succes, "{}", ap.err);
        assert!(ap.out.contains("aucun changement"));
        assert_eq!((banc.dernier_commit(), banc.connexions()), avant);
    }

    // exigence: NSO-TXN-DRYRUN-01
    // exigence: NSO-CLI-CONFIG-03
    #[tokio::test]
    async fn cmd_plan_n_envoie_rien() {
        let banc = Banc::pret().await;
        banc.sim.vider_journal();
        let avant = (banc.connexions(), banc.dernier_commit());
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert_eq!(banc.connexions(), avant.0, "plan ne se connecte pas");
        assert_eq!(banc.dernier_commit(), avant.1, "plan n'écrit rien");
        assert!(
            banc.ecritures_recues().is_empty(),
            "le simulateur a reçu : {:?}",
            banc.ecritures_recues()
        );
        assert!(s.out.contains("nouvelle"));
    }

    // ------------------------------------------------------------------ tests : appliquer

    // exigence: NSO-CLI-MODE-04
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn cmd_appliquer_avec_empreinte() {
        let banc = Banc::pret().await;
        let p = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        let empreinte = champ(&p.out, "empreinte : ").expect("empreinte affichée par plan");
        banc.sim.vider_journal();
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &empreinte,
                "--message",
                "creer-lo1",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("appliqué"), "sortie : {}", s.out);
        assert!(s.out.contains("r1"));
        let version = nombre_apres(&s.out, "version ").expect("numéro de version");
        assert_eq!(banc.dernier_commit(), Some(NumeroCommit(version)));
        assert!(
            !banc.ecritures_recues().is_empty(),
            "l'équipement doit avoir reçu l'écriture"
        );
        let config = format!("{:?}", banc.sim.config(Datastore::Running));
        assert!(
            config.contains("nouvelle"),
            "config du simulateur : {config}"
        );
        let copie = banc.lancer(&["equipement", "r1", "show-config"]).await;
        assert!(copie.out.contains("nouvelle"));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn cmd_appliquer_empreinte_differente() {
        let banc = Banc::pret().await;
        let p = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        let vue = champ(&p.out, "empreinte : ").expect("empreinte affichée par plan");
        // La copie change entre `plan` et `appliquer` : changement sur l'équipement, puis sync-from.
        banc.changer_equipement("modifie hors outil");
        assert_eq!(
            banc.lancer(&["equipement", "r1", "sync-from"]).await.code,
            CodeSortie::Succes
        );
        banc.sim.vider_journal();
        let avant = (banc.connexions(), banc.dernier_commit());
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &vue,
            ])
            .await;
        assert_eq!(s.code, CodeSortie::PlanPerime, "{}", s.err);
        assert_ne!(s.code, CodeSortie::Succes);
        assert!(s.err.contains(&vue), "message : {}", s.err);
        assert_eq!(banc.connexions(), avant.0, "rien n'est envoyé");
        assert_eq!(banc.dernier_commit(), avant.1);
        assert!(banc.ecritures_recues().is_empty());
    }

    // exigence: NSO-CLI-CONFIG-04
    #[tokio::test]
    async fn cmd_appliquer_erreur_equipement() {
        let banc = Banc::pret_avec(panne_edit_config_refuse(), 10).await;
        let avant = banc.moteur.version_config(&banc.id);
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Equipement, "{}", s.err);
        assert!(s.err.contains("r1"), "message : {}", s.err);
        assert!(s.err.contains(ETENDUE_ENVOI), "message : {}", s.err);
        assert!(s.err.contains("invalid-value"), "message : {}", s.err);
        assert!(!s.out.contains("appliqué"));
        assert_eq!(
            banc.moteur.version_config(&banc.id),
            avant,
            "copie inchangée"
        );
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_appliquer_hors_synchro() {
        let banc = Banc::pret().await;
        banc.changer_equipement("modifie hors outil");
        let p = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(p.code, CodeSortie::Succes, "{}", p.err);
        banc.sim.vider_journal();
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::Ecart, "{}", s.err);
        assert!(s.err.contains("r1"), "message : {}", s.err);
        assert!(s.err.contains("interface[nom='eth0']/description"));
        assert!(
            s.err
                .lines()
                .any(|l| l.starts_with("- ") && l.contains("ancienne"))
        );
        assert!(
            s.err
                .lines()
                .any(|l| l.starts_with("+ ") && l.contains("modifie hors outil"))
        );
        assert!(s.err.contains("sync-from"), "message : {}", s.err);
        for m in banc.ecritures_recues() {
            assert!(
                !m.xml.contains("edit-config") && !m.xml.contains("commit"),
                "écriture reçue : {}",
                m.xml
            );
        }
        assert!(!s.out.contains("appliqué"));
    }

    // exigence: NSO-TXN-ATOMIQUE-03
    #[tokio::test]
    async fn cmd_appliquer_incertain() {
        let banc = Banc::pret_avec(panne_commit_muet(), 2).await;
        let avant = banc.moteur.version_config(&banc.id);
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::EffetInconnu, "{}", s.err);
        assert_eq!(s.code.valeur(), 10);
        assert!(s.err.contains("r1"), "message : {}", s.err);
        assert!(s.err.contains(ETENDUE_COMMIT), "message : {}", s.err);
        assert!(s.err.contains("check-sync"), "message : {}", s.err);
        assert_eq!(
            banc.moteur.version_config(&banc.id),
            avant,
            "copie inchangée"
        );
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_appliquer_transaction_inachevee() {
        let banc = Banc::pret_avec(panne_commit_muet(), 2).await;
        let premier = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(premier.code, CodeSortie::EffetInconnu, "{}", premier.err);
        let avant = (banc.connexions(), banc.dernier_commit());
        banc.sim.vider_journal();
        let s = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, CodeSortie::PlanPerime, "{}", s.err);
        assert!(s.err.contains("effet incertain"), "message : {}", s.err);
        assert!(s.err.contains("sync-from"), "message : {}", s.err);
        assert!(s.err.contains("acquitter"), "message : {}", s.err);
        assert_eq!(banc.connexions(), avant.0, "aucune connexion");
        assert_eq!(banc.dernier_commit(), avant.1);
        assert!(banc.ecritures_recues().is_empty());
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_acquitter() {
        let banc = Banc::pret_avec(panne_commit_muet(), 2).await;
        let incertain = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(
            incertain.code,
            CodeSortie::EffetInconnu,
            "{}",
            incertain.err
        );
        let a_resoudre = banc.a_resoudre().await;
        assert_eq!(a_resoudre.len(), 1);
        let id_tx = a_resoudre[0].id.to_string();
        let connexions = banc.connexions();

        // Sans --confirmer : aperçu, code 2, rien n'est clos.
        let apercu = banc.lancer(&["equipement", "r1", "acquitter"]).await;
        assert_eq!(apercu.code, CodeSortie::Usage, "{}", apercu.err);
        assert!(apercu.out.contains(&id_tx), "sortie : {}", apercu.out);
        assert_eq!(banc.a_resoudre().await.len(), 1);
        // --raison seule, sans --confirmer : toujours un aperçu.
        let raison_seule = banc
            .lancer(&[
                "equipement",
                "r1",
                "acquitter",
                "--raison",
                "verifie a la main",
            ])
            .await;
        assert_eq!(raison_seule.code, CodeSortie::Usage);
        assert_eq!(banc.a_resoudre().await.len(), 1);
        // --confirmer sans --raison : erreur d'utilisation, rien n'est clos.
        let sans_raison = banc
            .lancer(&["equipement", "r1", "acquitter", "--confirmer"])
            .await;
        assert_eq!(sans_raison.code, CodeSortie::Usage);
        assert_eq!(banc.a_resoudre().await.len(), 1);

        // Avec --confirmer, --raison et --auteur : la transaction est close.
        let clos = banc
            .lancer(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verifie a la main",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(clos.code, CodeSortie::Succes, "{}", clos.err);
        assert!(banc.a_resoudre().await.is_empty());
        let histo = banc.lancer(&["historique", "--equipement", "r1"]).await;
        assert_eq!(histo.code, CodeSortie::Succes);
        let ligne = histo
            .out
            .lines()
            .find(|l| l.contains("clôture"))
            .expect("la clôture est dans l'historique");
        assert!(ligne.contains("alice"), "ligne : {ligne}");
        assert!(ligne.contains("verifie a la main"), "ligne : {ligne}");

        // Deuxième appel : rien à clore.
        let dernier = banc.dernier_commit();
        let encore = banc
            .lancer(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verifie a la main",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(encore.code, CodeSortie::Succes, "{}", encore.err);
        assert_eq!(banc.dernier_commit(), dernier, "aucun commit de plus");
        assert_eq!(banc.connexions(), connexions, "aucune connexion");

        // `appliquer` n'est plus refusé à cause de la transaction.
        let suite = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_ne!(suite.code, CodeSortie::PlanPerime, "{}", suite.err);
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_sync_from_cloture_transactions() {
        let banc = Banc::pret().await;
        // Cas 1 : transaction à résoudre, puis sync-from avec écart.
        banc.moteur
            .marquer_echec(&banc.id, 0x11, EffetSurEquipement::Incertain);
        assert_eq!(banc.a_resoudre().await.len(), 1);
        banc.changer_equipement("modifie hors outil");
        let s = banc.lancer(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("synchronisé"), "sortie : {}", s.out);
        assert!(banc.a_resoudre().await.is_empty());
        assert_eq!(
            banc.lancer(&["equipement", "r1", "check-sync"]).await.code,
            CodeSortie::Succes
        );

        // Cas 2 : nouvelle transaction à résoudre, sync-from « inchangé ».
        banc.moteur.marquer_debut(&banc.id, 0x22);
        assert_eq!(banc.a_resoudre().await.len(), 1);
        let s2 = banc.lancer(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s2.code, CodeSortie::Succes, "{}", s2.err);
        assert!(s2.out.contains("inchangé"), "sortie : {}", s2.out);
        assert!(banc.a_resoudre().await.is_empty());

        // La raison de la clôture est « sync-from r1 ».
        let histo = banc.lancer(&["historique", "--equipement", "r1"]).await;
        let clotures: Vec<&str> = histo
            .out
            .lines()
            .filter(|l| l.contains("clôture"))
            .collect();
        assert_eq!(clotures.len(), 2, "historique : {}", histo.out);
        for l in clotures {
            assert!(l.contains("sync-from r1"), "ligne : {l}");
        }
        // `appliquer` redevient possible.
        let ap = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(ap.code, CodeSortie::Succes, "{}", ap.err);
    }

    // ------------------------------------------------------------------ tests : écarts

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn cmd_ecarts_en_phase() {
        let banc = Banc::pret().await;
        let s = banc.lancer(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("en phase"), "sortie : {}", s.out);
        assert!(s.err.is_empty(), "sortie d'erreur : {}", s.err);
        let c = banc.lancer(&["equipement", "r1", "compare-config"]).await;
        assert_eq!(c.code, CodeSortie::Succes);
        assert!(c.out.trim().is_empty());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn cmd_ecarts_ecart_detecte() {
        let banc = Banc::pret().await;
        banc.changer_equipement("modifie hors outil");
        let s = banc.lancer(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(s.code, CodeSortie::Ecart, "{}", s.err);
        assert_ne!(s.code, CodeSortie::Succes);
        assert_ne!(s.code, CodeSortie::Equipement);
        assert!(!s.out.contains("en phase"));
        let c = banc.lancer(&["equipement", "r1", "compare-config"]).await;
        assert_eq!(c.code, CodeSortie::Ecart, "{}", c.err);
        assert!(c.out.contains("interface[nom='eth0']/description"));
        assert!(
            c.out
                .lines()
                .any(|l| l.starts_with("- ") && l.contains("ancienne")),
            "ligne « - » (copie) absente : {}",
            c.out
        );
        assert!(
            c.out
                .lines()
                .any(|l| l.starts_with("+ ") && l.contains("modifie hors outil")),
            "ligne « + » (équipement) absente : {}",
            c.out
        );
    }

    // ------------------------------------------------------------------ tests : historique

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn cmd_historique_lister() {
        let banc = Banc::pret().await;
        let ap = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--message",
                "creer-lo1",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(ap.code, CodeSortie::Succes, "{}", ap.err);
        let h = banc.lancer(&["historique"]).await;
        assert_eq!(h.code, CodeSortie::Succes, "{}", h.err);
        let lignes: Vec<&str> = h.out.lines().collect();
        let nums = numeros(&h.out);
        assert_eq!(
            nums.len(),
            lignes.len(),
            "chaque ligne commence par un numéro"
        );
        assert!(
            nums.windows(2).all(|w| w[0] > w[1]),
            "du plus récent au plus ancien : {nums:?}"
        );
        // Les commits-marqueurs sont masqués.
        for l in &lignes {
            assert!(
                !l.contains(" : début (")
                    && !l.contains(" : échec (")
                    && !l.contains(" : clôture ("),
                "marqueur visible : {l}"
            );
        }
        let ligne_appli = lignes
            .iter()
            .find(|l| l.contains("creer-lo1"))
            .expect("ligne de l'application");
        let champs: Vec<&str> = ligne_appli.split("  ").collect();
        assert!(champs.len() >= 5, "ligne : {ligne_appli}");
        assert!(
            champs[1].ends_with('Z') && champs[1].contains('T'),
            "heure : {}",
            champs[1]
        );
        assert_eq!(champs[2], "alice");
        assert!(champs[3].contains("r1"));
        let ligne_synchro = lignes
            .iter()
            .find(|l| l.contains("sync-from r1"))
            .expect("ligne de la synchronisation");
        let n_appli: u64 = champs[0].trim().parse().expect("numéro");
        let n_synchro = numeros(ligne_synchro)[0];
        assert!(
            n_appli > n_synchro + 1,
            "le marqueur de début consomme un numéro : {n_synchro} puis {n_appli}"
        );
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn cmd_historique_montrer_version() {
        let banc = Banc::pret().await;
        let ap = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(ap.code, CodeSortie::Succes, "{}", ap.err);
        let v_appli = nombre_apres(&ap.out, "version ").expect("version appliquée");
        let n = banc.version_synchro.to_string();
        let ancienne = banc.lancer(&["historique", &n, "--equipement", "r1"]).await;
        assert_eq!(ancienne.code, CodeSortie::Succes, "{}", ancienne.err);
        assert!(ancienne.out.contains("initiale"));
        assert!(ancienne.out.contains("ancienne"));
        assert!(
            !ancienne.out.contains("nouvelle"),
            "sortie : {}",
            ancienne.out
        );
        let recente = banc
            .lancer(&["historique", &v_appli.to_string(), "--equipement", "r1"])
            .await;
        assert_eq!(recente.code, CodeSortie::Succes, "{}", recente.err);
        assert!(recente.out.contains("nouvelle"));
        // Numéro inconnu : erreur d'utilisation.
        let inconnu = banc.lancer(&["historique", "99999"]).await;
        assert_eq!(inconnu.code, CodeSortie::Usage);
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn cmd_historique_masque_marqueurs() {
        let banc = Banc::pret().await;
        let ap = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(ap.code, CodeSortie::Succes, "{}", ap.err);
        banc.moteur
            .marquer_echec(&banc.id, 0x33, EffetSurEquipement::Modifie);
        let clos = banc
            .lancer(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verifie",
            ])
            .await;
        assert_eq!(clos.code, CodeSortie::Succes, "{}", clos.err);

        let marqueurs = |texte: &str| -> (bool, bool, bool) {
            (
                texte.contains(" : début ("),
                texte.contains(" : échec ("),
                texte.contains(" : clôture ("),
            )
        };
        let masque = banc.lancer(&["historique"]).await;
        assert_eq!(masque.code, CodeSortie::Succes);
        assert_eq!(
            marqueurs(&masque.out),
            (false, false, false),
            "{}",
            masque.out
        );
        assert!(masque.out.contains("sync-from r1"));
        let avec = banc.lancer(&["historique", "--marqueurs"]).await;
        assert_eq!(marqueurs(&avec.out), (true, true, true), "{}", avec.out);
        let equipement = banc.lancer(&["historique", "--equipement", "r1"]).await;
        assert_eq!(
            marqueurs(&equipement.out),
            (true, true, true),
            "{}",
            equipement.out
        );
    }

    // ------------------------------------------------------------------ tests : transactions à résoudre

    // exigence: NSO-DEVICE-CHECKSYNC-03
    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_check_sync_signale_transaction_a_resoudre() {
        let banc = Banc::pret().await;
        // Plus ancienne d'abord : Ouverte, puis EchecIncertain, puis EchecModifie.
        banc.moteur.marquer_debut(&banc.id, 0xA1);
        banc.moteur
            .marquer_echec(&banc.id, 0xB2, EffetSurEquipement::Incertain);
        banc.moteur
            .marquer_echec(&banc.id, 0xC3, EffetSurEquipement::Modifie);
        let id_a = IdTransaction::depuis_valeur(0xA1).to_string();
        let id_b = IdTransaction::depuis_valeur(0xB2).to_string();
        let id_c = IdTransaction::depuis_valeur(0xC3).to_string();

        let s = banc.lancer(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(s.code, CodeSortie::Ecart, "{}", s.err);
        assert!(s.err.contains(&id_a), "Ouverte non signalée : {}", s.err);
        assert!(
            s.err.contains(&id_c),
            "dernière à effet non signalée : {}",
            s.err
        );
        assert!(
            !s.err.contains(&id_b),
            "seule la dernière à effet est signalée : {}",
            s.err
        );
        assert!(s.err.contains("sync-from"), "remède absent : {}", s.err);
        assert!(
            s.out.contains("en phase"),
            "l'équipement est en phase : {}",
            s.out
        );

        // Après la clôture : plus rien, code 0.
        let sf = banc.lancer(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(sf.code, CodeSortie::Succes, "{}", sf.err);
        let apres = banc.lancer(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(apres.code, CodeSortie::Succes, "{}", apres.err);
        assert!(apres.out.contains("en phase"));
        assert!(apres.err.is_empty(), "sortie d'erreur : {}", apres.err);
    }

    // ------------------------------------------------------------------ tests : parcours et secrets

    // exigence: BRIEF-SIG-1
    // exigence: NSO-CLI-MODE-04
    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn cmd_parcours_complet() {
        let banc = Banc::simple().await;
        // ajouter
        let s = banc.ajouter_r1().await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(banc.lancer(&["equipements"]).await.out.contains("r1"));
        // synchroniser
        let s = banc.lancer(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s.code, CodeSortie::Succes, "{}", s.err);
        assert!(s.out.contains("synchronisé"));
        // plan
        let p = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(p.code, CodeSortie::Succes, "{}", p.err);
        let empreinte = champ(&p.out, "empreinte : ").expect("empreinte");
        // appliquer
        let ap = banc
            .lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &empreinte,
                "--message",
                "parcours",
            ])
            .await;
        assert_eq!(ap.code, CodeSortie::Succes, "{}", ap.err);
        assert!(ap.out.contains("appliqué"));
        // écarts : en phase
        let ph = banc.lancer(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(ph.code, CodeSortie::Succes, "{}", ph.err);
        assert!(ph.out.contains("en phase"));
        // changement hors outil, puis écart
        banc.changer_equipement("modifie hors outil");
        let ec = banc.lancer(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(ec.code, CodeSortie::Ecart, "{}", ec.err);
        let cmp = banc.lancer(&["equipement", "r1", "compare-config"]).await;
        assert_eq!(cmp.code, CodeSortie::Ecart);
        assert!(cmp.out.contains("modifie hors outil"));
        // historique
        let h = banc.lancer(&["historique"]).await;
        assert_eq!(h.code, CodeSortie::Succes);
        assert!(h.out.contains("parcours"));
        assert!(h.out.contains("sync-from r1"));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn cmd_sortie_sans_secret() {
        let banc = Banc::simple().await;
        assert!(
            banc.secret.len() >= 4,
            "le mot de passe de test est trop court"
        );
        let mut tout = String::new();
        let mut noter = |s: Sortie| {
            tout.push_str(&s.out);
            tout.push_str(&s.err);
            s.code
        };
        noter(banc.lancer(&["aide"]).await);
        noter(banc.lancer(&["bidule"]).await);
        assert_eq!(noter(banc.ajouter_r1().await), CodeSortie::Succes);
        noter(banc.ajouter_r1().await);
        noter(banc.lancer(&["equipements"]).await);
        noter(banc.lancer(&["equipement", "r9", "sync-from"]).await);
        noter(banc.lancer(&["equipement", "r1", "sync-from"]).await);
        noter(banc.lancer(&["equipement", "r1", "sync-from"]).await);
        noter(banc.lancer(&["equipement", "r1", "show-config"]).await);
        let plan = banc
            .lancer(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        let empreinte = champ(&plan.out, "empreinte : ").unwrap_or_default();
        noter(plan);
        noter(
            banc.lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &empreinte,
            ])
            .await,
        );
        noter(
            banc.lancer(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "autre"),
                "--empreinte",
                &empreinte,
            ])
            .await,
        );
        noter(banc.lancer(&["equipement", "r1", "check-sync"]).await);
        banc.changer_equipement("modifie hors outil");
        noter(banc.lancer(&["equipement", "r1", "check-sync"]).await);
        noter(banc.lancer(&["equipement", "r1", "compare-config"]).await);
        noter(banc.lancer(&["equipement", "r1", "acquitter"]).await);
        noter(banc.lancer(&["historique"]).await);
        noter(
            banc.lancer(&["historique", "--equipement", "r1", "--marqueurs"])
                .await,
        );
        assert!(!tout.is_empty());
        assert!(
            !tout.contains(&banc.secret),
            "le mot de passe apparaît dans les sorties"
        );
    }
}
