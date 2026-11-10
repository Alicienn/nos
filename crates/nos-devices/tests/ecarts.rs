//! Tests d'acceptation verrouillés (WP122T) : détection des écarts entre la copie gardée et
//! l'équipement (`check-sync`, `compare-config`), sans faux écart dû aux valeurs par défaut ni à
//! l'ordre des listes `ordered-by system`.
//!
//! Écrits contre le contrat `nos-devices` (WP105) et le simulateur `nos-testkit`, joint par SSH.
//! Le module YANG de test est écrit ici (chaîne) et servi par `get-schema`. Les changements « hors
//! de l'outil » se font directement sur le simulateur (`remplacer_config`) : le simulateur ne
//! connaît pas `with-defaults`, donc le test décide de ce que l'équipement renvoie.
//!
//! Identifiants : l'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`). Le simulateur
//! accepte donc, comme utilisateur et mot de passe, les **valeurs** de deux variables
//! d'environnement déjà présentes (et non secrètes) ; la fiche de l'équipement ne porte que leurs
//! noms. Aucun secret n'est écrit dans ce fichier.
//!
//! Choix de lecture (rien de non promis n'est figé) : les tests de listes ne comptent pas les
//! changements `Deplace` (une inversion peut en donner un ou deux) ; ils exigent « au moins un » et
//! aucun autre genre.

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_connect::netconf_client::{Connecteur, ConnecteurNetconf, SessionEquipement};
    use nos_connect::profil::ProfilEquipement;
    use nos_connect::schemas::CacheSchemas;
    use nos_data::diff::GenreChangement;
    use nos_devices::ecarts::{EtatSynchro, RapportEcarts, verifier_ecarts};
    use nos_devices::erreurs::ErreurEquipement;
    use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
    use nos_devices::synchro::{charger_modeles, synchroniser_depuis};
    use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur,
        Simulateur,
    };
    use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml};
    use nos_yang::contexte::ContexteYang;

    const NS: &str = "urn:nosopensource:test:ecarts";
    const ID: &str = "ecart-r1";
    const MODULE: &str = "ecarts-test";
    /// Préfixe des chemins affichés : le module n'est écrit qu'au premier pas.
    const RACINE: &str = "/ecarts-test:ecarts";

    const YANG: &str = r#"module ecarts-test {
  yang-version 1.1;
  namespace "urn:nosopensource:test:ecarts";
  prefix ec;
  revision 2024-01-01;

  container ecarts {
    leaf description { type string; }
    leaf mtu { type uint16; default 1500; }
    container options {
      presence "options actives";
      leaf niveau { type uint8; }
    }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf debit { type uint32; }
    }
    list etape {
      key "id";
      ordered-by user;
      leaf id { type string; }
      leaf action { type string; }
    }
  }

  container hors-profil {
    leaf note { type string; }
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

    fn interface(nom: &str, debit: &str) -> NoeudXml {
        NoeudXml::element(Some(NS), "interface")
            .avec_enfant(feuille("nom", nom))
            .avec_enfant(feuille("debit", debit))
    }

    fn etape(id: &str, action: &str) -> NoeudXml {
        NoeudXml::element(Some(NS), "etape")
            .avec_enfant(feuille("id", id))
            .avec_enfant(feuille("action", action))
    }

    fn conteneur(nom: &str, enfants: Vec<NoeudXml>) -> NoeudXml {
        let mut n = NoeudXml::element(Some(NS), nom);
        for e in enfants {
            n = n.avec_enfant(e);
        }
        n
    }

    /// `<data>` avec la racine `ecarts` (les enfants donnés) et la racine hors profil `hors-profil`.
    fn donnees(ecarts: Vec<NoeudXml>, note: &str) -> NoeudXml {
        NoeudXml::element(Some(NS_NETCONF_BASE), "data")
            .avec_enfant(conteneur("ecarts", ecarts))
            .avec_enfant(conteneur("hors-profil", vec![feuille("note", note)]))
    }

    /// Config de base : une description, deux interfaces, deux étapes ordonnées par l'utilisateur.
    fn base_enfants() -> Vec<NoeudXml> {
        vec![
            feuille("description", "initiale"),
            interface("e1", "100"),
            interface("e2", "200"),
            etape("a", "ouvrir"),
            etape("b", "fermer"),
        ]
    }

    fn base() -> NoeudXml {
        donnees(base_enfants(), "n0")
    }

    // ------------------------------------------------------------------ aides : banc

    struct Dossier(PathBuf);

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Deux variables d'environnement présentes, non vides et distinctes : (nom, valeur) chacune.
    fn deux_variables() -> ((String, String), (String, String)) {
        let candidates = ["USER", "LOGNAME", "USERNAME", "HOME", "PATH", "PWD"];
        let mut trouvees: Vec<(String, String)> = Vec::new();
        for nom in candidates {
            if let Ok(v) = std::env::var(nom)
                && !v.is_empty()
            {
                trouvees.push((nom.to_owned(), v));
            }
            if trouvees.len() == 2 {
                break;
            }
        }
        assert!(
            trouvees.len() == 2,
            "il faut deux variables d'environnement parmi {candidates:?} pour authentifier le simulateur"
        );
        let b = trouvees.remove(1);
        let a = trouvees.remove(0);
        (a, b)
    }

    fn yaml_profil(nom: &str, mode: &str) -> String {
        format!(
            r#"nom: {nom}
marque: exemple
modele: simulateur
famille: test
niveau_support: simulateur
reconnaissance:
  - "urn:ietf:params:netconf:base:1.1"
modules:
  source: get-schema
  depart: ["{MODULE}"]
datastore_cible: running
filtres_lecture:
  - '<ecarts xmlns="{NS}"/>'
delais:
  connexion_s: 5
  reponse_s: 10
mode_defauts: {mode}
"#
        )
    }

    struct Banc {
        sim: Option<PoigneeSimulateur>,
        eq: Equipement,
        id: IdEquipement,
        connecteur: ConnecteurNetconf,
        magasin: Magasin,
        schema: Arc<ContexteYang>,
        /// Version du commit de la synchronisation (None si le banc n'a pas synchronisé).
        version_synchro: Option<NumeroCommit>,
        _cache: Dossier,
    }

    impl Banc {
        /// Démarre un simulateur avec `initiale`, déclare l'équipement, charge les modèles, puis
        /// synchronise si `synchroniser`. `mode` : valeur de `mode_defauts` du profil.
        async fn demarrer(mode: &str, initiale: NoeudXml, synchroniser: bool) -> Banc {
            let ((nom_u, val_u), (nom_p, val_p)) = deux_variables();
            let mut config = ConfigSimulateur::nouvelle(
                "sim-wp122t",
                AuthentificationSim::MotDePasse {
                    utilisateur: val_u,
                    mot_de_passe: val_p,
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
            config.config_initiale = Some(Arc::new(initiale));
            let sim = Simulateur::demarrer(config).await.expect("simulateur");

            let nom_profil = format!("ecarts-{mode}");
            let profil =
                ProfilEquipement::depuis_yaml(&yaml_profil(&nom_profil, mode)).expect("profil");
            let eq = Equipement::nouveau(
                ID,
                "127.0.0.1",
                &nom_profil,
                SourceIdentifiants::Environnement {
                    utilisateur: nom_u,
                    mot_de_passe: nom_p,
                },
                &sim.empreinte_cle_hote(),
            )
            .expect("équipement")
            .avec_port(sim.adresse().port());
            let id = eq.id.clone();

            let magasin = Magasin::en_memoire().expect("magasin");
            Inventaire::sur(&magasin)
                .ajouter(
                    eq.clone(),
                    std::slice::from_ref(&nom_profil),
                    "testeur",
                    Horodatage(1_700_000_000_000),
                )
                .expect("ajout à l'inventaire");

            let connecteur = ConnecteurNetconf::pour_profil(profil.clone());
            let dossier =
                Dossier(std::env::temp_dir().join(format!("wp122t-cache-{}", aleatoire())));
            let mut cache = CacheSchemas::nouveau(dossier.0.clone()).expect("cache");
            let cible = Inventaire::cible_ssh(&eq).expect("cible SSH");
            let mut session = connecteur.ouvrir(&cible, None).await.expect("session");
            let schema = charger_modeles(&id, &mut session, &profil, &mut cache)
                .await
                .expect("modèles");
            session.fermer().await.expect("fermeture");

            let mut banc = Banc {
                sim: Some(sim),
                eq,
                id,
                connecteur,
                magasin,
                schema,
                version_synchro: None,
                _cache: dossier,
            };
            if synchroniser {
                let rapport = synchroniser_depuis(
                    &banc.connecteur,
                    &banc.eq,
                    None,
                    &banc.schema,
                    &banc.magasin,
                    "testeur",
                    Horodatage(1_700_000_000_001),
                )
                .await
                .expect("synchronisation");
                banc.version_synchro = rapport.version;
            }
            banc
        }

        fn sim(&self) -> &PoigneeSimulateur {
            self.sim.as_ref().expect("simulateur en marche")
        }

        /// Change la config de l'équipement « hors de l'outil ».
        fn changer_equipement(&self, nouvelle: NoeudXml) {
            self.sim().remplacer_config(Datastore::Running, nouvelle);
        }

        async fn verifier(&self) -> Result<RapportEcarts, Box<ErreurEquipement>> {
            verifier_ecarts(
                &self.connecteur,
                &self.eq,
                None,
                &self.schema,
                &self.magasin,
            )
            .await
            .map_err(Box::new)
        }

        async fn arreter_simulateur(&mut self) {
            if let Some(sim) = self.sim.take() {
                sim.arreter().await;
            }
        }
    }

    fn chemins(rapport: &RapportEcarts) -> Vec<String> {
        rapport
            .changements_tries()
            .iter()
            .map(|c| c.chemin.to_string())
            .collect()
    }

    // ------------------------------------------------------------------ tests

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn ecart_aucun_en_phase() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
        assert!(rapport.en_phase());
        assert!(rapport.difference.est_vide());
        assert!(rapport.changements_tries().is_empty());
        assert!(rapport.texte().is_empty());
        assert!(banc.version_synchro.is_some());
        assert_eq!(rapport.version_reference, banc.version_synchro);
    }

    // exigence: NSO-DEVICE-COMPARE-01
    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn ecart_feuille_modifiee() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let mut enfants = base_enfants();
        enfants[0] = feuille("description", "changee");
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);
        assert!(!rapport.en_phase());
        let changements = rapport.changements_tries();
        assert_eq!(changements.len(), 1);
        assert_eq!(
            changements[0].chemin.to_string(),
            format!("{RACINE}/description")
        );
        match &changements[0].genre {
            GenreChangement::ValeurModifiee { avant, apres } => {
                assert_eq!(avant.canonique(), "initiale");
                assert_eq!(apres.canonique(), "changee");
            }
            _ => panic!("une valeur modifiée était attendue"),
        }
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn ecart_noeud_ajoute_sur_equipement() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let mut enfants = base_enfants();
        enfants.push(conteneur("options", vec![feuille("niveau", "3")]));
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);
        let changements = rapport.changements_tries();
        assert_eq!(changements.len(), 1);
        assert_eq!(
            changements[0].chemin.to_string(),
            format!("{RACINE}/options")
        );
        assert!(matches!(changements[0].genre, GenreChangement::Cree { .. }));
        // `+` : présent sur l'équipement seulement.
        assert!(rapport.texte().lines().all(|l| l.starts_with("+ ")));
        assert!(!rapport.texte().is_empty());
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn ecart_noeud_retire_sur_equipement() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let mut enfants = base_enfants();
        enfants.remove(0); // la feuille `description`
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);
        let changements = rapport.changements_tries();
        assert_eq!(changements.len(), 1);
        assert_eq!(
            changements[0].chemin.to_string(),
            format!("{RACINE}/description")
        );
        assert!(matches!(
            changements[0].genre,
            GenreChangement::Supprime { .. }
        ));
        // `-` : présent dans la copie seulement.
        assert!(rapport.texte().lines().all(|l| l.starts_with("- ")));
        assert!(!rapport.texte().is_empty());
    }

    // exigence: NSO-DEVICE-COMPARE-01
    #[tokio::test]
    async fn ecart_entree_de_liste() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let mut enfants = base_enfants();
        enfants.remove(1); // interface e1
        enfants.push(interface("e3", "300"));
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);
        let resume = rapport.difference.resume();
        assert_eq!(resume.crees, 1);
        assert_eq!(resume.supprimes, 1);
        assert_eq!(resume.modifies, 0);
        assert_eq!(resume.deplaces, 0);
        assert_eq!(
            chemins(&rapport),
            vec![
                format!("{RACINE}/interface[nom='e1']"),
                format!("{RACINE}/interface[nom='e3']"),
            ]
        );
    }

    // exigence: NSO-DEVICE-COMPARE-01
    #[tokio::test]
    async fn ecart_plusieurs_differences_triees() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        // Trois changements, écrits dans le désordre : mtu (créé), nouvelle interface, description.
        let mut enfants = base_enfants();
        enfants.insert(0, feuille("mtu", "9000"));
        enfants.push(interface("e9", "900"));
        enfants[1] = feuille("description", "changee");
        banc.changer_equipement(donnees(enfants, "n0"));

        let premier = banc.verifier().await.expect("première vérification");
        let second = banc.verifier().await.expect("seconde vérification");
        assert_eq!(premier.etat, EtatSynchro::Ecart);
        let liste = premier.changements_tries();
        assert_eq!(liste.len(), 3);
        assert!(liste.windows(2).all(|w| w[0].chemin < w[1].chemin));
        assert_eq!(chemins(&premier), chemins(&second));
        assert_eq!(premier.texte(), second.texte());
        let mut attendus = vec![
            format!("{RACINE}/description"),
            format!("{RACINE}/interface[nom='e9']"),
            format!("{RACINE}/mtu"),
        ];
        let mut obtenus = chemins(&premier);
        attendus.sort();
        obtenus.sort();
        assert_eq!(obtenus, attendus);
    }

    // exigence: RFC7950-7.7.7.1-SHOULD-1
    #[tokio::test]
    async fn ecart_ordre_systeme_ignore() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        // Mêmes entrées de la liste `interface` (ordered-by system), dans l'ordre inverse.
        let enfants = vec![
            feuille("description", "initiale"),
            interface("e2", "200"),
            interface("e1", "100"),
            etape("a", "ouvrir"),
            etape("b", "fermer"),
        ];
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
        assert!(rapport.difference.est_vide());
        assert!(rapport.texte().is_empty());
    }

    // exigence: RFC7950-7.8.5-MUST-1
    #[tokio::test]
    async fn ecart_ordre_utilisateur_detecte() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        // Mêmes entrées de la liste `etape` (ordered-by user), inversées.
        let enfants = vec![
            feuille("description", "initiale"),
            interface("e1", "100"),
            interface("e2", "200"),
            etape("b", "fermer"),
            etape("a", "ouvrir"),
        ];
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);
        let resume = rapport.difference.resume();
        assert!(resume.deplaces >= 1);
        assert_eq!(resume.crees, 0);
        assert_eq!(resume.supprimes, 0);
        assert_eq!(resume.modifies, 0);
        assert!(
            rapport
                .changements_tries()
                .iter()
                .all(|c| matches!(c.genre, GenreChangement::Deplace { .. }))
        );
        assert!(rapport.texte().lines().any(|l| l.starts_with("> ")));
    }

    // exigence: NSO-DEVICE-DEFAUTS-02
    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.2.1-MUST-1
    // exigence: RFC6243-3.2-MUST-1
    #[tokio::test]
    async fn ecart_defaut_trim_pas_d_ecart() {
        // La copie contient `mtu` à sa valeur par défaut (1500)...
        let mut enfants = base_enfants();
        enfants.insert(1, feuille("mtu", "1500"));
        let banc = Banc::demarrer("trim", donnees(enfants, "n0"), true).await;
        // ... et l'équipement, en `trim`, ne la renvoie plus.
        banc.changer_equipement(base());

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
        assert!(rapport.difference.est_vide());
        assert!(rapport.texte().is_empty());
    }

    // exigence: NSO-DEVICE-DEFAUTS-02
    // exigence: NSO-DEVICE-DEFAUTS-04
    // exigence: RFC6243-2.1.1-MUST-1
    // exigence: RFC6243-3.1-MUST-1
    #[tokio::test]
    async fn ecart_defaut_report_all_pas_d_ecart() {
        // La copie n'a pas `mtu` ; l'équipement, en `report-all`, la renvoie à sa valeur par défaut.
        let banc = Banc::demarrer("report-all", base(), true).await;
        let mut enfants = base_enfants();
        enfants.insert(1, feuille("mtu", "1500"));
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
        assert!(rapport.difference.est_vide());
        assert!(rapport.texte().is_empty());
    }

    // exigence: RFC6243-2.3-MUST-1
    // exigence: RFC6243-2.3.1-MUST-1
    #[tokio::test]
    async fn ecart_defaut_explicit_ecart() {
        // Mode `explicit` : la présence compte. `mtu` = 1500 est posée dans la copie, absente de
        // l'équipement : c'est un écart.
        let mut enfants = base_enfants();
        enfants.insert(1, feuille("mtu", "1500"));
        let banc = Banc::demarrer("explicit", donnees(enfants, "n0"), true).await;
        banc.changer_equipement(base());

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);
        let changements = rapport.changements_tries();
        assert_eq!(changements.len(), 1);
        assert_eq!(changements[0].chemin.to_string(), format!("{RACINE}/mtu"));
        assert!(matches!(
            changements[0].genre,
            GenreChangement::Supprime { .. }
        ));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn ecart_hors_racines_ignore() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        // Seule la racine `hors-profil` change : elle n'est pas dans les racines du profil.
        banc.changer_equipement(donnees(base_enfants(), "autre-note"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);
        assert!(rapport.difference.est_vide());
        assert!(rapport.texte().is_empty());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn ecart_copie_inchangee() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let avant = banc
            .magasin
            .lire_config(&banc.id, &banc.schema)
            .expect("lecture de la copie")
            .expect("copie présente");
        let commit_avant = banc.magasin.dernier_commit().expect("dernier commit");
        let mut enfants = base_enfants();
        enfants[0] = feuille("description", "changee");
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        assert_eq!(rapport.etat, EtatSynchro::Ecart);

        let apres = banc
            .magasin
            .lire_config(&banc.id, &banc.schema)
            .expect("lecture de la copie")
            .expect("copie présente");
        assert_eq!(apres.version, avant.version);
        assert!(apres.arbre == avant.arbre);
        assert_eq!(
            banc.magasin.dernier_commit().expect("dernier commit"),
            commit_avant
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn ecart_equipement_injoignable() {
        let mut banc = Banc::demarrer("explicit", base(), true).await;
        banc.arreter_simulateur().await;

        let resultat = banc.verifier().await;
        match resultat.map_err(|e| *e) {
            Err(ErreurEquipement::Connexion { equipement, .. }) => {
                assert_eq!(equipement.as_str(), ID);
            }
            Err(_) => panic!("une erreur de connexion était attendue"),
            Ok(_) => panic!("un équipement injoignable ne doit jamais être « en phase »"),
        }
    }

    // exigence: NSO-DEVICE-CHECKSYNC-04
    #[tokio::test]
    async fn ecart_jamais_synchronise() {
        let banc = Banc::demarrer("explicit", base(), false).await;
        banc.sim().vider_journal();
        let commit_avant = banc.magasin.dernier_commit().expect("dernier commit");

        let rapport = banc.verifier().await.expect("l'état est rendu en Ok");
        assert_eq!(rapport.etat, EtatSynchro::JamaisSynchronise);
        assert!(!rapport.en_phase());
        // Jamais un « écart » complet : la différence est vide.
        assert!(rapport.difference.est_vide());
        assert!(rapport.texte().is_empty());
        assert!(rapport.version_reference.is_none());
        // Aucune connexion à l'équipement, aucun commit.
        assert!(banc.sim().journal().is_empty());
        assert_eq!(
            banc.magasin.dernier_commit().expect("dernier commit"),
            commit_avant
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-06
    #[tokio::test]
    async fn ecart_equipement_inconnu() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        banc.sim().vider_journal();
        let mut inconnu = banc.eq.clone();
        inconnu.id = IdEquipement::nouveau("ecart-inconnu").expect("nom valide");

        let resultat = verifier_ecarts(
            &banc.connecteur,
            &inconnu,
            None,
            &banc.schema,
            &banc.magasin,
        )
        .await;
        match resultat {
            Err(ErreurEquipement::EquipementInconnu { id }) => {
                assert_eq!(id.as_str(), "ecart-inconnu");
            }
            Err(_) => panic!("EquipementInconnu était attendue"),
            Ok(_) => panic!("un équipement hors inventaire ne peut pas avoir de rapport"),
        }
        assert!(banc.sim().journal().is_empty());
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn ecart_resultat_lisible() {
        let banc = Banc::demarrer("explicit", base(), true).await;
        let mut enfants = base_enfants();
        enfants[0] = feuille("description", "changee");
        banc.changer_equipement(donnees(enfants, "n0"));

        let rapport = banc.verifier().await.expect("vérification");
        // `-` : valeur de la copie ; `+` : valeur de l'équipement, comme `compare-config`.
        assert_eq!(
            rapport.texte(),
            format!("- {RACINE}/description = initiale\n+ {RACINE}/description = changee\n")
        );
    }
}
