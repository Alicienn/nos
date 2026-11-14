//! Tests d'acceptation verrouillés (WP417T) : API JSON-RPC compatible NSO de `nos-north` (J4).
//!
//! Écrits contre le contrat WP402 (`jsonrpc.rs`, `tls.rs`, proposition § 5) et la documentation
//! publique de l'API JSON-RPC (pages `jsonrpc-overview(7)`, `jsonrpc_session(7)`, `jsonrpc_tx(7)`,
//! `jsonrpc_data(7)`, `jsonrpc_tx-changes-commit(7)`, `jsonrpc_schema(7)`, `jsonrpc_general(7)`). Les
//! messages d'exemple et le modèle YANG `ex` sont écrits par le projet.
//!
//! # Banc
//!
//! Appels directs à `jsonrpc::traiter` avec un `ContextePortes` de test :
//!
//! - `FauxCoeur` implémente `Coeur` **en mémoire**. Il garde un arbre `running` (modèle `ex`),
//!   calcule de vrais plans (`preparer_plan` applique les modifications puis valide avec
//!   `nos_data::validation::valider`, donc un `must` violé donne un vrai rapport de validation),
//!   applique ou « montre » (`sans_effet`) un plan, tient les verrous par datastore, un commit
//!   confirmé avec retour arrière automatique (évalué à chaque appel), l'historique (auteur et
//!   message) et un journal de ce qui a été « envoyé à l'équipement simulé » (un plan appliqué dont
//!   `etapes` n'est pas vide). Il n'utilise **aucune** fonction de `codec_json` (WP410).
//! - `AuthTest` est un authentificateur en mémoire (mots de passe générés pendant le test) : le vrai
//!   (WP425) vient après ce paquet.
//! - Le cookie `Secure` (S-01) est vérifié sur l'en-tête `Set-Cookie` rendu par `traiter` : le
//!   serveur HTTPS de WP427 n'existe pas encore (voir le rapport).
//!
//! # Choix d'interprétation (détaillés dans `agentwork/reports/wp417t.md`)
//!
//! - les noms de paramètres que la doc ne donne pas (`comment`, `label`, `confirm_commit {}`) suivent
//!   l'usage de l'API ; les résultats que le contrat ne fixe pas (`get_schema`, `show_config`, sortie
//!   de `dry-run`, résultat de `run_action`) ne sont testés que par leur contenu, pas leur forme ;
//! - `no-networking` : le contrat n'a aucun champ pour ce drapeau (`OptionsCommitNord`) ; le test
//!   exige que le plan appliqué n'ait aucune étape (rien n'est envoyé) tout en changeant `running`.

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Write;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use nos_data::arbre::{ArbreDonnees, IdDatastore};
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_json::{ArbreOperation, NoeudOperation, SensOperation};
    use nos_data::defauts::ModeDefauts;
    use nos_data::diff::diff;
    use nos_data::fusion::{Edition, OperationParDefaut, appliquer_edition};
    use nos_data::valeur::Valeur;
    use nos_data::validation::{OptionsValidationComplete, valider_complet};
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::jsonrpc::{
        EtatJsonRpc, MethodeRpc, ReponseHttp, RequeteHttp, analyser_requetes, traiter,
    };
    use nos_north::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ConfirmeNord, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, EtapePlan, Plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::prelude::{Just, ProptestConfig, Strategy, any, prop, prop_assert, proptest};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    // ------------------------------------------------------------------ modèle YANG de test

    const MODELE_EX: &str = r#"
module ex {
  yang-version 1.1;
  namespace "urn:nos:test:ex-jsonrpc";
  prefix ex;
  container top {
    leaf name { type string; }
    leaf floor { type uint16; }
    leaf limit {
      type uint16 { range "1..65535"; }
      must ". >= ../floor" { error-message "limit sous floor"; }
    }
    leaf-list tag { type string; ordered-by user; }
    list item {
      key id;
      ordered-by user;
      leaf id { type string; }
      leaf mtu { type uint16 { range "68..9216"; } }
      action ping {
        input { leaf count { type uint8; } }
        output { leaf reply { type string; } }
      }
    }
    container opt { presence "option"; leaf x { type string; } }
  }
}
"#;

    fn schema_ex() -> Arc<ContexteYang> {
        let constructeur = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODELE_EX, FormatSource::Yang)
            .expect("le module ex se lit");
        Arc::new(constructeur.compiler().expect("le module ex se compile"))
    }

    fn chemin(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin de test valide")
    }

    /// Config de départ de `running` : `name`, `floor` et cinq entrées dans un ordre qui n'est pas
    /// l'ordre alphabétique (b, a, e, c, d).
    fn arbre_initial(schema: &Arc<ContexteYang>) -> ArbreDonnees {
        let mut a = ArbreDonnees::nouveau(schema.clone());
        a.definir_texte(&chemin("/ex:top/name"), "alpha")
            .expect("name");
        a.definir_texte(&chemin("/ex:top/floor"), "10")
            .expect("floor");
        for (id, mtu) in [
            ("b", Some("9000")),
            ("a", Some("1500")),
            ("e", Some("600")),
            ("c", Some("1000")),
            ("d", None),
        ] {
            let entree = format!("/ex:top/item[id='{id}']");
            a.creer(&chemin(&entree)).expect("entrée");
            if let Some(m) = mtu {
                a.definir_texte(&chemin(&format!("{entree}/mtu")), m)
                    .expect("mtu");
            }
        }
        a
    }

    fn texte_de(arbre: &ArbreDonnees, chemin_texte: &str) -> Option<String> {
        arbre
            .obtenir(&chemin(chemin_texte))?
            .valeur()
            .map(Valeur::canonique)
    }

    fn valeurs_de_liste_de_feuilles(arbre: &ArbreDonnees, nom: &str) -> Vec<String> {
        match arbre.obtenir(&chemin("/ex:top")) {
            Some(top) => top
                .enfants()
                .iter()
                .filter(|e| e.nom() == nom)
                .filter_map(|e| e.valeur().map(Valeur::canonique))
                .collect(),
            None => Vec::new(),
        }
    }

    fn empreinte_arbre(arbre: &ArbreDonnees) -> EmpreintePlan {
        let mut texte = String::new();
        for (c, v) in arbre.parcourir() {
            texte.push_str(&format!("{c}={:?};", v.valeur().map(Valeur::canonique)));
        }
        let condense = Sha256::digest(texte.as_bytes());
        let mut octets = [0u8; 32];
        octets.copy_from_slice(&condense);
        EmpreintePlan::depuis_octets(octets)
    }

    // ------------------------------------------------------------------ faux cœur en mémoire

    struct Confirmation {
        avant: ArbreDonnees,
        echeance: Instant,
        persist: Option<String>,
        utilisateur: String,
        session: Option<u32>,
    }

    struct EtatFaux {
        running: ArbreDonnees,
        version: u64,
        verrous: HashMap<Datastore, VerrouNord>,
        confirmation: Option<Confirmation>,
        historique: Vec<ResumeCommit>,
        /// Plans appliqués avec au moins une étape : « envoyés à l'équipement simulé ».
        envois: Vec<EmpreintePlan>,
        /// Tous les plans appliqués pour de bon (pas `sans_effet`).
        appliques: Vec<EmpreintePlan>,
        options_recues: Vec<OptionsCommitNord>,
        fins_de_session: Vec<u32>,
        operations: Vec<ArbreOperation>,
        appels: Vec<&'static str>,
    }

    impl EtatFaux {
        /// Retour arrière automatique d'un commit confirmé dont le délai est passé.
        fn expirer(&mut self) {
            let echu = self
                .confirmation
                .as_ref()
                .is_some_and(|c| c.echeance <= Instant::now());
            if echu {
                self.revenir_en_arriere("rollback automatique");
            }
        }

        fn revenir_en_arriere(&mut self, message: &str) {
            if let Some(c) = self.confirmation.take() {
                self.running = c.avant;
                self.version += 1;
                self.historique.push(ResumeCommit {
                    numero: NumeroCommit(self.version),
                    auteur: c.utilisateur,
                    horodatage: Horodatage(self.version),
                    message: message.to_owned(),
                    equipements: Vec::new(),
                });
            }
        }
    }

    struct FauxCoeur {
        schema: Arc<ContexteYang>,
        etat: Mutex<EtatFaux>,
    }

    fn erreur_protocole(
        etiquette: EtiquetteErreur,
        message: &str,
        info: Vec<(String, String)>,
    ) -> ErreurNord {
        ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette,
            chemin: None,
            message: message.to_owned(),
            app_tag: None,
            info,
        }
    }

    impl FauxCoeur {
        fn nouveau() -> FauxCoeur {
            let schema = schema_ex();
            let running = arbre_initial(&schema);
            FauxCoeur {
                schema,
                etat: Mutex::new(EtatFaux {
                    running,
                    version: 1,
                    verrous: HashMap::new(),
                    confirmation: None,
                    historique: Vec::new(),
                    envois: Vec::new(),
                    appliques: Vec::new(),
                    options_recues: Vec::new(),
                    fins_de_session: Vec::new(),
                    operations: Vec::new(),
                    appels: Vec::new(),
                }),
            }
        }

        fn etat(&self) -> MutexGuard<'_, EtatFaux> {
            self.etat.lock().expect("verrou du faux cœur")
        }

        /// Texte de la feuille de `running` (après un éventuel retour arrière automatique).
        fn texte_running(&self, chemin_texte: &str) -> Option<String> {
            let mut e = self.etat();
            e.expirer();
            texte_de(&e.running, chemin_texte)
        }

        /// Un commit confirmé lancé par une autre porte (NETCONF).
        fn forcer_confirmation(&self, utilisateur: &str, session: u32) {
            let mut e = self.etat();
            let avant = e.running.clone();
            e.confirmation = Some(Confirmation {
                avant,
                echeance: Instant::now() + Duration::from_secs(600),
                persist: None,
                utilisateur: utilisateur.to_owned(),
                session: Some(session),
            });
        }

        fn construire_plan(
            &self,
            base: &ArbreDonnees,
            voulue: ArbreDonnees,
            version: u64,
        ) -> Result<PlanNord, ErreurNord> {
            let difference = diff(base, &voulue).map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            let vide = *base == voulue;
            let empreinte = empreinte_arbre(&voulue);
            let etapes = if vide {
                Vec::new()
            } else {
                vec![EtapePlan::Editer(IdDatastore::Running)]
            };
            let equipement =
                IdEquipement::nouveau("sim-r1").map_err(|e| ErreurNord::Stockage(Box::new(e)))?;
            let texte = format!("DRY-RUN {empreinte}");
            let plan = Plan {
                id: IdTransaction::nouveau(),
                equipement: equipement.clone(),
                version_base: NumeroCommit(version),
                cible: IdDatastore::Running,
                difference,
                voulue,
                edition_envoyee: Edition {
                    schema: self.schema.clone(),
                    racines: Vec::new(),
                },
                charge: texte.into_bytes(),
                etapes,
                empreinte,
                operation_defaut: OperationParDefaut::Fusion,
                empreinte_schema: self.schema.empreinte(),
                mode_defauts: ModeDefauts::Explicite,
            };
            Ok(PlanNord {
                plan,
                empreinte,
                equipements: if vide { Vec::new() } else { vec![equipement] },
                vide,
            })
        }
    }

    impl Coeur for FauxCoeur {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            self.schema.clone()
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            Box::pin(std::future::ready(Ok(self.schema.clone())))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
            cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let mut e = self.etat();
            e.expirer();
            e.appels.push("lire_config");
            let resultat = match cible {
                CibleNord::Equipement { .. } => None,
                CibleNord::Serveur(c) if c.est_racine() => Some(e.running.clone()),
                CibleNord::Serveur(c) => e
                    .running
                    .obtenir(c)
                    .map(|_| e.running.extraire(std::slice::from_ref(c))),
            };
            Box::pin(std::future::ready(Ok(resultat)))
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            _cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn preparer_plan(
            &self,
            _identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            let mut e = self.etat();
            e.expirer();
            e.appels.push("preparer_plan");
            let base = e.running.clone();
            let version = e.version;
            drop(e);
            let mut voulue = base.clone();
            for m in modifications {
                match m.cible {
                    CibleModification::Voulue(b) => voulue = b,
                    CibleModification::Edition(ed) => {
                        if let Err(err) =
                            appliquer_edition(&mut voulue, &ed, OperationParDefaut::Fusion)
                        {
                            return Box::pin(std::future::ready(Err(ErreurNord::Donnees(
                                Box::new(err),
                            ))));
                        }
                    }
                }
            }
            let resultat = valider_complet(&voulue, &OptionsValidationComplete::default())
                .map_err(|r| ErreurNord::Transaction(Box::new(ErreurTxn::ValidationRefusee(r))))
                .and_then(|()| self.construire_plan(&base, voulue, version));
            Box::pin(std::future::ready(resultat))
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            let e = self.etat();
            let base = e.running.clone();
            let version = e.version;
            drop(e);
            Box::pin(std::future::ready(self.construire_plan(
                &base,
                base.clone(),
                version,
            )))
        }

        fn appliquer_plan(
            &self,
            identite: &Identite,
            plan: &PlanNord,
            options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            let mut e = self.etat();
            e.expirer();
            e.appels.push("appliquer_plan");
            e.options_recues.push(options.clone());
            let id = plan.plan.id;
            if options.sans_effet {
                let texte = format!("DRY-RUN {}", plan.empreinte);
                return Box::pin(std::future::ready(Ok(ResultatCommitNord {
                    transaction: id,
                    version: None,
                    plan_texte: Some(texte),
                })));
            }
            let avant = e.running.clone();
            e.running = plan.plan.voulue.clone();
            e.version += 1;
            let numero = e.version;
            let mut message = options.message.clone();
            if let Some(c) = &options.commentaire {
                message.push_str(&format!(" comment: {c}"));
            }
            if let Some(l) = &options.etiquette {
                message.push_str(&format!(" label: {l}"));
            }
            message.push_str(&format!(" [transaction {id}]"));
            e.historique.push(ResumeCommit {
                numero: NumeroCommit(numero),
                auteur: identite.nom.clone(),
                horodatage: Horodatage(numero),
                message,
                equipements: plan.equipements.clone(),
            });
            e.appliques.push(plan.empreinte);
            if !plan.plan.etapes.is_empty() {
                e.envois.push(plan.empreinte);
            }
            if let Some(ConfirmeNord { delai, persist }) = options.confirme.clone() {
                e.confirmation = Some(Confirmation {
                    avant,
                    echeance: Instant::now() + delai,
                    persist,
                    utilisateur: identite.nom.clone(),
                    session: identite.session,
                });
            }
            Box::pin(std::future::ready(Ok(ResultatCommitNord {
                transaction: id,
                version: Some(NumeroCommit(numero)),
                plan_texte: None,
            })))
        }

        fn modifier_candidate(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn valider(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            self.etat().appels.push("valider");
            Box::pin(std::future::ready(Ok(())))
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn poser_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.appels.push("poser_verrou");
            let Some(session) = identite.session else {
                return Box::pin(std::future::ready(Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "session exigée",
                    Vec::new(),
                ))));
            };
            if let Some(v) = e.verrous.get(&datastore)
                && v.session != session
            {
                let info = vec![("session-id".to_owned(), v.session.to_string())];
                return Box::pin(std::future::ready(Err(erreur_protocole(
                    EtiquetteErreur::LockDenied,
                    "verrou tenu par une autre session",
                    info,
                ))));
            }
            e.verrous.insert(
                datastore,
                VerrouNord {
                    datastore,
                    session,
                    utilisateur: identite.nom.clone(),
                },
            );
            Box::pin(std::future::ready(Ok(())))
        }

        fn liberer_verrou(&self, identite: &Identite, datastore: Datastore) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.appels.push("liberer_verrou");
            let tenu_par_moi = e
                .verrous
                .get(&datastore)
                .is_some_and(|v| Some(v.session) == identite.session);
            let resultat = if tenu_par_moi {
                e.verrous.remove(&datastore);
                Ok(())
            } else {
                Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "verrou non tenu par cette session",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(resultat))
        }

        fn session_terminee(&self, session: u32) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.appels.push("session_terminee");
            e.fins_de_session.push(session);
            e.verrous.retain(|_, v| v.session != session);
            let a_annuler = e
                .confirmation
                .as_ref()
                .is_some_and(|c| c.session == Some(session) && c.persist.is_none());
            if a_annuler {
                e.revenir_en_arriere("rollback : session terminée");
            }
            Box::pin(std::future::ready(Ok(())))
        }

        fn tenant_verrou(&self, datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            let e = self.etat();
            Box::pin(std::future::ready(Ok(e.verrous.get(&datastore).cloned())))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            let mut e = self.etat();
            e.expirer();
            let etat = e.confirmation.as_ref().map(|c| EtatConfirmationNord {
                persist: c.persist.clone(),
                secondes_restantes: c
                    .echeance
                    .saturating_duration_since(Instant::now())
                    .as_secs(),
                utilisateur: c.utilisateur.clone(),
            });
            Box::pin(std::future::ready(Ok(etat)))
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.expirer();
            e.appels.push("confirmer");
            let resultat = if e.confirmation.take().is_some() {
                Ok(())
            } else {
                Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "aucun commit confirmé",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(resultat))
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            let mut e = self.etat();
            e.expirer();
            e.appels.push("annuler_confirmation");
            let resultat = if e.confirmation.is_some() {
                e.revenir_en_arriere("rollback : abort_commit");
                Ok(())
            } else {
                Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "aucun commit confirmé",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(resultat))
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            let resultat = self
                .schema
                .noeud("/ex:top/item/ping/output/reply")
                .map(|n| ArbreOperation {
                    schema: self.schema.clone(),
                    operation: entree.operation.clone(),
                    sens: SensOperation::Sortie,
                    noeuds: vec![NoeudOperation::Feuille {
                        noeud: n.id(),
                        valeur: Valeur::Chaine("pong".to_owned()),
                    }],
                })
                .map(Some)
                .map_err(|e| ErreurNord::Modeles(Box::new(e)));
            let mut e = self.etat();
            e.appels.push("executer_operation");
            e.operations.push(entree);
            Box::pin(std::future::ready(resultat))
        }

        fn source_module(&self, nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            let resultat = if nom == "ex" {
                Ok(MODELE_EX.to_owned())
            } else {
                Err(erreur_protocole(
                    EtiquetteErreur::InvalidValue,
                    "module inconnu",
                    Vec::new(),
                ))
            };
            Box::pin(std::future::ready(resultat))
        }

        fn historique(
            &self,
            _identite: &Identite,
            limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            let e = self.etat();
            let liste = e.historique.iter().rev().take(limite).cloned().collect();
            Box::pin(std::future::ready(Ok(liste)))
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

    // ------------------------------------------------------------------ authentificateur de test

    struct AuthTest {
        comptes: HashMap<String, String>,
    }

    impl Authentificateur for AuthTest {
        fn verifier_mot_de_passe(
            &self,
            nom: &str,
            mot_de_passe: &str,
            adresse: IpAddr,
            porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            match self.comptes.get(nom) {
                Some(attendu) if attendu == mot_de_passe => {
                    Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
                }
                _ => Err(ErreurNord::Authentification {
                    raison: "refusé".to_owned(),
                }),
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
                raison: "clés non gérées par le banc".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "certificats non gérés par le banc".to_owned(),
            })
        }
    }

    fn mot_de_passe_unique(prefixe: &str) -> String {
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!(
            "{prefixe}-{nanos:x}-{:x}",
            COMPTEUR.fetch_add(1, Ordering::Relaxed)
        )
    }

    // ------------------------------------------------------------------ banc

    struct Banc {
        ctx: ContextePortes,
        coeur: Arc<FauxCoeur>,
        etat: EtatJsonRpc,
        mdp: HashMap<String, String>,
    }

    const ADRESSE: [u8; 4] = [192, 0, 2, 7];

    impl Banc {
        fn nouveau() -> Banc {
            Banc::avec_limites(LimitesPortes::default())
        }

        fn avec_limites(limites: LimitesPortes) -> Banc {
            let coeur = Arc::new(FauxCoeur::nouveau());
            let mut mdp = HashMap::new();
            for nom in ["alice", "bob", "carol"] {
                mdp.insert(nom.to_owned(), mot_de_passe_unique("pw"));
            }
            let auth: Arc<dyn Authentificateur> = Arc::new(AuthTest {
                comptes: mdp.clone(),
            });
            let dynamique: Arc<dyn Coeur> = coeur.clone();
            Banc {
                ctx: ContextePortes::nouveau(dynamique, auth, limites),
                coeur,
                etat: EtatJsonRpc::nouveau(),
                mdp,
            }
        }

        fn requete(
            &self,
            methode: &str,
            chemin: &str,
            en_tetes: Vec<(String, String)>,
            corps: Vec<u8>,
        ) -> RequeteHttp {
            RequeteHttp {
                methode: methode.to_owned(),
                chemin: chemin.to_owned(),
                en_tetes,
                corps,
                adresse: IpAddr::from(ADRESSE),
            }
        }

        fn en_tetes(cookie: Option<&str>) -> Vec<(String, String)> {
            let mut v = vec![("Content-Type".to_owned(), "application/json".to_owned())];
            if let Some(c) = cookie {
                v.push(("Cookie".to_owned(), format!("sessionid={c}")));
            }
            v
        }

        async fn envoyer(&self, requete: &RequeteHttp) -> ReponseHttp {
            traiter(&self.ctx, &self.etat, requete).await
        }

        /// Un `POST /jsonrpc` avec ce corps JSON ; rend la réponse HTTP et son corps analysé.
        async fn post_json(
            &self,
            cookie: Option<&str>,
            en_plus: Vec<(String, String)>,
            corps: &Value,
        ) -> (ReponseHttp, Value) {
            let mut en_tetes = Banc::en_tetes(cookie);
            en_tetes.extend(en_plus);
            let r = self.requete("POST", "/jsonrpc", en_tetes, corps.to_string().into_bytes());
            let reponse = self.envoyer(&r).await;
            let json = serde_json::from_slice(&reponse.corps).unwrap_or(Value::Null);
            (reponse, json)
        }

        async fn rpc_http(
            &self,
            cookie: Option<&str>,
            methode: &str,
            params: Value,
        ) -> (ReponseHttp, Value) {
            let corps = json!({"jsonrpc": "2.0", "id": 1, "method": methode, "params": params});
            self.post_json(cookie, Vec::new(), &corps).await
        }

        /// Un appel : la réponse JSON-RPC complète.
        async fn rpc(&self, cookie: &str, methode: &str, params: Value) -> Value {
            self.rpc_http(Some(cookie), methode, params).await.1
        }

        async fn login_http(&self, nom: &str, mot_de_passe: &str) -> (ReponseHttp, Value) {
            self.rpc_http(None, "login", json!({"user": nom, "passwd": mot_de_passe}))
                .await
        }

        /// Ouvre une session de `nom` et rend la valeur du cookie.
        async fn connecter(&self, nom: &str) -> String {
            let mdp = self.mdp.get(nom).cloned().unwrap_or_default();
            let (http, json) = self.login_http(nom, &mdp).await;
            assert!(json.get("result").is_some(), "login refusé : {json}");
            valeur_cookie(&http).expect("login sans cookie sessionid")
        }

        async fn nouvelle_trans(&self, cookie: &str, params: Value) -> u64 {
            let v = self.rpc(cookie, "new_trans", params).await;
            th_de(&v)
        }

        async fn trans_ecriture(&self, cookie: &str) -> u64 {
            self.nouvelle_trans(cookie, json!({"db": "running", "mode": "read_write"}))
                .await
        }

        async fn trans_lecture(&self, cookie: &str) -> u64 {
            self.nouvelle_trans(cookie, json!({"db": "running", "mode": "read"}))
                .await
        }

        async fn set_value(&self, cookie: &str, th: u64, chemin: &str, valeur: Value) -> Value {
            self.rpc(
                cookie,
                "set_value",
                json!({"th": th, "path": chemin, "value": valeur}),
            )
            .await
        }

        /// `new_trans` en écriture, un `set_value`, `validate_commit` : rend le `th`.
        async fn preparer(&self, cookie: &str, chemin: &str, valeur: Value) -> u64 {
            let th = self.trans_ecriture(cookie).await;
            ok(&self.set_value(cookie, th, chemin, valeur).await);
            ok(&self.rpc(cookie, "validate_commit", json!({"th": th})).await);
            th
        }
    }

    fn ok(v: &Value) -> &Value {
        match v.get("result") {
            Some(r) => r,
            None => panic!("résultat attendu, reçu : {v}"),
        }
    }

    fn erreur(v: &Value) -> &Value {
        match v.get("error") {
            Some(e) => e,
            None => panic!("erreur attendue, reçu : {v}"),
        }
    }

    fn type_erreur(v: &Value) -> &str {
        erreur(v)["type"].as_str().unwrap_or("")
    }

    fn th_de(v: &Value) -> u64 {
        let r = ok(v);
        match r["th"].as_u64().or_else(|| r.as_u64()) {
            Some(th) => th,
            None => panic!("th attendu, reçu : {v}"),
        }
    }

    fn en_tetes_nommes<'a>(r: &'a ReponseHttp, nom: &str) -> Vec<&'a str> {
        r.en_tetes
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Valeur du cookie `sessionid` posé par la réponse.
    fn valeur_cookie(r: &ReponseHttp) -> Option<String> {
        en_tetes_nommes(r, "set-cookie")
            .into_iter()
            .find_map(|l| l.strip_prefix("sessionid="))
            .map(|reste| reste.split(';').next().unwrap_or("").to_owned())
    }

    fn changements(v: &Value) -> Vec<Value> {
        let r = ok(v);
        r["changes"]
            .as_array()
            .or_else(|| r.as_array())
            .cloned()
            .unwrap_or_default()
    }

    fn contient_resultat(v: &Value, texte: &str) -> bool {
        ok(v).to_string().contains(texte)
    }

    /// Les 64 chiffres hexadécimaux consécutifs d'un texte (empreintes de plan).
    fn empreintes_dans(texte: &str) -> Vec<String> {
        let mut trouvees = Vec::new();
        let mut courant = String::new();
        for c in texte.chars() {
            if c.is_ascii_hexdigit() {
                courant.push(c);
            } else {
                if courant.len() == 64 {
                    trouvees.push(courant.clone());
                }
                courant.clear();
            }
        }
        if courant.len() == 64 {
            trouvees.push(courant);
        }
        trouvees
    }

    // ================================================================== Protocole

    #[tokio::test]
    async fn protocole_reponse_jsonrpc_2_avec_id() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Banc::nouveau();
        let mdp = b.mdp["alice"].clone();
        let corps = json!({"jsonrpc": "2.0", "id": 7, "method": "login",
                           "params": {"user": "alice", "passwd": mdp}});
        let (_, reponse) = b.post_json(None, Vec::new(), &corps).await;
        assert_eq!(reponse["jsonrpc"], "2.0");
        assert_eq!(reponse["id"], 7);
        assert!(reponse.get("result").is_some(), "{reponse}");
        let corps = json!({"jsonrpc": "2.0", "id": "abc", "method": "login",
                           "params": {"user": "alice", "passwd": "faux"}});
        let (_, reponse) = b.post_json(None, Vec::new(), &corps).await;
        assert_eq!(reponse["id"], "abc");
        assert_eq!(reponse["jsonrpc"], "2.0");
    }

    #[tokio::test]
    async fn protocole_suffixe_libre_ignore() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Banc::nouveau();
        let mdp = b.mdp["alice"].clone();
        let corps = json!({"jsonrpc": "2.0", "id": 1, "method": "login",
                           "params": {"user": "alice", "passwd": mdp}});
        for chemin in ["/jsonrpc/get_value", "/jsonrpc/n-importe-quoi", "/jsonrpc/"] {
            let r = b.requete(
                "POST",
                chemin,
                Banc::en_tetes(None),
                corps.to_string().into_bytes(),
            );
            let reponse = b.envoyer(&r).await;
            let json: Value = serde_json::from_slice(&reponse.corps).unwrap_or(Value::Null);
            assert_eq!(json["result"], json!({}), "chemin {chemin} : {json}");
        }
    }

    #[tokio::test]
    async fn protocole_lot_apparie_par_id() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let lot = json!([
            {"jsonrpc": "2.0", "id": 5, "method": "get_trans"},
            {"jsonrpc": "2.0", "id": 6, "method": "get_system_setting", "params": {"operation": "user"}}
        ]);
        let (_, reponse) = b.post_json(Some(&c), Vec::new(), &lot).await;
        let liste = reponse.as_array().expect("un lot donne un tableau");
        assert_eq!(liste.len(), 2, "{reponse}");
        let par_id = |id: u64| {
            liste
                .iter()
                .find(|r| r["id"] == id)
                .expect("réponse par id")
        };
        let r5 = par_id(5);
        let r6 = par_id(6);
        assert!(r5["result"].get("trans").is_some(), "{r5}");
        assert!(r6["result"].to_string().contains("alice"), "{r6}");
        assert!(!r5["result"].to_string().contains("alice"), "{r5}");
    }

    #[tokio::test]
    async fn erreur_json_invalide_32700() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let r = b.requete(
            "POST",
            "/jsonrpc",
            Banc::en_tetes(Some(&c)),
            br#"{"jsonrpc": "2.0", "id": 1, "meth"#.to_vec(),
        );
        let reponse = b.envoyer(&r).await;
        assert_eq!(reponse.statut, 200);
        let json: Value = serde_json::from_slice(&reponse.corps).expect("corps JSON");
        assert_eq!(erreur(&json)["code"], -32700);
        assert_eq!(type_erreur(&json), "rpc.request.parse_error");
    }

    #[tokio::test]
    async fn erreur_requete_invalide_32600() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let sans_methode = json!({"jsonrpc": "2.0", "id": 1});
        let (_, r1) = b.post_json(Some(&c), Vec::new(), &sans_methode).await;
        assert_eq!(erreur(&r1)["code"], -32600, "{r1}");
        assert_eq!(type_erreur(&r1), "rpc.request.invalid");
        let mauvaise_version = json!({"jsonrpc": "1.0", "id": 2, "method": "get_trans"});
        let (_, r2) = b.post_json(Some(&c), Vec::new(), &mauvaise_version).await;
        assert_eq!(erreur(&r2)["code"], -32600, "{r2}");
        assert_eq!(type_erreur(&r2), "rpc.request.invalid");
    }

    #[tokio::test]
    async fn erreur_methode_inconnue_32601() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let v = b.rpc(&c, "methode_qui_n_existe_pas", json!({})).await;
        assert_eq!(erreur(&v)["code"], -32601, "{v}");
        assert_eq!(type_erreur(&v), "rpc.method.not_found");
        assert_eq!(v["id"], 1);
    }

    #[tokio::test]
    async fn erreur_parametre_en_trop_32602() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let mdp = b.mdp["alice"].clone();
        let (_, v) = b
            .rpc_http(
                None,
                "login",
                json!({"user": "alice", "passwd": mdp, "foo": 1}),
            )
            .await;
        assert_eq!(erreur(&v)["code"], -32602, "{v}");
        assert_eq!(type_erreur(&v), "rpc.method.unexpected_params");
        assert_eq!(erreur(&v)["data"]["param"], "foo");
    }

    #[tokio::test]
    async fn erreur_parametre_manquant() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let v = b
            .rpc(&c, "get_value", json!({"path": "/ex:top/name"}))
            .await;
        assert_eq!(erreur(&v)["code"], -32602, "{v}");
        assert_eq!(type_erreur(&v), "rpc.method.missing_params");
        assert_eq!(erreur(&v)["data"]["param"], "th");
    }

    #[tokio::test]
    async fn erreur_type_de_parametre() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let v = b
            .rpc(
                &c,
                "get_value",
                json!({"th": "pas-un-nombre", "path": "/ex:top/name"}),
            )
            .await;
        assert_eq!(erreur(&v)["code"], -32602, "{v}");
        assert_eq!(type_erreur(&v), "rpc.method.invalid_params_type");
        assert_eq!(erreur(&v)["data"]["param"], "th");
    }

    #[tokio::test]
    async fn erreur_corps_trop_gros() {
        // exigence: NSO-NB-JSONRPC-02
        let limites = LimitesPortes {
            taille_message_max: 1024,
            ..LimitesPortes::default()
        };
        let b = Banc::avec_limites(limites);
        let c = b.connecter("alice").await;
        let gros = json!({"jsonrpc": "2.0", "id": 1, "method": "login",
                          "params": {"user": "a".repeat(4096), "passwd": "x"}});
        let r = b.requete(
            "POST",
            "/jsonrpc",
            Banc::en_tetes(Some(&c)),
            gros.to_string().into_bytes(),
        );
        let reponse = b.envoyer(&r).await;
        assert!(
            reponse.statut == 200 || reponse.statut == 413,
            "statut {}",
            reponse.statut
        );
        let json: Value = serde_json::from_slice(&reponse.corps).expect("corps JSON");
        assert_eq!(type_erreur(&json), "rpc.request.too_big");
        // le lecteur pur refuse aussi au-delà de 16 Mio
        let enorme = vec![b' '; 16 * 1024 * 1024 + 1];
        let lues = analyser_requetes(&enorme);
        match lues {
            Err(e) => assert_eq!(e.type_, "rpc.request.too_big"),
            Ok(_) => panic!("un corps de plus de 16 Mio doit être refusé"),
        }
    }

    #[tokio::test]
    async fn protocole_get_http_refuse_405() {
        // exigence: NSO-NB-JSONRPC-01
        let b = Banc::nouveau();
        for methode in ["GET", "PUT", "DELETE"] {
            let r = b.requete(methode, "/jsonrpc", Vec::new(), Vec::new());
            let reponse = b.envoyer(&r).await;
            assert_eq!(reponse.statut, 405, "méthode {methode}");
        }
    }

    // ================================================================== Session et sécurité

    #[tokio::test]
    async fn login_ok_cookie_httponly_secure() {
        // exigence: NSO-NB-JSONRPC-03, NSO-NB-JSONRPC-23, BRIEF-SEC-1
        let b = Banc::nouveau();
        let mdp = b.mdp["alice"].clone();
        let (http, v) = b.login_http("alice", &mdp).await;
        assert_eq!(ok(&v), &json!({}));
        let lignes = en_tetes_nommes(&http, "set-cookie");
        let ligne = lignes
            .iter()
            .find(|l| l.starts_with("sessionid="))
            .expect("Set-Cookie sessionid");
        let attributs: Vec<String> = ligne
            .split(';')
            .skip(1)
            .map(|a| a.trim().to_ascii_lowercase())
            .collect();
        assert!(attributs.contains(&"httponly".to_owned()), "{ligne}");
        assert!(attributs.contains(&"secure".to_owned()), "{ligne}");
        assert!(attributs.contains(&"samesite=strict".to_owned()), "{ligne}");
        assert!(attributs.contains(&"path=/".to_owned()), "{ligne}");
        assert!(!ligne.contains(&mdp), "le mot de passe ne sort jamais");
        assert_eq!(b.ctx.sessions.nombre(), 1);
    }

    #[tokio::test]
    async fn login_refuse() {
        // exigence: NSO-NB-JSONRPC-04
        let b = Banc::nouveau();
        let faux = mot_de_passe_unique("faux");
        let (http, v) = b.login_http("alice", &faux).await;
        assert_eq!(erreur(&v)["code"], -32000);
        assert_eq!(type_erreur(&v), "rpc.method.failed");
        assert!(en_tetes_nommes(&http, "set-cookie").is_empty());
        assert!(!http.corps.windows(faux.len()).any(|f| f == faux.as_bytes()));
        let (http, v) = b.login_http("inconnu", &faux).await;
        assert_eq!(type_erreur(&v), "rpc.method.failed");
        assert!(en_tetes_nommes(&http, "set-cookie").is_empty());
        assert_eq!(b.ctx.sessions.nombre(), 0);
    }

    #[tokio::test]
    async fn appel_sans_cookie() {
        // exigence: NSO-NB-JSONRPC-23
        let b = Banc::nouveau();
        let (_, v) = b.rpc_http(None, "get_trans", Value::Null).await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "session.missing_sessionid");
    }

    #[tokio::test]
    async fn cookie_inconnu_ou_expire() {
        // exigence: NSO-NB-JSONRPC-05, NSO-NB-JSONRPC-23
        let b = Banc::nouveau();
        let inconnu = "0123456789abcdef".repeat(4);
        let v = b.rpc(&inconnu, "get_trans", Value::Null).await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "session.invalid_sessionid");
        let c = b.connecter("alice").await;
        let v = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(v.get("result").is_some(), "{v}");
        let autre = b
            .rpc(&inconnu, "login", json!({"user": "alice", "passwd": "x"}))
            .await;
        assert!(autre.get("error").is_some(), "{autre}");
    }

    #[tokio::test]
    async fn logout_invalide_le_cookie() {
        // exigence: NSO-NB-JSONRPC-05
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let (http, v) = b.rpc_http(Some(&c), "logout", Value::Null).await;
        assert_eq!(ok(&v), &json!({}));
        let lignes = en_tetes_nommes(&http, "set-cookie");
        let efface = lignes.iter().any(|l| {
            let m = l.to_ascii_lowercase();
            m.starts_with("sessionid=")
                && (m.contains("max-age=0")
                    || m.contains("expires=")
                    || m.starts_with("sessionid=;"))
        });
        assert!(
            efface,
            "la réponse doit demander d'effacer le cookie : {lignes:?}"
        );
        let apres = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(type_erreur(&apres), "session.invalid_sessionid");
        let encore = b.rpc(&c, "logout", Value::Null).await;
        assert_eq!(type_erreur(&encore), "session.invalid_sessionid");
        assert_eq!(b.ctx.sessions.nombre(), 0);
        assert!(!b.coeur.etat().fins_de_session.is_empty());
    }

    #[tokio::test]
    async fn inactivite_detruit_la_session() {
        // exigence: NSO-NB-JSONRPC-23
        let limites = LimitesPortes {
            inactivite_jsonrpc: Duration::from_millis(400),
            ..LimitesPortes::default()
        };
        let b = Banc::avec_limites(limites);
        let c = b.connecter("alice").await;
        // activité régulière : la session reste vivante au-delà du délai total
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let v = b.rpc(&c, "get_trans", Value::Null).await;
            assert!(v.get("result").is_some(), "session vivante : {v}");
        }
        // inactivité : détruite
        tokio::time::sleep(Duration::from_millis(900)).await;
        let v = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(type_erreur(&v), "session.invalid_sessionid", "{v}");
        assert_eq!(b.ctx.sessions.nombre(), 0);
        assert!(!b.coeur.etat().fins_de_session.is_empty());
    }

    #[tokio::test]
    async fn pas_de_cors_par_defaut() {
        // exigence: BRIEF-SEC-1
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let origine = vec![("Origin".to_owned(), "https://autre.example".to_owned())];
        let corps = json!({"jsonrpc": "2.0", "id": 1, "method": "get_trans"});
        let (http, v) = b.post_json(Some(&c), origine.clone(), &corps).await;
        assert!(v.get("result").is_some(), "{v}");
        assert!(
            http.en_tetes
                .iter()
                .all(|(n, _)| !n.to_ascii_lowercase().starts_with("access-control-")),
            "{:?}",
            http.en_tetes.iter().map(|(n, _)| n).collect::<Vec<_>>()
        );
        let r = b.requete("OPTIONS", "/jsonrpc", origine, Vec::new());
        let pre = b.envoyer(&r).await;
        assert!(
            pre.en_tetes
                .iter()
                .all(|(n, _)| !n.to_ascii_lowercase().starts_with("access-control-"))
        );
    }

    #[tokio::test]
    async fn cookie_aleatoire_128_bits() {
        // exigence: BRIEF-SEC-5
        let b = Banc::nouveau();
        let mut jetons = Vec::new();
        for nom in ["alice", "bob", "carol", "alice"] {
            jetons.push(b.connecter(nom).await);
        }
        for (i, j) in jetons.iter().enumerate() {
            assert!(
                j.len() >= 32,
                "au moins 128 bits en hexadécimal : {} caractères",
                j.len()
            );
            assert!(
                j.chars().all(|c| c.is_ascii_alphanumeric()),
                "alphabet : {j}"
            );
            let mut distincts: Vec<char> = j.chars().collect();
            distincts.sort_unstable();
            distincts.dedup();
            assert!(distincts.len() >= 8, "jeton peu aléatoire : {j}");
            for autre in &jetons[i + 1..] {
                assert_ne!(j, autre);
            }
        }
    }

    #[tokio::test]
    async fn session_overload() {
        // exigence: NSO-NB-JSONRPC-23
        let limites = LimitesPortes {
            requetes_par_session_max: 5,
            ..LimitesPortes::default()
        };
        let b = Banc::avec_limites(limites);
        let c = b.connecter("alice").await;
        let mut reussies = 0;
        let mut surcharge = false;
        for _ in 0..20 {
            let v = b.rpc(&c, "get_trans", Value::Null).await;
            if v.get("result").is_some() {
                assert!(!surcharge, "une fois surchargée, la session reste refusée");
                reussies += 1;
            } else {
                assert_eq!(type_erreur(&v), "session.overload", "{v}");
                assert_eq!(erreur(&v)["code"], -32000);
                surcharge = true;
            }
        }
        assert!(surcharge, "la limite doit être appliquée");
        assert!((3..=5).contains(&reussies), "{reussies} appels réussis");
    }

    // ================================================================== Transactions

    #[tokio::test]
    async fn new_trans_et_get_trans() {
        // exigence: NSO-NB-JSONRPC-06, NSO-NB-JSONRPC-09
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let v = b
            .rpc(
                &c,
                "new_trans",
                json!({"db": "running", "mode": "read_write", "tag": "etiq"}),
            )
            .await;
        let th = th_de(&v);
        let v2 = b.rpc(&c, "new_trans", json!({})).await;
        let th2 = th_de(&v2);
        assert_ne!(th, th2);
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        let trans = ok(&liste)["trans"]
            .as_array()
            .expect("tableau trans")
            .clone();
        let t1 = trans
            .iter()
            .find(|t| t["th"] == th)
            .expect("première transaction");
        assert_eq!(t1["db"], "running");
        assert_eq!(t1["mode"], "read_write");
        assert_eq!(t1["conf_mode"], "private");
        assert_eq!(t1["tag"], "etiq");
        let t2 = trans
            .iter()
            .find(|t| t["th"] == th2)
            .expect("seconde transaction");
        assert_eq!(t2["db"], "running");
        assert_eq!(t2["mode"], "read");
        assert_eq!(t2["conf_mode"], "private");
        // les transactions d'une session ne sont pas celles d'une autre
        let autre = b.connecter("bob").await;
        let chez_bob = b.rpc(&autre, "get_trans", Value::Null).await;
        assert_eq!(ok(&chez_bob)["trans"], json!([]));
    }

    #[tokio::test]
    async fn new_trans_commit_confirme_en_cours() {
        // exigence: NSO-NB-JSONRPC-08
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        b.coeur.forcer_confirmation("netconf-user", 9001);
        let v = b
            .rpc(
                &c,
                "new_trans",
                json!({"db": "running", "mode": "read_write"}),
            )
            .await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "trans.confirmed_commit_in_progress");
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(ok(&liste)["trans"], json!([]), "aucune transaction créée");
    }

    #[tokio::test]
    async fn new_trans_exclusive_verrou_netconf() {
        // exigence: NSO-NB-JSONRPC-07, NSO-NB-JSONRPC-08
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let netconf = Identite::nouvelle(
            "netconf-user",
            Methode::MotDePasse,
            IpAddr::from([198, 51, 100, 9]),
            Porte::Netconf,
        )
        .avec_session(9001);
        b.ctx
            .coeur
            .poser_verrou(&netconf, Datastore::Candidate)
            .await
            .expect("verrou NETCONF");
        let params = json!({"db": "running", "mode": "read_write", "conf_mode": "exclusive"});
        let v = b.rpc(&c, "new_trans", params.clone()).await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "db.locked");
        let sessions = erreur(&v)["data"]["sessions"]
            .as_array()
            .expect("data.sessions");
        assert!(!sessions.is_empty(), "{v}");
        // verrou libéré : la transaction exclusive réussit
        b.ctx
            .coeur
            .liberer_verrou(&netconf, Datastore::Candidate)
            .await
            .expect("libération");
        let v = b.rpc(&c, "new_trans", params).await;
        assert!(v.get("result").is_some(), "{v}");
    }

    #[tokio::test]
    async fn new_trans_db_startup_refuse() {
        // exigence: NSO-NB-JSONRPC-06
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let v = b
            .rpc(
                &c,
                "new_trans",
                json!({"db": "startup", "mode": "read_write"}),
            )
            .await;
        assert_eq!(type_erreur(&v), "rpc.method.invalid_params", "{v}");
        assert_eq!(erreur(&v)["code"], -32602);
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        assert_eq!(ok(&liste)["trans"], json!([]));
    }

    #[tokio::test]
    async fn new_trans_conf_modes() {
        // exigence: NSO-NB-JSONRPC-07
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        // private (par défaut) : copie sans verrou, deux transactions privées coexistent
        let p1 = b.trans_ecriture(&c).await;
        let p2 = b
            .nouvelle_trans(&c, json!({"mode": "read_write", "conf_mode": "private"}))
            .await;
        assert_ne!(p1, p2);
        assert!(
            b.coeur.etat().verrous.is_empty(),
            "private ne verrouille rien"
        );
        // shared : édite candidate sans le verrouiller
        let s = b
            .nouvelle_trans(&c, json!({"mode": "read_write", "conf_mode": "shared"}))
            .await;
        assert!(
            !b.coeur.etat().verrous.contains_key(&Datastore::Candidate),
            "shared ne verrouille pas candidate"
        );
        // exclusive : verrouille candidate
        let x = b
            .nouvelle_trans(&c, json!({"mode": "read_write", "conf_mode": "exclusive"}))
            .await;
        let verrou = b.coeur.etat().verrous.get(&Datastore::Candidate).cloned();
        let verrou = verrou.expect("exclusive verrouille candidate");
        assert_eq!(verrou.utilisateur, "alice");
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        let trans = ok(&liste)["trans"].as_array().expect("trans").clone();
        let mode_de = |th: u64| {
            trans
                .iter()
                .find(|t| t["th"] == th)
                .map(|t| t["conf_mode"].clone())
                .unwrap_or(Value::Null)
        };
        assert_eq!(mode_de(p1), "private");
        assert_eq!(mode_de(s), "shared");
        assert_eq!(mode_de(x), "exclusive");
        // la fin de session libère le verrou pris par la transaction exclusive
        ok(&b.rpc(&c, "logout", Value::Null).await);
        assert!(b.coeur.etat().verrous.is_empty());
    }

    #[tokio::test]
    async fn set_trans_comment_et_label_dans_l_historique() {
        // exigence: NSO-NB-JSONRPC-09
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("commente")).await);
        let v = b
            .rpc(
                &c,
                "set_trans_comment",
                json!({"th": th, "comment": "commentaire-unique-42"}),
            )
            .await;
        assert_eq!(ok(&v), &json!({}));
        let v = b
            .rpc(
                &c,
                "set_trans_label",
                json!({"th": th, "label": "etiquette-unique-43"}),
            )
            .await;
        assert_eq!(ok(&v), &json!({}));
        ok(&b.rpc(&c, "validate_commit", json!({"th": th})).await);
        ok(&b.rpc(&c, "commit", json!({"th": th})).await);
        let e = b.coeur.etat();
        let dernier = e.historique.last().expect("un commit enregistré");
        assert!(
            dernier.message.contains("commentaire-unique-42"),
            "{}",
            dernier.message
        );
        assert!(
            dernier.message.contains("etiquette-unique-43"),
            "{}",
            dernier.message
        );
    }

    #[tokio::test]
    async fn delete_trans() {
        // exigence: NSO-NB-JSONRPC-09
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        let garde = b.trans_lecture(&c).await;
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(
            ok(&liste)["trans"]
                .as_array()
                .expect("trans")
                .iter()
                .any(|t| t["th"] == th)
        );
        let v = b.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(ok(&v), &json!({}));
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        let trans = ok(&liste)["trans"].as_array().expect("trans").clone();
        assert!(!trans.iter().any(|t| t["th"] == th));
        assert!(
            trans.iter().any(|t| t["th"] == garde),
            "l'autre transaction reste"
        );
        let encore = b.rpc(&c, "delete_trans", json!({"th": th})).await;
        assert_eq!(
            type_erreur(&encore),
            "rpc.method.invalid_params",
            "{encore}"
        );
        let lire = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert!(lire.get("error").is_some(), "th supprimé : {lire}");
    }

    #[tokio::test]
    async fn kick_user() {
        // exigence: NSO-NB-JSONRPC-05
        let b = Banc::nouveau();
        let a = b.connecter("alice").await;
        let bob = b.connecter("bob").await;
        let carol = b.connecter("carol").await;
        // par nom
        let v = b.rpc(&bob, "kick_user", json!({"user": "alice"})).await;
        assert_eq!(ok(&v), &json!({}));
        let apres = b.rpc(&a, "get_trans", Value::Null).await;
        assert_eq!(type_erreur(&apres), "session.invalid_sessionid", "{apres}");
        // par numéro de session
        let numero = b
            .ctx
            .sessions
            .lister()
            .into_iter()
            .find(|i| i.identite.nom == "carol")
            .map(|i| i.id)
            .expect("session de carol");
        let v = b.rpc(&bob, "kick_user", json!({"user": numero})).await;
        assert_eq!(ok(&v), &json!({}));
        let apres = b.rpc(&carol, "get_trans", Value::Null).await;
        assert_eq!(type_erreur(&apres), "session.invalid_sessionid", "{apres}");
        // bob, lui, est resté connecté
        let v = b.rpc(&bob, "get_trans", Value::Null).await;
        assert!(v.get("result").is_some(), "{v}");
        assert_eq!(b.ctx.sessions.nombre(), 1);
        assert!(b.coeur.etat().fins_de_session.len() >= 2);
    }

    // ================================================================== Données

    #[tokio::test]
    async fn get_value_feuille() {
        // exigence: NSO-NB-JSONRPC-06
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert_eq!(ok(&v), &json!({"value": "alpha"}));
        let v = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/floor"}))
            .await;
        assert_eq!(
            ok(&v),
            &json!({"value": "10"}),
            "les valeurs sont des chaînes"
        );
    }

    #[tokio::test]
    async fn chemin_cles_et_prefixe() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let a = b
            .rpc(
                &c,
                "get_value",
                json!({"th": th, "path": "/ex:top/item{a}/mtu"}),
            )
            .await;
        assert_eq!(ok(&a), &json!({"value": "1500"}));
        let bb = b
            .rpc(
                &c,
                "get_value",
                json!({"th": th, "path": "/ex:top/item{b}/mtu"}),
            )
            .await;
        assert_eq!(ok(&bb), &json!({"value": "9000"}));
        let sans_prefixe = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/top/name"}))
            .await;
        assert!(
            sans_prefixe.get("error").is_some(),
            "le préfixe est obligatoire : {sans_prefixe}"
        );
    }

    #[tokio::test]
    async fn get_values_ordre_demande() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(
                &c,
                "get_values",
                json!({"th": th, "path": "/ex:top", "leafs": ["name", "floor"]}),
            )
            .await;
        let valeurs = ok(&v)["values"].as_array().expect("values").clone();
        assert_eq!(valeurs.len(), 2);
        assert_eq!(valeurs[0]["value"], "alpha");
        assert_eq!(valeurs[1]["value"], "10");
        let v = b
            .rpc(
                &c,
                "get_values",
                json!({"th": th, "path": "/ex:top", "leafs": ["floor", "limit", "name"]}),
            )
            .await;
        let valeurs = ok(&v)["values"].as_array().expect("values").clone();
        assert_eq!(valeurs.len(), 3);
        assert_eq!(valeurs[0]["value"], "10");
        assert!(
            valeurs[1].is_object(),
            "la feuille absente donne un objet : {v}"
        );
        assert_eq!(valeurs[2]["value"], "alpha");
    }

    #[tokio::test]
    async fn set_value_transaction_lecture_seule() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b.set_value(&c, th, "/ex:top/name", json!("interdit")).await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "rpc.method.failed");
        let lu = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert_eq!(ok(&lu), &json!({"value": "alpha"}));
    }

    #[tokio::test]
    async fn set_value_null_et_tableau() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        // null : comme delete
        let v = b.set_value(&c, th, "/ex:top/name", Value::Null).await;
        assert_eq!(ok(&v), &json!({}));
        let existe = b
            .rpc(&c, "exists", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert_eq!(ok(&existe), &json!({"exists": false}));
        // tableau sur une leaf-list : toutes les valeurs
        let v = b
            .set_value(&c, th, "/ex:top/tag", json!(["x", "y", "z"]))
            .await;
        assert_eq!(ok(&v), &json!({}));
        ok(&b.rpc(&c, "validate_commit", json!({"th": th})).await);
        ok(&b.rpc(&c, "commit", json!({"th": th})).await);
        let e = b.coeur.etat();
        assert_eq!(texte_de(&e.running, "/ex:top/name"), None);
        assert_eq!(
            valeurs_de_liste_de_feuilles(&e.running, "tag"),
            vec!["x", "y", "z"]
        );
    }

    #[tokio::test]
    async fn set_value_dryrun() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        let v = b
            .rpc(
                &c,
                "set_value",
                json!({"th": th, "path": "/ex:top/item{a}/mtu", "value": "1600", "dryrun": true}),
            )
            .await;
        assert_eq!(ok(&v), &json!({}));
        let lu = b
            .rpc(
                &c,
                "get_value",
                json!({"th": th, "path": "/ex:top/item{a}/mtu"}),
            )
            .await;
        assert_eq!(ok(&lu), &json!({"value": "1500"}), "dryrun ne change rien");
        assert!(changements(&b.rpc(&c, "get_trans_changes", json!({"th": th})).await).is_empty());
        for invalide in [json!("99999"), json!("pas-un-nombre")] {
            let v = b
                .rpc(&c, "set_value", json!({"th": th, "path": "/ex:top/item{a}/mtu", "value": invalide, "dryrun": true}))
                .await;
            assert!(v.get("error").is_some(), "valeur invalide : {v}");
        }
        assert!(changements(&b.rpc(&c, "get_trans_changes", json!({"th": th})).await).is_empty());
    }

    #[tokio::test]
    async fn create_exists_delete() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        let chemin_z = "/ex:top/item{z}";
        let avant = b
            .rpc(&c, "exists", json!({"th": th, "path": chemin_z}))
            .await;
        assert_eq!(ok(&avant), &json!({"exists": false}));
        let v = b
            .rpc(&c, "create", json!({"th": th, "path": chemin_z}))
            .await;
        assert_eq!(ok(&v), &json!({}));
        let apres = b
            .rpc(&c, "exists", json!({"th": th, "path": chemin_z}))
            .await;
        assert_eq!(ok(&apres), &json!({"exists": true}));
        let v = b
            .rpc(&c, "delete", json!({"th": th, "path": chemin_z}))
            .await;
        assert_eq!(ok(&v), &json!({}));
        let fin = b
            .rpc(&c, "exists", json!({"th": th, "path": chemin_z}))
            .await;
        assert_eq!(ok(&fin), &json!({"exists": false}));
    }

    #[tokio::test]
    async fn create_existant_et_delete_absent() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        let v = b
            .rpc(&c, "create", json!({"th": th, "path": "/ex:top/item{a}"}))
            .await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "data.already_exists");
        let v = b
            .rpc(&c, "delete", json!({"th": th, "path": "/ex:top/item{zz}"}))
            .await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "data.not_found");
    }

    #[tokio::test]
    async fn get_list_keys_et_count() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(
                &c,
                "get_list_keys",
                json!({"th": th, "path": "/ex:top/item"}),
            )
            .await;
        let r = ok(&v);
        assert_eq!(r["keys"], json!([["b"], ["a"], ["e"], ["c"], ["d"]]), "{v}");
        assert_eq!(r["total_count"], 5);
        let v = b
            .rpc(
                &c,
                "count_list_keys",
                json!({"th": th, "path": "/ex:top/item"}),
            )
            .await;
        assert_eq!(ok(&v)["count"], 5);
    }

    #[tokio::test]
    async fn show_config_chaine_compacte() {
        // exigence: NSO-NB-JSONRPC-14
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(
                &c,
                "show_config",
                json!({"th": th, "path": "/ex:top/item{a}"}),
            )
            .await;
        let texte = ok(&v)["config"]
            .as_str()
            .expect("config en chaîne")
            .to_owned();
        assert!(texte.contains("mtu"), "{texte}");
        assert!(texte.contains("1500"), "{texte}");
        assert!(
            !texte.contains("9000"),
            "seulement l'entrée demandée : {texte}"
        );
        assert!(!texte.trim().is_empty());
    }

    // ================================================================== Validation et commit

    #[tokio::test]
    async fn get_trans_changes() {
        // exigence: NSO-NB-JSONRPC-10
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("n2")).await);
        ok(&b
            .set_value(&c, th, "/ex:top/item{a}/mtu", json!("1600"))
            .await);
        let v = b.rpc(&c, "get_trans_changes", json!({"th": th})).await;
        let liste = changements(&v);
        assert_eq!(liste.len(), 2, "{v}");
        assert!(liste.iter().all(|e| e["op"] == "value_set"), "{v}");
        let chemin_de = |e: &Value| {
            e["keypath"]
                .as_str()
                .or_else(|| e["path"].as_str())
                .unwrap_or("")
                .to_owned()
        };
        let nom = liste
            .iter()
            .find(|e| chemin_de(e).ends_with("/name"))
            .expect("changement de name");
        assert_eq!(nom["value"], "n2");
        let mtu = liste
            .iter()
            .find(|e| chemin_de(e).ends_with("/mtu"))
            .expect("changement de mtu");
        assert_eq!(mtu["value"], "1600");
        assert!(chemin_de(mtu).contains("item"), "{mtu}");
    }

    #[tokio::test]
    async fn validate_commit_violation_must() {
        // exigence: NSO-NB-JSONRPC-10, RFC7950-8.1-MUST-11
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        // floor vaut 10 : limit à 5 viole `must ". >= ../floor"`
        ok(&b.set_value(&c, th, "/ex:top/limit", json!("5")).await);
        let v = b.rpc(&c, "validate_commit", json!({"th": th})).await;
        assert_eq!(erreur(&v)["code"], -32000, "{v}");
        assert_eq!(type_erreur(&v), "trans.validation_failed");
        let erreurs = erreur(&v)["data"]["errors"]
            .as_array()
            .expect("data.errors")
            .clone();
        assert!(!erreurs.is_empty(), "{v}");
        let chemins: Vec<String> = erreurs
            .iter()
            .flat_map(|e| e["paths"].as_array().cloned().unwrap_or_default())
            .filter_map(|p| p.as_str().map(str::to_owned))
            .collect();
        assert!(chemins.iter().any(|p| p.ends_with("/limit")), "{chemins:?}");
        // rien n'est appliqué, et le commit n'est pas possible
        let commit = b.rpc(&c, "commit", json!({"th": th})).await;
        assert!(commit.get("error").is_some(), "{commit}");
        assert!(b.coeur.etat().appliques.is_empty());
        // corrigé : la validation passe
        ok(&b.set_value(&c, th, "/ex:top/limit", json!("50")).await);
        ok(&b.rpc(&c, "validate_commit", json!({"th": th})).await);
    }

    #[tokio::test]
    async fn commit_sans_validate_refuse() {
        // exigence: NSO-NB-JSONRPC-11
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        ok(&b
            .set_value(&c, th, "/ex:top/name", json!("sans-validation"))
            .await);
        let v = b.rpc(&c, "commit", json!({"th": th})).await;
        assert!(
            v.get("error").is_some(),
            "commit sans validate_commit : {v}"
        );
        let e = b.coeur.etat();
        assert!(e.appliques.is_empty(), "rien n'est appliqué");
        assert_eq!(
            texte_de(&e.running, "/ex:top/name").as_deref(),
            Some("alpha")
        );
    }

    #[tokio::test]
    async fn validate_commit_puis_commit() {
        // exigence: NSO-NB-JSONRPC-10, NSO-NB-JSONRPC-11, BRIEF-SIG-3
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.preparer(&c, "/ex:top/name", json!("nouveau")).await;
        let v = b.rpc(&c, "commit", json!({"th": th})).await;
        let resultat = ok(&v);
        assert!(
            resultat.get("transaction_id").is_some(),
            "le résultat porte transaction_id : {v}"
        );
        {
            let e = b.coeur.etat();
            assert_eq!(
                texte_de(&e.running, "/ex:top/name").as_deref(),
                Some("nouveau")
            );
            assert_eq!(e.appliques.len(), 1);
            assert_eq!(e.envois.len(), 1, "l'équipement simulé reçoit le plan");
            let dernier = e.historique.last().expect("un commit dans l'historique");
            assert_eq!(dernier.auteur, "alice");
            assert!(
                dernier.message.starts_with("jsonrpc commit"),
                "{}",
                dernier.message
            );
            assert!(
                dernier.message.contains("[transaction "),
                "{}",
                dernier.message
            );
        }
        // le th est libéré
        let encore = b
            .rpc(&c, "get_value", json!({"th": th, "path": "/ex:top/name"}))
            .await;
        assert!(encore.get("error").is_some(), "th libéré : {encore}");
        let liste = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(
            !ok(&liste)["trans"]
                .as_array()
                .expect("trans")
                .iter()
                .any(|t| t["th"] == th)
        );
        // une nouvelle transaction voit la config appliquée
        let lecture = b.trans_lecture(&c).await;
        let lu = b
            .rpc(
                &c,
                "get_value",
                json!({"th": lecture, "path": "/ex:top/name"}),
            )
            .await;
        assert_eq!(ok(&lu), &json!({"value": "nouveau"}));
    }

    #[tokio::test]
    async fn commit_dry_run_egal_au_plan() {
        // exigence: NSO-NB-JSONRPC-12, BRIEF-SIG-1
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let drapeaux = json!(["dry-run=xml"]);
        let th = b.trans_ecriture(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("simule")).await);
        ok(&b
            .rpc(&c, "validate_commit", json!({"th": th, "flags": drapeaux}))
            .await);
        let v = b
            .rpc(&c, "commit", json!({"th": th, "flags": drapeaux}))
            .await;
        let montre = ok(&v).to_string();
        {
            let e = b.coeur.etat();
            assert!(e.appliques.is_empty(), "dry-run : rien n'est appliqué");
            assert!(e.envois.is_empty(), "dry-run : rien n'est envoyé");
            assert!(e.historique.is_empty(), "dry-run : aucun commit");
            assert_eq!(
                texte_de(&e.running, "/ex:top/name").as_deref(),
                Some("alpha")
            );
        }
        let empreintes_montrees = empreintes_dans(&montre);
        assert!(
            !empreintes_montrees.is_empty(),
            "le résultat montre le plan : {montre}"
        );
        // la même transaction, pour de bon : le plan appliqué est celui qui a été montré
        let th2 = b.preparer(&c, "/ex:top/name", json!("simule")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th2})).await);
        let e = b.coeur.etat();
        let applique = e.appliques.last().expect("plan appliqué").to_string();
        assert!(
            empreintes_montrees.contains(&applique),
            "plan montré {empreintes_montrees:?}, plan appliqué {applique}"
        );
    }

    #[tokio::test]
    async fn commit_confirme_timeout() {
        // exigence: NSO-NB-JSONRPC-11, NSO-NB-JSONRPC-13
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        // sans confirm_commit : retour automatique après 2 s
        let th = b.preparer(&c, "/ex:top/name", json!("conf1")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th, "timeout": 2})).await);
        {
            let e = b.coeur.etat();
            let options = e.options_recues.last().expect("options du commit");
            let confirme = options.confirme.as_ref().expect("commit confirmé");
            assert_eq!(confirme.delai, Duration::from_secs(2));
            assert_eq!(
                texte_de(&e.running, "/ex:top/name").as_deref(),
                Some("conf1")
            );
            assert!(e.confirmation.is_some());
        }
        tokio::time::sleep(Duration::from_millis(2600)).await;
        let lecture = b.trans_lecture(&c).await;
        let lu = b
            .rpc(
                &c,
                "get_value",
                json!({"th": lecture, "path": "/ex:top/name"}),
            )
            .await;
        assert_eq!(
            ok(&lu),
            &json!({"value": "alpha"}),
            "retour arrière automatique"
        );
        // avec confirm_commit avant le délai : la config reste
        let th = b.preparer(&c, "/ex:top/name", json!("conf2")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th, "timeout": 2})).await);
        let v = b.rpc(&c, "confirm_commit", json!({})).await;
        assert_eq!(ok(&v), &json!({}));
        tokio::time::sleep(Duration::from_millis(2600)).await;
        assert_eq!(
            b.coeur.texte_running("/ex:top/name").as_deref(),
            Some("conf2")
        );
        assert!(b.coeur.etat().confirmation.is_none());
    }

    #[tokio::test]
    async fn abort_commit() {
        // exigence: NSO-NB-JSONRPC-13
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.preparer(&c, "/ex:top/name", json!("a-annuler")).await;
        ok(&b.rpc(&c, "commit", json!({"th": th, "timeout": 60})).await);
        assert_eq!(
            b.coeur.texte_running("/ex:top/name").as_deref(),
            Some("a-annuler")
        );
        let v = b.rpc(&c, "abort_commit", json!({})).await;
        assert_eq!(ok(&v), &json!({}));
        assert_eq!(
            b.coeur.texte_running("/ex:top/name").as_deref(),
            Some("alpha"),
            "retour immédiat"
        );
        assert!(b.coeur.etat().confirmation.is_none());
        // plus rien à annuler
        let encore = b.rpc(&c, "abort_commit", json!({})).await;
        assert!(encore.get("error").is_some(), "{encore}");
    }

    #[tokio::test]
    async fn commit_no_networking() {
        // exigence: NSO-NB-JSONRPC-12
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let drapeaux = json!(["no-networking"]);
        let th = b.trans_ecriture(&c).await;
        ok(&b
            .set_value(&c, th, "/ex:top/name", json!("sans-reseau"))
            .await);
        ok(&b
            .rpc(&c, "validate_commit", json!({"th": th, "flags": drapeaux}))
            .await);
        ok(&b
            .rpc(&c, "commit", json!({"th": th, "flags": drapeaux}))
            .await);
        let e = b.coeur.etat();
        assert_eq!(
            texte_de(&e.running, "/ex:top/name").as_deref(),
            Some("sans-reseau"),
            "la config du serveur change"
        );
        assert!(e.envois.is_empty(), "aucun envoi à l'équipement");
        assert_eq!(e.appliques.len(), 1);
    }

    #[tokio::test]
    async fn validate_commit_garde_le_verrou() {
        // exigence: NSO-NB-JSONRPC-10
        let b = Banc::nouveau();
        let a = b.connecter("alice").await;
        let bob = b.connecter("bob").await;
        let th_a = b.preparer(&a, "/ex:top/name", json!("de-alice")).await;
        // alice tient le verrou de validation : bob ne peut pas valider
        let th_b = b.trans_ecriture(&bob).await;
        ok(&b.set_value(&bob, th_b, "/ex:top/floor", json!("11")).await);
        let v = b.rpc(&bob, "validate_commit", json!({"th": th_b})).await;
        assert_eq!(type_erreur(&v), "db.locked", "{v}");
        assert_eq!(erreur(&v)["code"], -32000);
        // clear_validate_lock libère
        let v = b.rpc(&a, "clear_validate_lock", json!({"th": th_a})).await;
        assert_eq!(ok(&v), &json!({}));
        let v = b.rpc(&bob, "validate_commit", json!({"th": th_b})).await;
        assert!(v.get("result").is_some(), "{v}");
        // et alice ne peut plus committer sans valider de nouveau
        let v = b.rpc(&a, "commit", json!({"th": th_a})).await;
        assert!(v.get("error").is_some(), "{v}");
    }

    #[tokio::test]
    async fn commit_drapeaux_hors_j4() {
        // exigence: NSO-NB-JSONRPC-12
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        for drapeau in ["async-commit-queue", "sync-commit-queue"] {
            let th = b.preparer(&c, "/ex:top/name", json!("file")).await;
            let v = b
                .rpc(&c, "commit", json!({"th": th, "flags": [drapeau]}))
                .await;
            assert_eq!(
                type_erreur(&v),
                "rpc.method.invalid_params",
                "{drapeau} : {v}"
            );
            let e = b.coeur.etat();
            assert!(e.appliques.is_empty(), "{drapeau} : rien n'est appliqué");
            assert_eq!(
                texte_de(&e.running, "/ex:top/name").as_deref(),
                Some("alpha")
            );
        }
    }

    // ================================================================== Schéma, actions, requêtes

    #[tokio::test]
    async fn get_schema() {
        // exigence: NSO-NB-JSONRPC-18
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(
                &c,
                "get_schema",
                json!({"th": th, "path": "/ex:top/item", "levels": -1}),
            )
            .await;
        let r = ok(&v);
        assert!(r["meta"].is_object(), "{v}");
        let donnees = r["data"].as_array().expect("data est un tableau");
        assert!(!donnees.is_empty(), "{v}");
        let texte = r.to_string();
        assert!(texte.contains("mtu"), "les enfants du nœud : {texte}");
        assert!(texte.contains("id"), "la clé du nœud : {texte}");
        let v = b
            .rpc(
                &c,
                "get_schema",
                json!({"th": th, "namespace": "urn:nos:test:ex-jsonrpc"}),
            )
            .await;
        assert!(ok(&v).to_string().contains("top"), "{v}");
        let v = b.rpc(&c, "get_schema", json!({"th": th})).await;
        assert!(
            v.get("error").is_some(),
            "namespace ou path est exigé : {v}"
        );
    }

    #[tokio::test]
    async fn run_action() {
        // exigence: NSO-NB-JSONRPC-18
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        let v = b
            .rpc(
                &c,
                "run_action",
                json!({"th": th, "path": "/ex:top/item{a}/ping", "params": {"count": 3}}),
            )
            .await;
        assert!(contient_resultat(&v, "pong"), "la sortie de l'action : {v}");
        let e = b.coeur.etat();
        assert_eq!(e.operations.len(), 1);
        let entree = &e.operations[0];
        assert_eq!(entree.sens, SensOperation::Entree);
        assert!(
            entree.operation.to_string().contains("ping"),
            "{}",
            entree.operation
        );
        assert!(
            format!("{:?}", entree.noeuds).contains('3'),
            "{:?}",
            entree.noeuds
        );
    }

    #[tokio::test]
    async fn get_system_setting() {
        // exigence: NSO-NB-JSONRPC-17
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let v = b
            .rpc(
                &c,
                "get_system_setting",
                json!({"operation": "capabilities"}),
            )
            .await;
        let capacites = &ok(&v)["capabilities"];
        let capacites = if capacites.is_object() {
            capacites
        } else {
            ok(&v)
        };
        assert_eq!(capacites["confirmed_commit"], true, "{v}");
        assert_eq!(capacites["exclusive"], true, "{v}");
        assert!(capacites["rollback"].is_boolean(), "{v}");
        let v = b
            .rpc(&c, "get_system_setting", json!({"operation": "models"}))
            .await;
        assert!(ok(&v).to_string().contains("\"ex\""), "{v}");
        let v = b
            .rpc(&c, "get_system_setting", json!({"operation": "user"}))
            .await;
        assert!(ok(&v).to_string().contains("alice"), "{v}");
        let v = b
            .rpc(&c, "get_system_setting", json!({"operation": "version"}))
            .await;
        assert!(ok(&v).to_string().len() > 4, "{v}");
        let tout = b
            .rpc(&c, "get_system_setting", json!({"operation": "all"}))
            .await;
        let r = ok(&tout);
        for cle in ["user", "models", "version", "capabilities"] {
            assert!(r.get(cle).is_some(), "clé {cle} de `all` : {tout}");
        }
        let defaut = b.rpc(&c, "get_system_setting", json!({})).await;
        assert!(
            ok(&defaut).get("capabilities").is_some(),
            "`all` par défaut : {defaut}"
        );
        let inconnu = b
            .rpc(
                &c,
                "get_system_setting",
                json!({"operation": "n-importe-quoi"}),
            )
            .await;
        assert!(inconnu.get("error").is_some(), "{inconnu}");
    }

    /// Les chaînes d'un résultat de requête, aplaties (une chaîne par résultat ou un tableau).
    fn chaines_de_resultats(r: &Value) -> Vec<String> {
        let mut sortie = Vec::new();
        if let Some(liste) = r["results"].as_array() {
            for e in liste {
                match e {
                    Value::String(s) => sortie.push(s.clone()),
                    Value::Array(items) => {
                        sortie.extend(items.iter().filter_map(|i| i.as_str().map(str::to_owned)));
                    }
                    autre => sortie.push(autre.to_string()),
                }
            }
        }
        sortie
    }

    fn qh_de(v: &Value) -> u64 {
        let r = ok(v);
        match r["qh"].as_u64().or_else(|| r.as_u64()) {
            Some(q) => q,
            None => panic!("qh attendu : {v}"),
        }
    }

    #[tokio::test]
    async fn query_raccourci_xpath() {
        // exigence: NSO-NB-JSONRPC-15
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(
                &c,
                "query",
                json!({"th": th, "xpath_expr": "/ex:top/ex:item", "selection": ["id"]}),
            )
            .await;
        assert_eq!(
            chaines_de_resultats(ok(&v)),
            vec!["b", "a", "e", "c", "d"],
            "{v}"
        );
        let v = b
            .rpc(
                &c,
                "query",
                json!({"th": th, "xpath_expr": "/ex:top/ex:item[mtu > 1000]", "selection": ["id"]}),
            )
            .await;
        assert_eq!(chaines_de_resultats(ok(&v)), vec!["b", "a"], "{v}");
        let v = b
            .rpc(&c, "query", json!({"th": th, "xpath_expr": "/ex:top/ex:item[mtu > 100000]", "selection": ["id"]}))
            .await;
        assert!(chaines_de_resultats(ok(&v)).is_empty(), "{v}");
        let v = b.rpc(&c, "query", json!({"th": th})).await;
        assert!(
            v.get("error").is_some(),
            "xpath_expr ou path est exigé : {v}"
        );
    }

    #[tokio::test]
    async fn start_run_reset_stop_query() {
        // exigence: NSO-NB-JSONRPC-15
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(&c, "start_query", json!({"th": th, "xpath_expr": "/ex:top/ex:item", "selection": ["id"], "chunk_size": 2}))
            .await;
        let qh = qh_de(&v);
        let mut lus: Vec<Vec<String>> = Vec::new();
        for _ in 0..3 {
            let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
            lus.push(chaines_de_resultats(ok(&v)));
        }
        assert_eq!(lus, vec![vec!["b", "a"], vec!["e", "c"], vec!["d"]]);
        let fin = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert!(
            chaines_de_resultats(ok(&fin)).is_empty(),
            "fin des résultats : {fin}"
        );
        // reset_query : la lecture repart au début
        let v = b.rpc(&c, "reset_query", json!({"qh": qh})).await;
        assert!(v.get("result").is_some(), "{v}");
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert_eq!(chaines_de_resultats(ok(&v)), vec!["b", "a"]);
        // stop_query : la requête n'existe plus
        let v = b.rpc(&c, "stop_query", json!({"qh": qh})).await;
        assert!(v.get("result").is_some(), "{v}");
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert!(v.get("error").is_some(), "requête fermée : {v}");
    }

    #[tokio::test]
    async fn requete_supprimee_avec_la_transaction() {
        // exigence: NSO-NB-JSONRPC-15
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_lecture(&c).await;
        let v = b
            .rpc(&c, "start_query", json!({"th": th, "xpath_expr": "/ex:top/ex:item", "selection": ["id"], "chunk_size": 2}))
            .await;
        let qh = qh_de(&v);
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert_eq!(chaines_de_resultats(ok(&v)), vec!["b", "a"]);
        ok(&b.rpc(&c, "delete_trans", json!({"th": th})).await);
        let v = b.rpc(&c, "run_query", json!({"qh": qh})).await;
        assert!(
            v.get("error").is_some(),
            "la requête a disparu avec sa transaction : {v}"
        );
    }

    // ------------------------------------------------------------------ trace

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, tampon: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut v) = self.0.lock() {
                v.extend_from_slice(tampon);
            }
            Ok(tampon.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    #[tokio::test]
    async fn contexte_de_trace_repris() {
        // exigence: NSO-NB-JSONRPC-20, BRIEF-SIG-4
        let capture = Capture::default();
        let abonne = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
            .finish();
        let _garde = tracing::subscriber::set_default(abonne);
        let trace_a = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_a = format!("00-{trace_a}-00f067aa0ba902b7-01");
        let trace_b = "0af7651916cd43dd8448eb211c80319c";
        let parent_b = format!("00-{trace_b}-b7ad6b7169203331-01");
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        // un traceparent valide sur validate_commit est repris dans la trace de la transaction
        let th = b.trans_ecriture(&c).await;
        ok(&b.set_value(&c, th, "/ex:top/name", json!("trace")).await);
        let corps =
            json!({"jsonrpc": "2.0", "id": 1, "method": "validate_commit", "params": {"th": th}});
        let en_tete = vec![("traceparent".to_owned(), parent_a.clone())];
        let (_, v) = b.post_json(Some(&c), en_tete, &corps).await;
        assert!(v.get("result").is_some(), "{v}");
        ok(&b.rpc(&c, "commit", json!({"th": th})).await);
        let journal =
            String::from_utf8_lossy(&capture.0.lock().map(|v| v.clone()).unwrap_or_default())
                .into_owned();
        assert!(
            journal.contains(trace_a),
            "le trace-id de l'en-tête est repris : {journal}"
        );
        // un traceparent en plus du trace-id hérité de validate_commit : la requête échoue
        let th2 = b.trans_ecriture(&c).await;
        ok(&b.set_value(&c, th2, "/ex:top/name", json!("trace2")).await);
        let corps =
            json!({"jsonrpc": "2.0", "id": 2, "method": "validate_commit", "params": {"th": th2}});
        let (_, v) = b
            .post_json(Some(&c), vec![("traceparent".to_owned(), parent_a)], &corps)
            .await;
        assert!(v.get("result").is_some(), "{v}");
        let corps = json!({"jsonrpc": "2.0", "id": 3, "method": "get_trans_changes", "params": {"th": th2}});
        let (_, v) = b
            .post_json(Some(&c), vec![("traceparent".to_owned(), parent_b)], &corps)
            .await;
        assert!(
            v.get("error").is_some(),
            "trace-id hérité et traceparent ensemble : {v}"
        );
    }

    #[tokio::test]
    async fn methodes_hors_j4_not_found() {
        // exigence: NSO-NB-JSONRPC-02
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let th = b.trans_ecriture(&c).await;
        let appels = [
            ("comet", json!({"comet_id": "principal"})),
            (
                "subscribe_changes",
                json!({"comet_id": "principal", "path": "/ex:top"}),
            ),
            (
                "subscribe_cdboper",
                json!({"comet_id": "principal", "path": "/ex:top"}),
            ),
            (
                "get_case",
                json!({"th": th, "path": "/ex:top", "choice": "x"}),
            ),
            (
                "rename_list_entry",
                json!({"th": th, "from_path": "/ex:top/item{a}", "to_keys": ["q"]}),
            ),
        ];
        for (methode, params) in appels {
            let v = b.rpc(&c, methode, params).await;
            assert_eq!(erreur(&v)["code"], -32601, "{methode} : {v}");
            assert_eq!(type_erreur(&v), "rpc.method.not_found", "{methode}");
        }
        // une méthode de J4 reste servie
        assert!(MethodeRpc::depuis_nom("login").is_some());
    }

    // ================================================================== Robustesse

    fn json_arbitraire() -> impl Strategy<Value = Value> {
        let feuille = proptest::prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|n| json!(n)),
            any::<f64>().prop_map(|n| json!(n)),
            "[ -~]{0,12}".prop_map(Value::String),
        ];
        feuille.prop_recursive(5, 48, 5, |interne| {
            proptest::prop_oneof![
                prop::collection::vec(interne.clone(), 0..5).prop_map(Value::Array),
                prop::collection::hash_map("[a-z_]{1,8}", interne, 0..5)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    fn requete_croisee() -> impl Strategy<Value = Value> {
        let noms: Vec<String> = MethodeRpc::TOUTES
            .iter()
            .map(|m| m.nom().to_owned())
            .collect();
        let methode = proptest::prop_oneof![
            prop::sample::select(noms).prop_map(Value::String),
            json_arbitraire(),
        ];
        let version = proptest::prop_oneof![Just(json!("2.0")), json_arbitraire()];
        (version, json_arbitraire(), methode, json_arbitraire())
            .prop_map(|(v, id, m, p)| json!({"jsonrpc": v, "id": id, "method": m, "params": p}))
    }

    fn corps_aleatoire() -> impl Strategy<Value = Vec<u8>> {
        proptest::prop_oneof![
            json_arbitraire().prop_map(|v| v.to_string().into_bytes()),
            requete_croisee().prop_map(|v| v.to_string().into_bytes()),
            prop::collection::vec(requete_croisee(), 0..4)
                .prop_map(|v| Value::Array(v).to_string().into_bytes()),
            prop::collection::vec(any::<u8>(), 0..96),
            (1usize..4000).prop_map(|n| format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes()),
        ]
    }

    /// Une réponse JSON-RPC bien formée : un objet avec `jsonrpc`, et `result` ou `error` (un seul).
    fn reponse_bien_formee(v: &Value) -> bool {
        match v {
            Value::Object(o) => {
                o.get("jsonrpc") == Some(&json!("2.0"))
                    && (o.contains_key("result") != o.contains_key("error"))
            }
            Value::Array(liste) => liste.iter().all(reponse_bien_formee),
            _ => false,
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn corps_aleatoires_sans_panique(corps in corps_aleatoire()) {
            // exigence: BRIEF-TEST-7
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime de test");
            let (statut, rendu) = runtime.block_on(async {
                let b = Banc::nouveau();
                let c = b.connecter("alice").await;
                let r = b.requete("POST", "/jsonrpc", Banc::en_tetes(Some(&c)), corps.clone());
                let reponse = b.envoyer(&r).await;
                (reponse.statut, reponse.corps)
            });
            prop_assert!(statut < 500, "statut {}", statut);
            let json: Result<Value, _> = serde_json::from_slice(&rendu);
            prop_assert!(json.is_ok(), "la réponse n'est pas du JSON");
            let json = json.unwrap_or(Value::Null);
            prop_assert!(reponse_bien_formee(&json), "réponse mal formée : {}", json);
        }
    }

    #[tokio::test]
    async fn lot_de_100000_requetes_borne() {
        // exigence: BRIEF-TEST-7
        let b = Banc::nouveau();
        let c = b.connecter("alice").await;
        let une = r#"{"jsonrpc":"2.0","id":1,"method":"get_trans"}"#;
        let mut corps = String::with_capacity(100_000 * (une.len() + 1) + 2);
        corps.push('[');
        for i in 0..100_000 {
            if i > 0 {
                corps.push(',');
            }
            corps.push_str(une);
        }
        corps.push(']');
        let r = b.requete(
            "POST",
            "/jsonrpc",
            Banc::en_tetes(Some(&c)),
            corps.into_bytes(),
        );
        let reponse = b.envoyer(&r).await;
        assert!(reponse.statut < 500, "statut {}", reponse.statut);
        assert!(
            reponse.corps.len() < 64 * 1024,
            "la réponse reste bornée : {} octets",
            reponse.corps.len()
        );
        let json: Value = serde_json::from_slice(&reponse.corps).expect("réponse JSON");
        assert!(json.is_object(), "un refus, pas 100 000 réponses");
        let type_ = type_erreur(&json);
        assert!(
            type_ == "rpc.request.too_big" || type_ == "rpc.request.invalid",
            "type {type_}"
        );
        // la session n'a pas été consommée par 100 000 requêtes
        let v = b.rpc(&c, "get_trans", Value::Null).await;
        assert!(v.get("result").is_some(), "{v}");
    }
}
