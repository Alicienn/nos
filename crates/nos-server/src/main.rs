//! Point d'entrée du binaire `nos-server` pour les commandes J1.

use std::future::Future;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use nos_north::commandes::{
    aide_j2, aide_paquets, aide_services, est_commande_paquets, est_commande_service,
    est_commande_utilisateur, executer_j2, executer_paquets, executer_services,
    executer_utilisateurs,
};
use nos_north::tls::ConfigTls;
use nos_server::{assemblage::Serveur, config, observabilite};

struct TachesMeneurServeur {
    serveur: Arc<Serveur>,
}

impl nos_server::cluster::TachesMeneur for TachesMeneurServeur {
    fn conclure_intentions(
        &self,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        nos_server::cluster::RapportReprise,
                        nos_server::cluster::CategorieErreurTache,
                    >,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            self.serveur
                .reprendre_au_demarrage()
                .await
                .map(|_| nos_server::cluster::RapportReprise::default())
                .map_err(|_| nos_server::cluster::CategorieErreurTache::Reprise)
        })
    }

    fn demarrer(
        &self,
        _terme: u64,
    ) -> Pin<
        Box<dyn Future<Output = Result<(), nos_server::cluster::CategorieErreurTache>> + Send + '_>,
    > {
        Box::pin(async { Ok(()) })
    }

    fn arreter(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

struct AlarmesGrappeServeur;

impl nos_server::cluster::SignalAlarmeGrappe for AlarmesGrappeServeur {
    fn lever(&self, type_alarme: &'static str, noeud: Option<u64>, _texte: &str) {
        tracing::warn!(alarme = type_alarme, noeud, "alarme de grappe active");
    }

    fn effacer(&self, type_alarme: &'static str, noeud: Option<u64>) {
        tracing::info!(alarme = type_alarme, noeud, "alarme de grappe effacée");
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let resultat = lancer().await;
    if let Err(erreur) = observabilite::otlp_vidage_avant_sortie() {
        tracing::warn!(erreur = %erreur, "vidage OTLP avant arrêt impossible");
    }
    ExitCode::from(code_sortie(resultat))
}

fn code_sortie(resultat: anyhow::Result<u8>) -> u8 {
    match resultat {
        Ok(code) => code,
        Err(erreur) => {
            eprintln!("erreur : {erreur:#}");
            2
        }
    }
}

async fn lancer() -> anyhow::Result<u8> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let endpoint_cli = arguments
        .windows(2)
        .find_map(|paire| (paire[0] == "--otlp").then(|| paire[1].as_str()));
    let endpoint_env = std::env::var("NOS_OTLP_ENDPOINT").ok();
    observabilite::installer_avec_otlp(endpoint_cli.or(endpoint_env.as_deref()))?;
    lancer_avec(arguments).await
}

async fn lancer_avec(arguments: Vec<String>) -> anyhow::Result<u8> {
    if arguments.as_slice() == ["--version"] || arguments.as_slice() == ["-V"] {
        println!("nos-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if arguments.first().is_some_and(|a| a == "--verifier-config") {
        let Some(chemin) = arguments.get(1) else {
            anyhow::bail!("--verifier-config attend un fichier YAML");
        };
        if arguments.len() != 2 {
            anyhow::bail!("--verifier-config accepte un seul fichier YAML");
        }
        verifier_configuration_j4(std::path::Path::new(chemin))?;
        let jalon = if std::path::Path::new(chemin)
            .file_name()
            .is_some_and(|nom| nom == "j8.yaml")
        {
            "J8"
        } else if std::path::Path::new(chemin)
            .file_name()
            .is_some_and(|nom| nom == "j5.yaml")
        {
            "J5"
        } else if std::path::Path::new(chemin)
            .file_name()
            .is_some_and(|nom| nom == "j7.yaml")
        {
            "J7"
        } else {
            if std::path::Path::new(chemin)
                .file_name()
                .is_some_and(|nom| nom == "j6.yaml" || nom == "j6-pannes.yaml")
            {
                "J6"
            } else {
                "J4"
            }
        };
        println!("configuration {jalon} valide : {chemin}");
        return Ok(0);
    }
    if arguments.iter().any(|a| a == "servir") {
        servir_j4(&arguments).await?;
        return Ok(0);
    }
    let Some((configuration, commande)) = preparer_commande(&arguments)? else {
        println!("{}{}{}", aide_j2(), aide_j3(), aide_paquets());
        return Ok(0);
    };
    let j6 = est_commande_paquets(&commande);
    let service = est_commande_service(&commande);
    let configuration_serveur = configuration_pour_serveur(&configuration, service);
    let serveur = Serveur::ouvrir(&configuration_serveur)?;
    if j6
        && let (Ok(paquets), Ok(etat)) = (
            std::env::var("NOS_J6_PAQUETS"),
            std::env::var("NOS_J6_ETAT"),
        )
    {
        let chargeur = std::sync::Arc::new(nos_compat::chargeur::Chargeur::nouveau(
            nos_compat::chargeur::ConfigChargeur {
                repertoire_etat: std::path::PathBuf::from(etat),
                ..Default::default()
            },
        ));
        let mut chemins = vec![std::path::PathBuf::from(paquets)];
        if let Ok(racine_test) = std::env::var("NOS_J6_PAQUETS_TEST") {
            chemins.push(std::path::PathBuf::from(racine_test).join("base"));
        }
        chargeur
            .charger(&chemins)
            .await
            .map_err(|e| anyhow::anyhow!("chargement des paquets : {e}"))?;
        serveur.attacher_chargeur_j6(chargeur);
    }
    let _serveur_metriques = if let Some(adresse) = configuration.metriques {
        Some(observabilite::servir_metriques(adresse).await?)
    } else {
        None
    };
    let mut sortie = std::io::stdout().lock();
    let mut erreurs = std::io::stderr().lock();
    let debut_commande = std::time::Instant::now();
    let code = tokio::select! {
        code = async {
            if j6 {
                let stdin = std::io::stdin();
                let mut entree = stdin.lock();
                executer_paquets(&commande, &serveur, &mut entree, &mut sortie, &mut erreurs).await.valeur()
            } else {
                executer_commande(&commande, &serveur, &mut sortie, &mut erreurs).await
            }
        } => code,
        signal = attendre_termination() => {
            signal?;
            eprintln!("arrêt demandé ; si l'effet de la transaction est incertain, lancer `transaction reprendre`");
            130
        }
    };
    if est_transaction_mesuree(&commande) {
        observabilite::observer_transaction_j2(code == 0, debut_commande.elapsed());
    }
    if let Some(chemin) = configuration.metriques_fichier.as_ref() {
        let instances = if service {
            match serveur.instances_services_actives() {
                Ok(instances) => instances,
                Err(erreur) => {
                    tracing::warn!(erreur = %erreur, "impossible de calculer les métriques des instances de service");
                    Default::default()
                }
            }
        } else {
            Default::default()
        };
        if let Err(erreur) = observabilite::ecrire_metriques_services(chemin, &instances) {
            tracing::warn!(erreur = %erreur, "impossible d'écrire le fichier de métriques");
        }
    }
    Ok(code)
}

async fn servir_j4(arguments: &[String]) -> anyhow::Result<()> {
    use nos_north::netconf_serveur::session::{CleHote, ConfigSsh};
    use nos_north::restconf::ConfigPortes;
    use nos_north::tls::{Authentificateur, ContextePortes, LimitesPortes};
    use std::sync::{Arc, RwLock};

    #[cfg(unix)]
    let mut signal_interrupt =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut signal_terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut signal_hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!(
            "nos-server servir --config <fichier.yaml> [--donnees <dossier>] [--cache-schemas <dossier>] [--profils <dossier>] [--with-package-reload|--with-package-reload-force|--with-reload-packages]\nDémarre RESTCONF, JSON-RPC, NETCONF et CLI. Les options de rechargement sont informatives : les chemins sont relus à chaque démarrage."
        );
        return Ok(());
    }

    let debut_demarrage = std::time::Instant::now();
    let mut chemin = None;
    let mut donnees = None;
    let mut cache_schemas = None;
    let mut profils = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "servir" => index += 1,
            "--with-package-reload" | "--with-package-reload-force" | "--with-reload-packages" => {
                tracing::info!(
                    option = arguments[index],
                    "option de rechargement des paquets acceptée ; les chemins sont relus au démarrage"
                );
                index += 1;
            }
            "--config" | "--donnees" | "--cache-schemas" | "--profils" => {
                let option = arguments[index].as_str();
                let valeur = arguments
                    .get(index + 1)
                    .ok_or_else(|| anyhow::anyhow!("{option} attend une valeur"))?;
                if valeur.starts_with("--") {
                    anyhow::bail!("{option} attend une valeur");
                }
                let cible = match option {
                    "--config" => &mut chemin,
                    "--donnees" => &mut donnees,
                    "--cache-schemas" => &mut cache_schemas,
                    _ => &mut profils,
                };
                if cible.replace(std::path::PathBuf::from(valeur)).is_some() {
                    anyhow::bail!("{option} est donné deux fois");
                }
                index += 2;
            }
            option => anyhow::bail!("option inconnue pour servir : {option}"),
        }
    }
    let chemin = chemin.ok_or_else(|| anyhow::anyhow!("servir exige --config <fichier.yaml>"))?;
    match std::env::var("NCS_RELOAD_PACKAGES").as_deref() {
        Ok("true" | "force" | "false") => tracing::info!(
            "NCS_RELOAD_PACKAGES accepté ; les chemins de paquets sont relus à chaque démarrage"
        ),
        Ok(_) => tracing::warn!("NCS_RELOAD_PACKAGES contient une valeur inconnue ; ignorée"),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            tracing::warn!("NCS_RELOAD_PACKAGES n'est pas une valeur UTF-8 ; ignorée")
        }
    }
    verifier_configuration_j4(&chemin)?;
    let mut j4 = config::charger_j4(&chemin)?;
    if let Some(path) = donnees {
        j4.base.donnees = path;
    }
    if let Some(path) = cache_schemas {
        j4.base.cache_schemas = path;
    }
    if let Some(path) = profils {
        j4.base.profils = path;
    }
    config::verifier_cache_hors_depot(&j4.base.cache_schemas)?;
    let restconf = j4
        .restconf
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("portes.restconf absente"))?;
    let netconf = j4
        .netconf
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("portes.netconf absente"))?;
    let cli = j4
        .cli
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("portes.cli absente"))?;
    let metriques = match j4.metriques_j4.as_ref() {
        Some(m) if m.adresse.ip().is_loopback() => {
            Some(observabilite::servir_metriques(m.adresse).await?)
        }
        Some(_) => anyhow::bail!(
            "l'exporteur métriques distant avec TLS n'est pas disponible dans ce binaire"
        ),
        None => None,
    };
    let base = std::sync::Arc::new(Serveur::ouvrir_avec_registre(
        &j4.base,
        j4.admettre_profils_communautaires,
        &j4.niveaux_support_profils,
    )?);
    let noeud_grappe = if let Some(grappe) = &j4.j8.grappe {
        let autorite = lire_pem_j8(&grappe.autorite)?;
        let certificat = lire_pem_j8(&grappe.certificat)?;
        let cle = lire_pem_j8(&grappe.cle)?;
        let certificats = nos_store::replication::reseau::CertificatsNoeud::depuis_pem(
            &autorite,
            &certificat,
            &cle,
        )?;
        let dossier_raft = j4.base.donnees.join("raft");
        let config_grappe = nos_store::replication::ConfigGrappe {
            nom_grappe: grappe.nom.clone(),
            id_noeud: grappe.id_noeud,
            adresse: grappe.adresse.to_string(),
            pairs: grappe
                .pairs
                .iter()
                .map(|pair| nos_store::replication::PairConfigure {
                    id: pair.id,
                    adresse: pair.adresse.to_string(),
                    nom: grappe.nom.clone(),
                })
                .collect(),
            certificats,
            dossier_raft: Some(dossier_raft.clone()),
            delais: nos_store::replication::DelaisRaft {
                battement: std::time::Duration::from_millis(grappe.delais.battement_ms),
                election_min: std::time::Duration::from_millis(grappe.delais.election_min_ms),
                election_max: std::time::Duration::from_millis(grappe.delais.election_max_ms),
                delai_ecriture: std::time::Duration::from_secs(grappe.delais.ecriture_s),
                ..Default::default()
            },
            plafond_journal_octets: None,
        };
        Some(Arc::new(
            nos_server::cluster::NoeudGrappe::demarrer(
                nos_server::cluster::ConfigNoeud {
                    grappe: config_grappe,
                    protocole_max: nos_store::replication::reseau::PROTOCOLE_MAX,
                    creer: grappe.creer && !dossier_raft.exists(),
                },
                base.magasin_partage(),
                Arc::new(TachesMeneurServeur {
                    serveur: Arc::clone(&base),
                }),
                Arc::new(AlarmesGrappeServeur),
            )
            .await?,
        ))
    } else {
        base.reprendre_au_demarrage().await?;
        None
    };
    if let Some(noeud) = &noeud_grappe {
        let statut = noeud.statut();
        let role = match statut.role {
            nos_store::replication::Role::Meneur => "meneur",
            nos_store::replication::Role::Suiveur => "suiveur",
            nos_store::replication::Role::Candidat => "candidat",
            nos_store::replication::Role::Apprenant => "apprenant",
            nos_store::replication::Role::Desactive => "desactive",
        };
        observabilite::observer_grappe_role(&statut.id_noeud.to_string(), role);
        for membre in &statut.membres {
            observabilite::observer_grappe_retard(&membre.id.to_string(), membre.retard);
        }
    }
    let base_persistance = std::sync::Arc::clone(&base);
    let tache_persistance_alarmes = tokio::spawn(async move {
        let mut intervalle = tokio::time::interval(std::time::Duration::from_millis(250));
        loop {
            intervalle.tick().await;
            if base_persistance.persister_alarmes_j7().is_err() {
                tracing::warn!("échec de persistance des alarmes J7; nouvelle tentative planifiée");
            }
        }
    });
    let pont_python = if let Some(compat) = j4.compat.as_ref() {
        Some(demarrer_compat_j6(compat, &base).await?)
    } else {
        None
    };
    let suivi_relances = pont_python
        .as_ref()
        .map(|pont| surveiller_relances_python(std::sync::Arc::clone(pont)));
    let base_utilisateurs = nos_north::utilisateurs::BaseUtilisateurs::ouvrir(
        &j4.base.donnees.join("utilisateurs.json"),
    )?;
    let authentificateur = nos_north::utilisateurs::AuthentificateurLocal::try_nouveau(
        Arc::new(RwLock::new(base_utilisateurs)),
        restconf.regles_certificat.clone(),
        std::time::Duration::from_secs(j4.duree_cache_s),
        4,
    )?;
    let authentificateur: Arc<dyn Authentificateur> = Arc::new(authentificateur);
    let mut constructeur_schema = nos_yang::contexte::ConstructeurContexte::nouveau();
    let source_ncs = nos_compat::modeles_ncs::SourceModelesNcs::depuis_environnement()?;
    let mut sources_yang = std::collections::HashMap::new();
    if let Some(source_ncs) = &source_ncs {
        constructeur_schema = source_ncs
            .clone()
            .ajouter_au_constructeur(constructeur_schema)?;
        for (nom, revision) in [("tailf-common", None), ("tailf-ncs", None)] {
            let chemin = source_ncs.dossier().join(format!("{nom}.yang"));
            let metadonnees = std::fs::metadata(&chemin)
                .with_context(|| format!("lecture du fichier YANG {}", chemin.display()))?;
            if metadonnees.len() > 16 * 1024 * 1024 {
                anyhow::bail!("le fichier YANG {} dépasse 16 Mio", chemin.display());
            }
            let texte = std::fs::read_to_string(&chemin)
                .with_context(|| format!("lecture du fichier YANG {}", chemin.display()))?;
            sources_yang.insert((nom.to_owned(), revision.map(str::to_owned)), texte);
        }
    }
    let schema = constructeur_schema
        .ajouter_module_texte(
            "module nos-server { yang-version 1.1; namespace \"urn:nos:server\"; prefix ns; container system-state { config false; leaf status { type enumeration { enum running; } } leaf pending-confirmed-commits { type uint32; } } }",
            nos_yang::contexte::FormatSource::Yang,
        )?
        .compiler()?;
    let mut coeur = nos_server::assemblage::CoeurServeur::avec_sources(
        Arc::clone(&base),
        Arc::new(schema),
        sources_yang,
    );
    if let Some(valeur_nacm) = j4.j7.nacm.as_ref() {
        let nacm = nos_server::nacm_equipements::NacmEquipements::depuis_yaml(valeur_nacm)
            .map_err(|erreur| anyhow::anyhow!("configuration NACM invalide : {erreur}"))?;
        coeur = coeur.avec_nacm_equipements(nacm);
    }
    let coeur = Arc::new(coeur);
    if let Some(noeud) = &noeud_grappe {
        coeur.attacher_grappe(Arc::clone(noeud));
    }
    let mut limites = LimitesPortes::default();
    limites.taille_message_max = j4.limites.taille_max_mio.saturating_mul(1024 * 1024);
    limites.sessions_max = j4.limites.sessions_max;
    limites.requetes_par_session_max = j4.limites.requetes_par_session_jsonrpc;
    limites.inactivite_jsonrpc = std::time::Duration::from_secs(restconf.delai_session_jsonrpc_s);
    let coeur_trait: Arc<dyn nos_north::tls::Coeur> = coeur.clone();
    let contexte = Arc::new(ContextePortes::nouveau(
        coeur_trait,
        authentificateur,
        limites,
    ));
    let cles_ssh = |c: &config::SshJ4| {
        vec![CleHote {
            algorithme: "ssh-ed25519".to_owned(),
            chemin: c.cle_hote.clone(),
        }]
    };
    let configuration_portes = ConfigPortes {
        adresse_https: restconf.adresse,
        tls: {
            let mut t = ConfigTls::nouvelle(restconf.certificat.clone(), restconf.cle.clone());
            t.autorites_clients = restconf.autorite_clients.clone();
            t.exiger_certificat_client = restconf.certificat_client == "exiger";
            t.regles_nom = restconf.regles_certificat.clone();
            t.duree_cache = std::time::Duration::from_secs(j4.duree_cache_s);
            t
        },
        netconf: ConfigSsh::nouvelle(netconf.adresse, cles_ssh(netconf)),
        cli: ConfigSsh::nouvelle(cli.adresse, cles_ssh(cli)),
    };
    let portes = nos_north::restconf::demarrer_portes(&configuration_portes, contexte).await?;
    observabilite::observer_demarrage(debut_demarrage.elapsed());
    tracing::info!(https = %portes.adresse_https(), netconf = %portes.adresse_netconf(), cli = %portes.adresse_cli(), "portes J4 prêtes");
    #[cfg(unix)]
    loop {
        tokio::select! {
            _ = signal_interrupt.recv() => break,
            _ = signal_terminate.recv() => break,
            _ = signal_hangup.recv() => {
                if j4.compat.is_some() {
                    use nos_north::commandes::MoteurPaquets;
                    match base.recharger_paquets(false).await {
                        Ok(rapport) => tracing::info!(ajoutes = rapport.ajoutes, retires = rapport.retires, modifies = rapport.modifies, "rechargement des paquets demandé par SIGHUP"),
                        Err(erreur) => tracing::warn!(erreur = %erreur, "rechargement des paquets refusé"),
                    }
                } else {
                    tracing::info!("SIGHUP reçu ; aucun chargeur de paquets J6 n'est configuré");
                }
            }
        }
    }
    #[cfg(not(unix))]
    attendre_termination().await?;
    if let Some(tache) = suivi_relances {
        tache.abort();
        let _ = tache.await;
    }
    coeur.marquer_arret();
    if let Some(tache) = metriques {
        observabilite::arreter_metriques();
        let _ = tache.await;
    }
    portes.arreter().await;
    drop(coeur);
    tache_persistance_alarmes.abort();
    let _ = tache_persistance_alarmes.await;
    if base.persister_alarmes_j7().is_err() {
        tracing::warn!("vidage final des alarmes J7 impossible");
    }
    if let Some(pont) = pont_python {
        pont.arreter().await;
    }
    if let Some(noeud) = noeud_grappe {
        Arc::try_unwrap(noeud)
            .map_err(|_| anyhow::anyhow!("le nœud Raft est encore référencé à l'arrêt"))?
            .arreter()
            .await?;
    }
    Ok(())
}

fn lire_pem_j8(chemin: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    const LIMITE: u64 = 1_048_576;
    let fichier = std::fs::File::open(chemin)?;
    if fichier.metadata()?.len() > LIMITE {
        anyhow::bail!("fichier TLS de grappe supérieur à 1 Mio");
    }
    let mut octets = Vec::new();
    fichier.take(LIMITE + 1).read_to_end(&mut octets)?;
    if octets.len() as u64 > LIMITE {
        anyhow::bail!("fichier TLS de grappe supérieur à 1 Mio");
    }
    Ok(octets)
}

fn surveiller_relances_python(
    pont: std::sync::Arc<nos_compat::python_pont::PontPython>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut intervalle = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            intervalle.tick().await;
            for vm in pont.etat_vms() {
                observabilite::observer_relances_python(vm.id.nom(), u64::from(vm.relances));
            }
        }
    })
}

async fn demarrer_compat_j6(
    compat: &config::CompatJ6,
    serveur: &Serveur,
) -> anyhow::Result<std::sync::Arc<nos_compat::python_pont::PontPython>> {
    use nos_compat::chargeur::{Chargeur, ConfigChargeur};
    use nos_compat::python_pont::{ConfigPont, PontPython};
    let chargeur = std::sync::Arc::new(Chargeur::nouveau(ConfigChargeur {
        version_ncs_emulee: compat.version_ncs_emulee.clone(),
        repertoire_etat: compat.repertoire_etat.clone(),
        ..ConfigChargeur::default()
    }));
    for (identite, profil) in &compat.ned_id_profils {
        if let Some((espace, nom)) = identite.rsplit_once(':') {
            chargeur.associer_ned_id(
                nos_compat::meta_paquet::IdentiteNed::nouveau(espace, nom),
                profil,
            );
        }
    }
    chargeur
        .charger(&compat.chemins_paquets)
        .await
        .map_err(|e| anyhow::anyhow!("chargement des paquets J6 : {e}"))?;
    let site = std::process::Command::new(&compat.commande)
        .args([
            "-c",
            "import site, sys; print(sys.executable); print(site.getusersitepackages())",
        ])
        .output()
        .with_context(|| format!("recherche des dépendances Python avec {}", compat.commande))?;
    let mut configuration = ConfigPont {
        repertoire_etat: compat.repertoire_etat.clone(),
        version_ncs_emulee: compat.version_ncs_emulee.clone(),
        programme_python: compat.commande.clone(),
        delai_connexion: std::time::Duration::from_secs(compat.delais_s.connexion),
        delai_nouvelle_session: std::time::Duration::from_secs(compat.delais_s.nouvelle_session),
        delai_requete: std::time::Duration::from_secs(compat.delais_s.requete),
        delai_action: std::time::Duration::from_secs(compat.delais_s.action),
        delai_arret: std::time::Duration::from_secs(compat.delais_s.arret),
        memoire_max_mio: Some(compat.limite_memoire_mio),
        rappels_simultanes_max: compat.rappels_simultanes,
        attente_relance_initiale: std::time::Duration::from_secs(compat.relance.initiale_s),
        attente_relance_max: std::time::Duration::from_secs(compat.relance.plafond_s),
        echecs_avant_en_echec: compat.relance.echecs_avant_en_echec,
        ..ConfigPont::default()
    };
    if site.status.success()
        && let Ok(sortie) = String::from_utf8(site.stdout.clone())
        && let Some(executable) = sortie.lines().next()
    {
        let executable = std::path::PathBuf::from(executable.trim());
        if executable.is_absolute() && executable.is_file() {
            configuration.programme_python = executable.to_string_lossy().into_owned();
        }
    }
    let bibliotheque_projet =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../nos-compat/python");
    if let Ok(chemin) = std::fs::canonicalize(bibliotheque_projet)
        && chemin.is_dir()
    {
        configuration.chemins_python_pont.push(chemin);
    }
    if site.status.success()
        && let Ok(sortie) = String::from_utf8(site.stdout)
        && let Some(chemin) = sortie.lines().nth(1)
    {
        let chemin = std::path::PathBuf::from(chemin.trim());
        if chemin.is_absolute() && chemin.is_dir() {
            configuration.chemins_python_pont.push(chemin);
        }
    }
    let dependances = std::process::Command::new(&compat.commande)
        .args([
            "-c",
            "import pathlib, grpc, google.protobuf; print(pathlib.Path(grpc.__file__).parent.parent); print(pathlib.Path(google.protobuf.__file__).parent.parent)",
        ])
        .output();
    if let Ok(sortie) = dependances
        && sortie.status.success()
        && let Ok(chemins) = String::from_utf8(sortie.stdout)
    {
        for chemin in chemins.lines() {
            let chemin = std::path::PathBuf::from(chemin.trim());
            if chemin.is_absolute()
                && chemin.is_dir()
                && let Ok(chemin) = std::fs::canonicalize(chemin)
                && !configuration.chemins_python_pont.contains(&chemin)
            {
                configuration.chemins_python_pont.push(chemin);
            }
        }
    }
    std::fs::create_dir_all(&compat.repertoire_etat).with_context(|| {
        format!(
            "création du répertoire d'état J6 {}",
            compat.repertoire_etat.display()
        )
    })?;
    let pont = std::sync::Arc::new(
        PontPython::demarrer(configuration)
            .await
            .map_err(|e| anyhow::anyhow!("démarrage du pont Python J6 : {e}"))?,
    );
    for definition in chargeur.definitions_vm() {
        pont.lancer_vm(definition)
            .await
            .map_err(|e| anyhow::anyhow!("démarrage d'une VM Python : {e}"))?;
    }
    for point in pont.points_enregistres() {
        let rappel = pont.rappel_pour(&point.point);
        serveur.enregistrer_rappel_externe(&point.point, rappel)?;
    }
    for etat in chargeur.etat() {
        observabilite::observer_paquet_etat(&etat.nom, etat.statut.texte());
    }
    serveur.attacher_j6(chargeur, std::sync::Arc::clone(&pont));
    tracing::info!("paquets J6 chargés et VM Python démarrées");
    Ok(pont)
}

fn verifier_configuration_j4(chemin: &std::path::Path) -> anyhow::Result<()> {
    let configuration = config::charger_j4(chemin)?;
    if configuration
        .metriques_j4
        .as_ref()
        .is_some_and(|m| !m.adresse.ip().is_loopback())
    {
        anyhow::bail!(
            "l'exporteur métriques distant avec TLS n'est pas disponible dans ce binaire"
        );
    }
    let restconf = configuration.restconf.as_ref().ok_or_else(|| {
        anyhow::anyhow!("portes.restconf est obligatoire pour valider le serveur J4")
    })?;
    let mut tls = ConfigTls::nouvelle(restconf.certificat.clone(), restconf.cle.clone());
    tls.autorites_clients = restconf.autorite_clients.clone();
    tls.exiger_certificat_client = restconf.certificat_client == "exiger";
    tls.regles_nom = restconf.regles_certificat.clone();
    tls.duree_cache = std::time::Duration::from_secs(configuration.duree_cache_s);
    if restconf.certificat_client != "non" && tls.autorites_clients.is_none() {
        anyhow::bail!(
            "portes.restconf.autorite_clients est obligatoire si les certificats clients sont activés"
        );
    }
    nos_north::tls::config_serveur(&tls)
        .map_err(|e| anyhow::anyhow!("validation TLS HTTPS : {e}"))?;
    for (nom, porte) in [
        ("netconf", configuration.netconf.as_ref()),
        ("cli", configuration.cli.as_ref()),
    ] {
        let Some(porte) = porte else {
            anyhow::bail!("portes.{nom} est obligatoire pour le serveur J4");
        };
        if !porte.cle_hote.is_file() {
            anyhow::bail!(
                "portes.{nom}.cle_hote introuvable : {}",
                porte.cle_hote.display()
            );
        }
    }
    if let Some(compat) = &configuration.compat {
        for chemin in &compat.chemins_paquets {
            if !chemin.exists() {
                anyhow::bail!("compat.chemins_paquets introuvable : {}", chemin.display());
            }
        }
    }
    if let Some(grappe) = &configuration.j8.grappe {
        for (nom, fichier) in [
            ("grappe.certificat", &grappe.certificat),
            ("grappe.cle", &grappe.cle),
            ("grappe.autorite", &grappe.autorite),
        ] {
            if !fichier.is_file() {
                anyhow::bail!("{nom} introuvable : {}", fichier.display());
            }
        }
        let autorite = lire_fichier_tls_borne(&grappe.autorite, "autorité")?;
        let certificat = lire_fichier_tls_borne(&grappe.certificat, "certificat")?;
        let cle = lire_fichier_tls_borne(&grappe.cle, "clé")?;
        nos_store::replication::reseau::CertificatsNoeud::depuis_pem(&autorite, &certificat, &cle)
            .map_err(|_| anyhow::anyhow!("certificat, clé ou autorité TLS de grappe invalide"))?;
    }
    Ok(())
}

fn lire_fichier_tls_borne(chemin: &std::path::Path, nature: &str) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    const LIMITE: u64 = 1_048_576;
    let fichier = std::fs::File::open(chemin)
        .map_err(|_| anyhow::anyhow!("ouverture du {nature} TLS de grappe impossible"))?;
    if fichier.metadata()?.len() > LIMITE {
        anyhow::bail!("fichier {nature} TLS de grappe supérieur à 1 Mio");
    }
    let mut contenu = Vec::new();
    fichier.take(LIMITE + 1).read_to_end(&mut contenu)?;
    if contenu.len() as u64 > LIMITE {
        anyhow::bail!("fichier {nature} TLS de grappe supérieur à 1 Mio");
    }
    Ok(contenu)
}

fn preparer_commande(
    arguments: &[String],
) -> anyhow::Result<Option<(config::Configuration, Vec<String>)>> {
    if aide_seule(arguments) {
        return Ok(None);
    }
    let (configuration, commande) = config::charger_j2(arguments)?;
    if configuration.otlp.is_some() && aide_seule(&commande) {
        anyhow::bail!("--otlp ne s'applique pas à une commande d'aide");
    }
    if aide_seule(&commande) {
        return Ok(None);
    }
    Ok(Some((configuration, commande)))
}

fn aide_seule(arguments: &[String]) -> bool {
    matches!(
        arguments.first().map(String::as_str),
        Some("--help" | "-h" | "aide")
    ) && arguments.len() == 1
}

fn configuration_pour_serveur(
    configuration: &config::Configuration,
    service: bool,
) -> config::Configuration {
    let mut resultat = configuration.clone();
    if !service {
        resultat.paquets = None;
        resultat.substitut = None;
    }
    resultat
}

fn est_transaction_mesuree(commande: &[String]) -> bool {
    matches!(commande.first().map(String::as_str), Some("transaction"))
        && matches!(
            commande.get(1).map(String::as_str),
            Some("plan" | "appliquer")
        )
}

async fn executer_commande(
    commande: &[String],
    serveur: &Serveur,
    sortie: &mut impl std::io::Write,
    erreurs: &mut impl std::io::Write,
) -> u8 {
    if est_commande_utilisateur(commande) {
        let stdin = std::io::stdin();
        let mut entree = stdin.lock();
        executer_utilisateurs(commande, serveur, &mut entree, sortie, erreurs)
            .await
            .valeur()
    } else if est_commande_service(commande) {
        let operation = commande.get(1).map(String::as_str).unwrap_or("aide");
        let point = commande.get(2).map(String::as_str).unwrap_or("-");
        let span = observabilite::span_service(operation, point);
        use tracing::Instrument;
        async {
            executer_services(commande, serveur, sortie, erreurs)
                .await
                .valeur()
        }
        .instrument(span)
        .await
    } else {
        executer_j2(commande, serveur, sortie, erreurs)
            .await
            .valeur()
    }
}

fn aide_j3() -> String {
    format!(
        "\nOptions J3 :\n  --paquets <dossier>   Charger les paquets de services au démarrage\n  --substitut <fichier> Charger le substitut déclaratif de services\n\n{}",
        aide_services()
    )
}

async fn attendre_termination() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            resultat = tokio::signal::ctrl_c() => resultat?,
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn args(elements: &[&str]) -> Vec<String> {
        elements
            .iter()
            .map(|element| (*element).to_owned())
            .collect()
    }

    #[test]
    fn aide_est_reconnue_seulement_seule() {
        assert!(aide_seule(&args(&["--help"])));
        assert!(aide_seule(&args(&["-h"])));
        assert!(aide_seule(&args(&["aide"])));
        assert!(!aide_seule(&args(&["--help", "service"])));
        assert!(!aide_seule(&[]));
        let texte = aide_j3();
        assert!(texte.contains("--paquets"));
        assert!(texte.contains("service re-deploy"));
    }

    #[test]
    fn preparation_lit_les_options_et_propage_les_erreurs_de_configuration() {
        let chemin = std::env::temp_dir().join(format!("nos-main-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&chemin);
        std::fs::create_dir_all(&chemin).expect("dossier temporaire créé");
        let options = args(&[
            "--paquets",
            chemin.to_str().expect("chemin UTF-8"),
            "--donnees",
            "/tmp/nos-main-data",
            "service",
            "lister",
        ]);
        let Some((configuration, commande)) = preparer_commande(&options).expect("options valides")
        else {
            panic!("une commande service doit continuer le démarrage");
        };
        assert_eq!(configuration.paquets, Some(chemin.clone()));
        assert_eq!(configuration.donnees, PathBuf::from("/tmp/nos-main-data"));
        assert_eq!(commande, args(&["service", "lister"]));
        assert!(preparer_commande(&args(&["--paquets"])).is_err());
        assert!(
            preparer_commande(&args(&["--otlp", "https://collector.example", "aide"])).is_err()
        );
        assert!(
            preparer_commande(&args(&["--help"]))
                .expect("aide avant configuration")
                .is_none()
        );
        assert!(
            preparer_commande(&args(&["--donnees", "/tmp/nos-main-help", "aide"]))
                .expect("aide après configuration")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(chemin);
    }

    #[test]
    fn choix_de_configuration_et_mesure_de_commande_respectent_le_type_de_commande() {
        let configuration = config::Configuration {
            paquets: Some(PathBuf::from("paquets")),
            substitut: Some(PathBuf::from("substitut.yaml")),
            ..config::Configuration::default()
        };
        let services = configuration_pour_serveur(&configuration, true);
        assert_eq!(services.paquets, configuration.paquets);
        assert_eq!(services.substitut, configuration.substitut);
        let j2 = configuration_pour_serveur(&configuration, false);
        assert_eq!(j2.paquets, None);
        assert_eq!(j2.substitut, None);
        assert!(est_transaction_mesuree(&args(&["transaction", "plan"])));
        assert!(est_transaction_mesuree(&args(&[
            "transaction",
            "appliquer",
            "1"
        ])));
        assert!(!est_transaction_mesuree(&args(&["transaction", "lister"])));
        assert!(!est_transaction_mesuree(&args(&["service", "lister"])));
    }

    #[test]
    fn resultat_de_lancement_devient_le_code_de_processus_attendu() {
        assert_eq!(code_sortie(Ok(0)), 0);
        assert_eq!(code_sortie(Ok(130)), 130);
        assert_eq!(code_sortie(Err(anyhow::anyhow!("échec config"))), 2);
    }

    #[tokio::test]
    async fn demarre_service_lister_sans_paquets() {
        let racine = std::env::temp_dir().join(format!("nos-main-lister-{}", std::process::id()));
        let paquets = racine.join("paquets");
        let profils = racine.join("profils");
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&paquets).expect("dossier de paquets vide créé");
        std::fs::create_dir_all(&profils).expect("dossier de profils vide créé");
        let arguments = args(&[
            "--donnees",
            racine.join("donnees").to_str().expect("chemin UTF-8"),
            "--cache-schemas",
            racine.join("cache").to_str().expect("chemin UTF-8"),
            "--profils",
            profils.to_str().expect("chemin UTF-8"),
            "--paquets",
            paquets.to_str().expect("chemin UTF-8"),
            "service",
            "lister",
        ]);
        let resultat = lancer_avec(arguments).await;
        assert_eq!(resultat.expect("le démarrage sans paquet réussit"), 0);
        let _ = std::fs::remove_dir_all(racine);
    }

    #[tokio::test]
    async fn commandes_ecrivent_les_metriques_et_routent_j2() {
        let racine = std::env::temp_dir().join(format!("nos-main-metrics-{}", std::process::id()));
        let profils = racine.join("profils");
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&profils).expect("dossier de profils vide créé");
        let metriques = racine.join("metrics.prom");
        let base = [
            "--donnees".to_owned(),
            racine.join("donnees").to_string_lossy().into_owned(),
            "--cache-schemas".to_owned(),
            racine.join("cache").to_string_lossy().into_owned(),
            "--profils".to_owned(),
            profils.to_string_lossy().into_owned(),
            "--metriques-fichier".to_owned(),
            metriques.to_string_lossy().into_owned(),
        ];
        let mut service = base.to_vec();
        service.extend(args(&["--metriques", "127.0.0.1:0", "service", "lister"]));
        assert_eq!(
            lancer_avec(service).await.expect("service lister exécuté"),
            0
        );
        let texte = std::fs::read_to_string(&metriques).expect("fichier de métriques service créé");
        assert!(texte.contains("nos_transactions_total"));
        assert!(!texte.contains("nos_services_instances_actives"));

        let mut transaction = base.to_vec();
        transaction.extend(args(&["transaction", "plan"]));
        let code = lancer_avec(transaction)
            .await
            .expect("une commande transaction invalide renvoie un code");
        assert_ne!(code, 0);
        let texte = std::fs::read_to_string(&metriques).expect("fichier J2 réécrit");
        assert!(texte.contains("nos_transactions_total"));
        let _ = std::fs::remove_dir_all(racine);
    }

    #[test]
    fn sous_commandes_grappe_et_mise_a_jour_analysees() {
        let statut = args(&["grappe", "statut"]);
        let lancement = args(&["mise-a-jour", "lancer", "--version", "2"]);
        assert!(nos_north::commandes::analyser_arguments_j8(&statut).is_ok());
        assert!(nos_north::commandes::analyser_arguments_j8(&lancement).is_ok());
    }
}
