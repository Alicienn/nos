//! Options de démarrage et chemins utilisés par le serveur J1.

use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use nos_north::commandes::{OptionsGlobalesJ2, separer_globales_j2};

/// Chemins effectifs du serveur après application des options et variables d'environnement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// Répertoire du magasin NOS.
    pub donnees: PathBuf,
    /// Cache des modèles YANG, obligatoirement extérieur au dépôt.
    pub cache_schemas: PathBuf,
    /// Répertoire contenant les profils d'équipement.
    pub profils: PathBuf,
    /// Délais et parallélisme appliqués aux transactions J2.
    pub transactions: ReglagesServeur,
    /// Endpoint OTLP configuré, réservé pour l'export lorsqu'un SDK est disponible.
    pub otlp: Option<String>,
    /// Adresse locale du serveur Prometheus demandé.
    pub metriques: Option<SocketAddr>,
    /// Destination Prometheus textfile.
    pub metriques_fichier: Option<PathBuf>,
    /// Dossier de paquets NSO chargé au démarrage.
    pub paquets: Option<PathBuf>,
    /// Fichier du substitut déclaratif chargé au démarrage.
    pub substitut: Option<PathBuf>,
}

/// Réglages J2 résolus avec la priorité option, variable d'environnement, défaut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglagesServeur {
    /// Délai de préparation par équipement.
    pub delai_preparation: Duration,
    /// Délai de décision.
    pub delai_decision: Duration,
    /// Délai de confirmation.
    pub delai_confirmation: Duration,
    /// Nombre maximal de préparations simultanées.
    pub parallelisme: usize,
    /// Délai d'acquisition des verrous.
    pub delai_verrou: Duration,
}

impl Default for ReglagesServeur {
    fn default() -> Self {
        Self {
            delai_preparation: Duration::from_secs(30),
            delai_decision: Duration::from_secs(120),
            delai_confirmation: Duration::from_secs(600),
            parallelisme: 16,
            delai_verrou: Duration::from_secs(30),
        }
    }
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            donnees: PathBuf::from("./nos-donnees"),
            cache_schemas: PathBuf::from("./cache/nos/schemas"),
            profils: PathBuf::from("./profils"),
            transactions: ReglagesServeur::default(),
            otlp: None,
            metriques: None,
            metriques_fichier: None,
            paquets: None,
            substitut: None,
        }
    }
}

/// Analyse les arguments globaux et résout chaque dossier selon option, variable, défaut.
///
/// Entrée : `args`, les arguments de la ligne de commande (sans le nom du binaire).
/// Sortie : la [`Configuration`] résolue et la tranche des arguments restants (la commande).
/// Erreurs : option globale mal formée ou dossier `--cache-schemas` situé à l'intérieur du dépôt git.
///
/// ```no_run
/// use nos_server::config::charger;
///
/// let args = vec!["--donnees".to_owned(), "/tmp/nos-d".to_owned(), "aide".to_owned()];
/// let Ok((cfg, reste)) = charger(&args) else { return; };
/// assert_eq!(reste, &["aide".to_owned()]);
/// ```
pub fn charger(args: &[String]) -> Result<(Configuration, &[String])> {
    let (globales, reste) = separer_globales_j2(args).context("analyse des options globales J2")?;
    let configuration = depuis_globales(&globales, |nom| env::var_os(nom))?;
    Ok((configuration, reste))
}

/// Analyse les options globales J2, y compris les réglages d'observabilité propres au serveur.
pub fn charger_j2(args: &[String]) -> Result<(Configuration, Vec<String>)> {
    let mut globales_j2 = Vec::new();
    let mut globales_base = Vec::new();
    let mut commande = Vec::new();
    let mut metriques_cli = None;
    let mut otlp_cli = None;
    let mut paquets_cli = None;
    let mut substitut_cli = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--metriques"
            | "--otlp"
            | "--delai-preparation"
            | "--delai-decision"
            | "--delai-confirmation"
            | "--delai-verrou"
            | "--parallelisme"
            | "--metriques-fichier"
            | "--paquets"
            | "--substitut"
            | "--config"
            | "--donnees"
            | "--cache-schemas"
            | "--profils" => {
                let option = args[i].as_str();
                let valeur = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow::anyhow!("l'option {option} attend une valeur"))?;
                if valeur.starts_with("--") {
                    anyhow::bail!("l'option {option} attend une valeur");
                }
                if option == "--metriques" {
                    if metriques_cli.is_some() {
                        anyhow::bail!("l'option --metriques est donnée deux fois");
                    }
                    metriques_cli = Some(
                        valeur
                            .parse::<SocketAddr>()
                            .with_context(|| "--metriques attend une adresse IP:port")?,
                    );
                } else if option == "--otlp" {
                    if otlp_cli.is_some() {
                        anyhow::bail!("l'option --otlp est donnée deux fois");
                    }
                    verifier_url_otlp(valeur)?;
                    otlp_cli = Some(valeur.clone());
                } else if option == "--paquets" {
                    if paquets_cli.replace(PathBuf::from(valeur)).is_some() {
                        anyhow::bail!("l'option --paquets est donnée deux fois");
                    }
                } else if option == "--substitut" {
                    if substitut_cli.replace(PathBuf::from(valeur)).is_some() {
                        anyhow::bail!("l'option --substitut est donnée deux fois");
                    }
                } else if matches!(
                    option,
                    "--config" | "--donnees" | "--cache-schemas" | "--profils"
                ) {
                    globales_base.push(option.to_owned());
                    globales_base.push(valeur.clone());
                } else {
                    globales_j2.push(option.to_owned());
                    globales_j2.push(valeur.clone());
                }
                i += 2;
            }
            _ => {
                commande.extend_from_slice(&args[i..]);
                break;
            }
        }
    }
    globales_j2.extend(globales_base);
    globales_j2.extend(commande);
    let (globales, reste) =
        separer_globales_j2(&globales_j2).context("analyse des options globales J2")?;
    let mut configuration = depuis_globales(&globales, |nom| env::var_os(nom))?;
    if let Some(adresse) = metriques_cli {
        configuration.metriques = Some(verifier_adresse_locale(adresse)?);
    }
    if let Some(endpoint) = otlp_cli {
        configuration.otlp = Some(endpoint);
    }
    configuration.paquets = paquets_cli.or_else(|| env::var_os("NOS_PAQUETS").map(PathBuf::from));
    configuration.substitut = substitut_cli.or_else(|| {
        env::var_os("NOS_SUBSTITUT").map(PathBuf::from).or_else(|| {
            let chemin = PathBuf::from("exemples/l3vpn-j3/substitut.yaml");
            (configuration.paquets.is_some() && chemin.is_file()).then_some(chemin)
        })
    });
    if let Some(dossier) = configuration.paquets.as_deref() {
        let metadata = std::fs::metadata(dossier)
            .with_context(|| format!("lecture du dossier --paquets {}", dossier.display()))?;
        if !metadata.is_dir() {
            anyhow::bail!("--paquets doit désigner un dossier : {}", dossier.display());
        }
        std::fs::read_dir(dossier)
            .with_context(|| format!("dossier --paquets illisible : {}", dossier.display()))?;
    }
    Ok((configuration, reste.to_vec()))
}

fn depuis_globales<F>(globales: &OptionsGlobalesJ2, mut variable: F) -> Result<Configuration>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let donnees = choisir(
        &globales.base.donnees,
        variable("NOS_DONNEES"),
        "./nos-donnees",
    );
    let profils = choisir(&globales.base.profils, variable("NOS_PROFILS"), "./profils");
    let cache_schemas = if let Some(option) = &globales.base.cache_schemas {
        option.clone()
    } else if let Some(valeur) = variable("NOS_CACHE_SCHEMAS") {
        PathBuf::from(valeur)
    } else {
        cache_par_defaut(&mut variable)?
    };
    verifier_cache_hors_depot(&cache_schemas)?;
    let transactions = ReglagesServeur {
        delai_preparation: choisir_duree(
            globales.delai_preparation,
            variable("NOS_DELAI_PREPARATION"),
            30,
            "NOS_DELAI_PREPARATION",
        )?,
        delai_decision: choisir_duree(
            globales.delai_decision,
            variable("NOS_DELAI_DECISION"),
            120,
            "NOS_DELAI_DECISION",
        )?,
        delai_confirmation: choisir_duree(
            globales.delai_confirmation,
            variable("NOS_DELAI_CONFIRMATION"),
            600,
            "NOS_DELAI_CONFIRMATION",
        )?,
        parallelisme: choisir_usize(
            globales.parallelisme,
            variable("NOS_PARALLELISME"),
            16,
            "NOS_PARALLELISME",
        )?,
        delai_verrou: choisir_duree(
            globales.delai_verrou,
            variable("NOS_DELAI_VERROU"),
            30,
            "NOS_DELAI_VERROU",
        )?,
    };
    let metriques = variable("NOS_METRIQUES")
        .map(|v| {
            v.to_string_lossy()
                .parse::<SocketAddr>()
                .context("NOS_METRIQUES doit être une adresse IP:port")
        })
        .transpose()?
        .map(verifier_adresse_locale)
        .transpose()?;
    let metriques_fichier = globales
        .metriques_fichier
        .clone()
        .or_else(|| variable("NOS_METRIQUES_FICHIER").map(PathBuf::from));
    let otlp = otlp_endpoint(variable("NOS_OTLP_ENDPOINT"))?;
    Ok(Configuration {
        donnees,
        cache_schemas,
        profils,
        transactions,
        otlp,
        metriques,
        metriques_fichier,
        paquets: None,
        substitut: PathBuf::from("exemples/l3vpn-j3/substitut.yaml")
            .is_file()
            .then(|| PathBuf::from("exemples/l3vpn-j3/substitut.yaml")),
    })
}

fn otlp_endpoint(valeur: Option<std::ffi::OsString>) -> Result<Option<String>> {
    let Some(valeur) = valeur else {
        return Ok(None);
    };
    let texte = valeur.to_string_lossy().into_owned();
    verifier_url_otlp(&texte)?;
    Ok(Some(texte))
}

fn verifier_url_otlp(valeur: &str) -> Result<()> {
    if valeur.starts_with("http://") || valeur.starts_with("https://") {
        Ok(())
    } else {
        bail!("endpoint OTLP invalide « {valeur} » : http:// ou https:// attendu")
    }
}

fn choisir_duree(
    option: Option<Duration>,
    env: Option<std::ffi::OsString>,
    defaut: u64,
    nom: &str,
) -> Result<Duration> {
    if let Some(option) = option {
        return Ok(option);
    }
    let Some(valeur) = env else {
        return Ok(Duration::from_secs(defaut));
    };
    let texte = valeur.to_string_lossy();
    let secondes = texte
        .parse::<u64>()
        .with_context(|| format!("{nom} doit être un entier de secondes"))?;
    if secondes == 0 {
        bail!("{nom} doit être supérieur à zéro");
    }
    Ok(Duration::from_secs(secondes))
}

fn choisir_usize(
    option: Option<usize>,
    env: Option<std::ffi::OsString>,
    defaut: usize,
    nom: &str,
) -> Result<usize> {
    if let Some(option) = option {
        return Ok(option);
    }
    let Some(valeur) = env else {
        return Ok(defaut);
    };
    let texte = valeur.to_string_lossy();
    let n = texte
        .parse::<usize>()
        .with_context(|| format!("{nom} doit être un entier de 1 à 1024"))?;
    if !(1..=1024).contains(&n) {
        bail!("{nom} doit être un entier de 1 à 1024");
    }
    Ok(n)
}

fn verifier_adresse_locale(adresse: SocketAddr) -> Result<SocketAddr> {
    if adresse.ip().is_loopback() {
        Ok(adresse)
    } else {
        bail!(
            "adresse de métriques refusée : seule une adresse locale (127.0.0.1 ou ::1) est autorisée en J2"
        )
    }
}

fn choisir(
    option: &Option<PathBuf>,
    variable: Option<std::ffi::OsString>,
    defaut: impl AsRef<Path>,
) -> PathBuf {
    option
        .clone()
        .or_else(|| variable.map(PathBuf::from))
        .unwrap_or_else(|| defaut.as_ref().to_path_buf())
}

fn cache_par_defaut<F>(variable: &mut F) -> Result<PathBuf>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    if let Some(xdg) = variable("XDG_CACHE_HOME") {
        return Ok(PathBuf::from(xdg).join("nos/schemas"));
    }
    if let Some(home) = variable("HOME") {
        return Ok(PathBuf::from(home).join(".cache/nos/schemas"));
    }
    bail!("impossible de choisir le cache des schémas : XDG_CACHE_HOME et HOME ne sont pas définis")
}

fn verifier_cache_hors_depot(chemin: &Path) -> Result<()> {
    let absolu = if chemin.is_absolute() {
        chemin.to_path_buf()
    } else {
        env::current_dir()?.join(chemin)
    };
    for dossier in absolu.ancestors() {
        if dossier.join(".git").exists() && dossier.join("crates").is_dir() {
            bail!(
                "cache de schémas refusé dans le dépôt git {} : choisir un dossier extérieur",
                dossier.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_north::commandes::OptionsGlobales;
    use std::collections::HashMap;

    fn env_map<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl FnMut(&str) -> Option<std::ffi::OsString> + 'a {
        let map: HashMap<_, _> = pairs.iter().copied().collect();
        move |key| map.get(key).map(std::ffi::OsString::from)
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn option_variable_defaut_pour_les_trois_dossiers() {
        let options = OptionsGlobalesJ2 {
            base: OptionsGlobales {
                donnees: Some("option-data".into()),
                cache_schemas: Some("/tmp/option-cache".into()),
                profils: Some("option-profils".into()),
                ..OptionsGlobales::default()
            },
            delai_preparation: Some(Duration::from_secs(3)),
            delai_decision: Some(Duration::from_secs(13)),
            delai_confirmation: Some(Duration::from_secs(60)),
            parallelisme: Some(2),
            delai_verrou: Some(Duration::from_secs(4)),
            ..OptionsGlobalesJ2::default()
        };
        let config = depuis_globales(
            &options,
            env_map(&[
                ("NOS_DONNEES", "env-data"),
                ("NOS_CACHE_SCHEMAS", "/tmp/cache"),
                ("NOS_PROFILS", "env-profils"),
                ("NOS_DELAI_PREPARATION", "7"),
                ("NOS_DELAI_DECISION", "70"),
                ("NOS_DELAI_CONFIRMATION", "90"),
                ("NOS_PARALLELISME", "3"),
                ("NOS_DELAI_VERROU", "8"),
                ("HOME", "/tmp/home"),
            ]),
        )
        .expect("configuration valide");
        assert_eq!(config.donnees, PathBuf::from("option-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/option-cache"));
        assert_eq!(config.profils, PathBuf::from("option-profils"));
        assert_eq!(
            config.transactions.delai_preparation,
            Duration::from_secs(3)
        );
        assert_eq!(config.transactions.delai_decision, Duration::from_secs(13));
        assert_eq!(
            config.transactions.delai_confirmation,
            Duration::from_secs(60)
        );
        assert_eq!(config.transactions.parallelisme, 2);
        assert_eq!(config.transactions.delai_verrou, Duration::from_secs(4));
        let options = OptionsGlobalesJ2::default();
        let config = depuis_globales(
            &options,
            env_map(&[
                ("NOS_DONNEES", "env-data"),
                ("NOS_CACHE_SCHEMAS", "/tmp/cache"),
                ("NOS_PROFILS", "env-profils"),
                ("NOS_DELAI_PREPARATION", "7"),
                ("NOS_DELAI_DECISION", "70"),
                ("NOS_DELAI_CONFIRMATION", "90"),
                ("NOS_PARALLELISME", "3"),
                ("NOS_DELAI_VERROU", "8"),
                ("HOME", "/tmp/home"),
            ]),
        )
        .expect("variables valides");
        assert_eq!(config.donnees, PathBuf::from("env-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/cache"));
        assert_eq!(config.profils, PathBuf::from("env-profils"));
        assert_eq!(
            config.transactions.delai_preparation,
            Duration::from_secs(7)
        );
        assert_eq!(config.transactions.delai_decision, Duration::from_secs(70));
        assert_eq!(
            config.transactions.delai_confirmation,
            Duration::from_secs(90)
        );
        assert_eq!(config.transactions.parallelisme, 3);
        assert_eq!(config.transactions.delai_verrou, Duration::from_secs(8));
        let config = depuis_globales(
            &OptionsGlobalesJ2::default(),
            env_map(&[("HOME", "/tmp/home")]),
        )
        .expect("défauts valides");
        assert_eq!(config.donnees, PathBuf::from("./nos-donnees"));
        assert_eq!(config.profils, PathBuf::from("./profils"));
        assert_eq!(
            config.transactions.delai_preparation,
            Duration::from_secs(30)
        );
        assert_eq!(config.transactions.delai_decision, Duration::from_secs(120));
        assert_eq!(
            config.transactions.delai_confirmation,
            Duration::from_secs(600)
        );
        assert_eq!(config.transactions.parallelisme, 16);
        assert_eq!(config.transactions.delai_verrou, Duration::from_secs(30));
        assert_eq!(
            config.cache_schemas,
            PathBuf::from("/tmp/home/.cache/nos/schemas")
        );
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn cache_dans_depot_refuse() {
        let base = env::current_dir().expect("répertoire courant");
        let erreur = verifier_cache_hors_depot(&base.join("crates/nos-yang"))
            .expect_err("cache sous dépôt refusé");
        assert!(erreur.to_string().contains("dépôt git"));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn adresse_metriques_limitee_a_loopback() {
        assert!(verifier_adresse_locale("127.0.0.1:0".parse().expect("adresse valide")).is_ok());
        assert!(verifier_adresse_locale("[::1]:9464".parse().expect("adresse valide")).is_ok());
        assert!(verifier_adresse_locale("0.0.0.0:9464".parse().expect("adresse valide")).is_err());
        assert!(
            verifier_adresse_locale("192.0.2.1:9464".parse().expect("adresse valide")).is_err()
        );
    }

    // exigence: BRIEF-TECH-15
    #[test]
    fn endpoint_otlp_invalide_cite_la_valeur() {
        let erreur = verifier_url_otlp("pas-une-url").expect_err("URL invalide refusée");
        assert!(erreur.to_string().contains("pas-une-url"));
    }

    #[test]
    fn options_paquets_substitut_et_erreurs_de_reglages_sont_couvertes() {
        let dossier_test =
            std::env::temp_dir().join(format!("nos-config-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier_test);
        std::fs::create_dir_all(dossier_test.join("pkgs")).expect("dossier paquets créé");
        let args = [
            "--paquets",
            dossier_test.join("pkgs").to_str().expect("chemin UTF-8"),
            "--substitut",
            "s.yaml",
            "--donnees",
            "db",
            "service",
            "lister",
        ]
        .map(str::to_owned);
        let (config, commande) = charger_j2(&args).expect("options J3 analysées");
        assert_eq!(config.paquets, Some(dossier_test.join("pkgs")));
        assert_eq!(config.substitut, Some(PathBuf::from("s.yaml")));
        assert_eq!(config.donnees, PathBuf::from("db"));
        assert_eq!(commande, vec!["service", "lister"]);
        for args in [
            vec!["--paquets".to_owned()],
            vec![
                "--paquets".to_owned(),
                "a".to_owned(),
                "--paquets".to_owned(),
                "b".to_owned(),
            ],
            vec![
                "--substitut".to_owned(),
                "a".to_owned(),
                "--substitut".to_owned(),
                "b".to_owned(),
            ],
            vec!["--donnees".to_owned(), "--profils".to_owned()],
            vec![
                "--metriques".to_owned(),
                "127.0.0.1:0".to_owned(),
                "--metriques".to_owned(),
                "127.0.0.1:1".to_owned(),
            ],
            vec!["--metriques".to_owned(), "0.0.0.0:9464".to_owned()],
        ] {
            assert!(charger_j2(&args).is_err());
        }
        assert!(
            charger_j2(&[
                String::from("--paquets"),
                dossier_test.join("absent").to_string_lossy().into_owned(),
            ])
            .is_err()
        );
        let fichier = dossier_test.join("pas-un-dossier");
        std::fs::write(&fichier, "contenu").expect("fichier temporaire créé");
        assert!(
            charger_j2(&[
                String::from("--paquets"),
                fichier.to_string_lossy().into_owned()
            ])
            .is_err()
        );
        let (avec_j2, _) = charger_j2(&[
            String::from("--parallelisme"),
            String::from("3"),
            String::from("service"),
            String::from("lister"),
        ])
        .expect("option J2 transmise au parseur global");
        assert_eq!(avec_j2.transactions.parallelisme, 3);
        assert!(
            charger_j2(&[
                String::from("--otlp"),
                String::from("https://collector.example"),
                String::from("--otlp"),
                String::from("https://collector.example"),
            ])
            .is_err()
        );
        let _ = std::fs::remove_dir_all(dossier_test);
        let globales = OptionsGlobalesJ2::default();
        for (nom, valeur) in [
            ("NOS_DELAI_PREPARATION", "0"),
            ("NOS_DELAI_DECISION", "x"),
            ("NOS_DELAI_CONFIRMATION", "-1"),
            ("NOS_DELAI_VERROU", "0"),
            ("NOS_PARALLELISME", "1025"),
        ] {
            assert!(
                depuis_globales(&globales, env_map(&[(nom, valeur), ("HOME", "/tmp/home")]))
                    .is_err()
            );
        }
        assert!(cache_par_defaut(&mut env_map(&[])).is_err());
        assert_eq!(
            cache_par_defaut(&mut env_map(&[("XDG_CACHE_HOME", "/cache")])).expect("XDG accepté"),
            PathBuf::from("/cache/nos/schemas")
        );
        assert!(otlp_endpoint(Some("file:///secret".into())).is_err());
        assert_eq!(
            otlp_endpoint(Some("https://collector.example".into()))
                .expect("URL https acceptée")
                .as_deref(),
            Some("https://collector.example")
        );
        assert!(
            depuis_globales(
                &globales,
                env_map(&[("NOS_METRIQUES", "host:9464"), ("HOME", "/tmp/home")])
            )
            .is_err()
        );
    }

    #[test]
    fn charger_retourne_les_arguments_de_commande_apres_les_options_globales() {
        let racine =
            std::env::temp_dir().join(format!("nos-config-charger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&racine).expect("dossier temporaire créé");
        let args = [
            "--donnees".to_owned(),
            racine.join("donnees").to_string_lossy().into_owned(),
            "--cache-schemas".to_owned(),
            racine.join("cache").to_string_lossy().into_owned(),
            "--profils".to_owned(),
            "profils".to_owned(),
            "service".to_owned(),
            "lister".to_owned(),
        ];
        let (configuration, reste) = charger(&args).expect("options globales valides");
        assert_eq!(configuration.donnees, racine.join("donnees"));
        assert_eq!(reste, &["service".to_owned(), "lister".to_owned()]);
        assert!(charger(&["--delai-verrou".to_owned(), "invalide".to_owned()]).is_err());
        let _ = std::fs::remove_dir_all(racine);
    }
}
