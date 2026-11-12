//! Options de démarrage et chemins utilisés par le serveur J1.

use std::env;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use nos_north::commandes::{OptionsGlobales, separer_globales};

/// Chemins effectifs du serveur après application des options et variables d'environnement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// Répertoire du magasin NOS.
    pub donnees: PathBuf,
    /// Cache des modèles YANG, obligatoirement extérieur au dépôt.
    pub cache_schemas: PathBuf,
    /// Répertoire contenant les profils d'équipement.
    pub profils: PathBuf,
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
/// let (cfg, reste) = charger(&args).expect("options valides");
/// assert_eq!(reste, &["aide".to_owned()]);
/// ```
pub fn charger(args: &[String]) -> Result<(Configuration, &[String])> {
    let (globales, reste) = separer_globales(args).context("analyse des options globales")?;
    let configuration = depuis_globales(&globales, |nom| env::var_os(nom))?;
    Ok((configuration, reste))
}

fn depuis_globales<F>(globales: &OptionsGlobales, mut variable: F) -> Result<Configuration>
where
    F: FnMut(&str) -> Option<std::ffi::OsString>,
{
    let donnees = choisir(&globales.donnees, variable("NOS_DONNEES"), "./nos-donnees");
    let profils = choisir(&globales.profils, variable("NOS_PROFILS"), "./profils");
    let cache_schemas = if let Some(option) = &globales.cache_schemas {
        option.clone()
    } else if let Some(valeur) = variable("NOS_CACHE_SCHEMAS") {
        PathBuf::from(valeur)
    } else {
        cache_par_defaut(&mut variable)?
    };
    verifier_cache_hors_depot(&cache_schemas)?;
    Ok(Configuration {
        donnees,
        cache_schemas,
        profils,
    })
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
        let options = OptionsGlobales {
            donnees: Some("option-data".into()),
            cache_schemas: Some("/tmp/option-cache".into()),
            profils: Some("option-profils".into()),
            ..OptionsGlobales::default()
        };
        let config = depuis_globales(
            &options,
            env_map(&[
                ("NOS_DONNEES", "env-data"),
                ("NOS_CACHE_SCHEMAS", "/tmp/cache"),
                ("NOS_PROFILS", "env-profils"),
                ("HOME", "/tmp/home"),
            ]),
        )
        .expect("configuration valide");
        assert_eq!(config.donnees, PathBuf::from("option-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/option-cache"));
        assert_eq!(config.profils, PathBuf::from("option-profils"));
        let options = OptionsGlobales::default();
        let config = depuis_globales(
            &options,
            env_map(&[
                ("NOS_DONNEES", "env-data"),
                ("NOS_CACHE_SCHEMAS", "/tmp/cache"),
                ("NOS_PROFILS", "env-profils"),
                ("HOME", "/tmp/home"),
            ]),
        )
        .expect("variables valides");
        assert_eq!(config.donnees, PathBuf::from("env-data"));
        assert_eq!(config.cache_schemas, PathBuf::from("/tmp/cache"));
        assert_eq!(config.profils, PathBuf::from("env-profils"));
        let config = depuis_globales(
            &OptionsGlobales::default(),
            env_map(&[("HOME", "/tmp/home")]),
        )
        .expect("défauts valides");
        assert_eq!(config.donnees, PathBuf::from("./nos-donnees"));
        assert_eq!(config.profils, PathBuf::from("./profils"));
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
}
