//! Récupération des schémas des équipements : liste des modules, `get-schema` (RFC 6022) et
//! cache local.
//!
//! Le brief interdit de copier les modèles d'un constructeur dans le dépôt : ils se téléchargent
//! **depuis l'équipement** (`get-schema`) vers un répertoire de cache choisi par la configuration,
//! hors du dépôt. Ce module fournit :
//!
//! - [`lister_schemas`] : la liste `/netconf-state/schemas` de l'équipement (RFC 6022 §2) ;
//! - [`telecharger_schema`] : un module par `get-schema` (RFC 6022 §3.1) ;
//! - [`lire_bibliotheque`] : le jeu de modules de l'équipement (YANG library RFC 8525, sinon
//!   `modules-state` RFC 7895, complété par le `<hello>`) sous la forme d'un
//!   `nos_yang::bibliotheque::JeuDeModules` ;
//! - [`CacheSchemas`] : le cache, qui implémente `nos_yang::bibliotheque::SourceModules` pour que
//!   `ConstructeurContexte::depuis_jeu` compile les modèles.
//!
//! Risque connu : un `import` sans `revision-date` peut être résolu à une autre révision que celle
//! que l'équipement utilise (point ouvert, voir la proposition).
//!
//! Chaîne d'appels de M5 : `lire_bibliotheque` → `ProfilEquipement::appliquer_selection` →
//! `CacheSchemas::remplir` → `ConstructeurContexte::depuis_jeu(jeu, cache).compiler()`.
//!
//! ```no_run
//! use std::path::PathBuf;
//! use nos_connect::netconf_client::SessionEquipement;
//! use nos_connect::schemas::{lire_bibliotheque, CacheSchemas};
//! use nos_yang::contexte::ConstructeurContexte;
//! # async fn exemple<S: SessionEquipement>(session: &mut S) -> Result<(), Box<dyn std::error::Error>> {
//! let jeu = lire_bibliotheque(session).await?;
//! let mut cache = CacheSchemas::nouveau(PathBuf::from("/var/cache/nos/modeles/pe1"))?;
//! cache.remplir(session, &jeu).await?;
//! let _contexte = ConstructeurContexte::depuis_jeu(&jeu, &cache)?.compiler()?;
//! # Ok(()) }
//! ```

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use nos_yang::bibliotheque::{IdentifiantBibliotheque, JeuDeModules, SourceModules};
use nos_yang::contexte::{FormatSource, analyser_module};
use nos_yang::erreurs::ErreurYang;
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::erreurs::ErreurConnexion;
use crate::netconf_client::{CAP_MONITORING, Filtre, SessionEquipement};

/// Un schéma de la liste `/netconf-state/schemas` (RFC 6022 §2.1.3). Chaque version d'un module
/// est une entrée distincte.
///
/// ```
/// use nos_connect::schemas::SchemaDistant;
/// let s = SchemaDistant {
///     identifiant: "ex-conf".to_owned(),
///     version: Some("2024-01-10".to_owned()),
///     format: "yang".to_owned(),
///     espace_de_noms: "urn:ex:conf".to_owned(),
///     emplacements: vec!["NETCONF".to_owned()],
/// };
/// assert!(s.est_yang());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaDistant {
    /// `identifier` : nom du module.
    pub identifiant: String,
    /// `version` : révision ; `None` si l'équipement la laisse vide.
    pub version: Option<String>,
    /// `format` : `yang`, `yin`... (le nom de l'identité, sans préfixe de module).
    pub format: String,
    /// `namespace`.
    pub espace_de_noms: String,
    /// `location` : `NETCONF` (get-schema) ou des URL. Les URL ne sont **jamais** suivies.
    pub emplacements: Vec<String>,
}

impl SchemaDistant {
    /// `true` si `format` vaut `yang`.
    pub fn est_yang(&self) -> bool {
        self.format == "yang"
    }
}

/// Lit `/netconf-state/schemas` par un `<get>` filtré (sous-arbre) : liste de tous les schémas
/// que l'équipement sert par `get-schema`, triée par identifiant puis version.
pub async fn lister_schemas<S: SessionEquipement>(
    session: &mut S,
) -> Result<Vec<SchemaDistant>, ErreurConnexion> {
    if !session.capacites().monitoring {
        return Err(ErreurConnexion::CapaciteAbsente {
            capacite: "ietf-netconf-monitoring".to_owned(),
        });
    }

    let filtre = Filtre::SousArbre(
        format!("<netconf-state xmlns=\"{CAP_MONITORING}\"><schemas/></netconf-state>")
            .into_bytes(),
    );

    let reponse = session.lire_etat(Some(&filtre)).await?;
    let mut liste = analyser_schemas_xml(&reponse)?;
    liste.sort_by(|a, b| {
        a.identifiant
            .cmp(&b.identifiant)
            .then_with(|| a.version.cmp(&b.version))
    });
    Ok(liste)
}

fn analyser_schemas_xml(xml: &[u8]) -> Result<Vec<SchemaDistant>, ErreurConnexion> {
    let texte = std::str::from_utf8(xml).map_err(|e| ErreurConnexion::XmlInvalide {
        raison: format!("UTF-8 invalide : {e}"),
    })?;

    if texte.contains("<!DOCTYPE") {
        return Err(ErreurConnexion::XmlInvalide {
            raison: "déclaration <!DOCTYPE interdite".to_owned(),
        });
    }

    let mut reader = Reader::from_str(texte);
    reader.config_mut().trim_text(true);

    let mut buf = Vec::new();
    let mut liste = Vec::new();

    let mut dans_schema = false;
    let mut champ_courant: Option<String> = None;
    let mut texte_courant = String::new();

    let mut id_opt = None;
    let mut ver_opt = None;
    let mut format_opt = None;
    let mut ns_opt = None;
    let mut locations = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let local = e.local_name();
                let nom = local.as_ref().to_owned();
                if nom == "schema" {
                    dans_schema = true;
                    id_opt = None;
                    ver_opt = None;
                    format_opt = None;
                    ns_opt = None;
                    locations.clear();
                } else if dans_schema {
                    champ_courant = Some(nom);
                    texte_courant.clear();
                }
            }
            Ok(Event::Text(ref e)) => {
                if dans_schema {
                    let dec = quick_xml::escape::unescape(e.as_ref()).map_err(|err| {
                        ErreurConnexion::XmlInvalide {
                            raison: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    texte_courant.push_str(&dec);
                }
            }
            Ok(Event::GeneralRef(ref r)) => {
                if dans_schema {
                    let ref_str = format!("&{};", r.as_ref());
                    let s = quick_xml::escape::unescape(&ref_str).map_err(|err| {
                        ErreurConnexion::XmlInvalide {
                            raison: format!("entité XML invalide : {err}"),
                        }
                    })?;
                    texte_courant.push_str(&s);
                }
            }
            Ok(Event::End(ref e)) => {
                let local = e.local_name();
                let nom = local.as_ref().to_owned();
                if nom == "schema" {
                    dans_schema = false;
                    let id = id_opt.take().ok_or_else(|| ErreurConnexion::XmlInvalide {
                        raison: "élément <identifier> manquant dans <schema>".to_owned(),
                    })?;
                    let format = format_opt
                        .take()
                        .ok_or_else(|| ErreurConnexion::XmlInvalide {
                            raison: "élément <format> manquant dans <schema>".to_owned(),
                        })?;
                    let espace = ns_opt.take().ok_or_else(|| ErreurConnexion::XmlInvalide {
                        raison: "élément <namespace> manquant dans <schema>".to_owned(),
                    })?;

                    liste.push(SchemaDistant {
                        identifiant: id,
                        version: ver_opt.take(),
                        format,
                        espace_de_noms: espace,
                        emplacements: std::mem::take(&mut locations),
                    });
                } else if dans_schema {
                    if let Some(champ) = champ_courant.take() {
                        let txt = texte_courant.trim().to_owned();
                        match champ.as_str() {
                            "identifier" => id_opt = Some(txt),
                            "version" if !txt.is_empty() => ver_opt = Some(txt),
                            "format" => format_opt = Some(txt),
                            "namespace" => ns_opt = Some(txt),
                            "location" if !txt.is_empty() => locations.push(txt),
                            _ => {}
                        }
                    }
                    texte_courant.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(ErreurConnexion::XmlInvalide {
                    raison: format!("erreur XML : {e}"),
                });
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(liste)
}

/// Télécharge le texte d'un module par `get-schema` (format `yang`).
pub async fn telecharger_schema<S: SessionEquipement>(
    session: &mut S,
    identifiant: &str,
    version: Option<&str>,
) -> Result<String, ErreurConnexion> {
    if !session.capacites().monitoring {
        return Err(ErreurConnexion::CapaciteAbsente {
            capacite: "ietf-netconf-monitoring".to_owned(),
        });
    }

    session.obtenir_schema(identifiant, version, "yang").await
}

/// Plafond maximal du nombre de modules traités dans le cache (protection DoS contre les équipements hostiles).
pub const PLAFOND_MODULES: usize = 4_096;

/// Plafond maximal d'octets cumulés de modèles YANG traités dans le cache (64 Mio, protection DoS).
pub const PLAFOND_OCTETS: usize = 64 * 1024 * 1024;

/// Lit le jeu de modules de l'équipement.
pub async fn lire_bibliotheque<S: SessionEquipement>(
    session: &mut S,
) -> Result<JeuDeModules, ErreurConnexion> {
    let caps = session.capacites().clone();
    let mut biblio_lue: Option<JeuDeModules> = None;

    let essais: Vec<&str> = match caps.bibliotheque {
        Some(IdentifiantBibliotheque::Rfc8525 { .. }) | None => {
            vec!["yang-library", "modules-state"]
        }
        Some(IdentifiantBibliotheque::Rfc7895 { .. }) => vec!["modules-state"],
    };

    for essai in essais {
        let filtre_xml = if essai == "yang-library" {
            b"<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"/>".to_vec()
        } else {
            b"<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\"/>".to_vec()
        };
        let filtre = Filtre::SousArbre(filtre_xml);

        match session.lire_etat(Some(&filtre)).await {
            Ok(octets) => {
                if !octets.is_empty() {
                    match JeuDeModules::depuis_bibliotheque_xml(&octets, "ietf-datastores:running")
                    {
                        Ok(j) => {
                            biblio_lue = Some(j);
                            break;
                        }
                        Err(e) => {
                            tracing::debug!("échec décodage bibliotheque {essai}: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                if let ErreurConnexion::Rpc { .. } = e.cause() {
                    tracing::debug!("erreur RPC lors de la lecture de {essai}: {e}");
                } else {
                    return Err(e);
                }
            }
        }
    }

    let jeu_hello = JeuDeModules::depuis_capacites(&caps.toutes).map_err(ErreurConnexion::Schema);

    match (biblio_lue, jeu_hello) {
        (Some(mut biblio), Ok(hello)) => {
            biblio
                .completer_avec(&hello)
                .map_err(ErreurConnexion::Schema)?;
            Ok(biblio)
        }
        (Some(biblio), Err(_)) => Ok(biblio),
        (None, Ok(hello)) => Ok(hello),
        (None, Err(e)) => Err(e),
    }
}

/// Cache des modèles téléchargés : un fichier `nom@revision.yang` par module (`nom.yang` si la
/// révision est inconnue), dans un répertoire **hors du dépôt**.
#[derive(Debug, Clone)]
pub struct CacheSchemas {
    _repertoire: PathBuf,
}

impl CacheSchemas {
    /// Ouvre (et crée si besoin, avec ses parents) le répertoire du cache.
    pub fn nouveau(repertoire: PathBuf) -> Result<CacheSchemas, ErreurConnexion> {
        verifier_hors_depot(&repertoire)?;

        fs::create_dir_all(&repertoire).map_err(|e| ErreurConnexion::Io {
            chemin: repertoire.clone(),
            message: e.to_string(),
        })?;

        Ok(CacheSchemas {
            _repertoire: repertoire,
        })
    }

    /// Répertoire du cache.
    pub fn repertoire(&self) -> &Path {
        &self._repertoire
    }

    /// Télécharge dans le cache les modules du jeu qui n'y sont pas, avec leurs dépendances, et
    /// rend le **nombre de fichiers écrits**.
    ///
    /// # Limites (protection DoS)
    ///
    /// Pour éviter qu'un équipement hostile ne serve indéfiniment des modules ou ne sature les ressources,
    /// deux plafonds stricts sont appliqués :
    /// - [`PLAFOND_MODULES`] : au plus 4 096 modules traités ; au-delà, rend
    ///   [`ErreurConnexion::OperationRefusee`].
    /// - [`PLAFOND_OCTETS`] : au plus 64 Mio d'octets de schémas cumulés ; au-delà, rend
    ///   [`ErreurConnexion::MessageTropGrand`].
    pub async fn remplir<S: SessionEquipement>(
        &mut self,
        session: &mut S,
        jeu: &JeuDeModules,
    ) -> Result<usize, ErreurConnexion> {
        let mut fichiers_ecrits = 0;
        let mut total_octets = 0usize;
        let mut file_a_traiter: VecDeque<(String, Option<String>)> = VecDeque::new();
        let mut deja_vus: HashSet<(String, Option<String>)> = HashSet::new();

        // Ajoute toutes les entrées du jeu et leurs sous-modules
        for e in jeu.entrees() {
            if deja_vus.len() >= PLAFOND_MODULES {
                return Err(ErreurConnexion::OperationRefusee {
                    raison: format!("plafond du nombre de modules ({PLAFOND_MODULES}) dépassé"),
                });
            }
            valider_nom_et_revision(&e.nom, e.revision.as_deref())?;
            file_a_traiter.push_back((e.nom.clone(), e.revision.clone()));
            deja_vus.insert((e.nom.clone(), e.revision.clone()));

            for (sm_nom, sm_rev) in &e.sous_modules {
                if deja_vus.len() >= PLAFOND_MODULES {
                    return Err(ErreurConnexion::OperationRefusee {
                        raison: format!("plafond du nombre de modules ({PLAFOND_MODULES}) dépassé"),
                    });
                }
                valider_nom_et_revision(sm_nom, sm_rev.as_deref())?;
                if deja_vus.insert((sm_nom.clone(), sm_rev.clone())) {
                    file_a_traiter.push_back((sm_nom.clone(), sm_rev.clone()));
                }
            }
        }

        // Cache de la liste des schémas distants (lue au plus une fois)
        let mut schemas_distants: Option<Vec<SchemaDistant>> = None;

        while let Some((nom, revision)) = file_a_traiter.pop_front() {
            let nom_fichier = match &revision {
                Some(r) => format!("{nom}@{r}.yang"),
                None => format!("{nom}.yang"),
            };
            let chemin_cible = self._repertoire.join(&nom_fichier);

            let texte_yang = if chemin_cible.exists() {
                // Déjà présent dans le cache
                let contenu =
                    fs::read_to_string(&chemin_cible).map_err(|e| ErreurConnexion::Io {
                        chemin: chemin_cible.clone(),
                        message: e.to_string(),
                    })?;
                if total_octets.saturating_add(contenu.len()) > PLAFOND_OCTETS {
                    return Err(ErreurConnexion::MessageTropGrand {
                        limite: PLAFOND_OCTETS,
                    });
                }
                total_octets = total_octets.saturating_add(contenu.len());
                contenu
            } else {
                // Téléchargement nécessaire
                if !session.capacites().monitoring {
                    return Err(ErreurConnexion::CapaciteAbsente {
                        capacite: "ietf-netconf-monitoring".to_owned(),
                    });
                }

                let contenu = session
                    .obtenir_schema(&nom, revision.as_deref(), "yang")
                    .await?;

                if total_octets.saturating_add(contenu.len()) > PLAFOND_OCTETS {
                    return Err(ErreurConnexion::MessageTropGrand {
                        limite: PLAFOND_OCTETS,
                    });
                }
                total_octets = total_octets.saturating_add(contenu.len());

                // Vérifie que le texte s'analyse et correspond au module demandé
                let analyse = analyser_module(&contenu, FormatSource::Yang)
                    .map_err(ErreurConnexion::Schema)?;
                if analyse.nom != nom {
                    return Err(ErreurConnexion::Schema(ErreurYang::BibliothequeInvalide {
                        raison: format!(
                            "nom de module attendu '{}', trouvé '{}'",
                            nom, analyse.nom
                        ),
                    }));
                }
                let rev_differente = match (&revision, &analyse.revision) {
                    (Some(r), Some(r_ann)) => r != r_ann,
                    _ => false,
                };
                if rev_differente {
                    return Err(ErreurConnexion::Schema(ErreurYang::BibliothequeInvalide {
                        raison: format!(
                            "révision attendue '{}', trouvée '{}'",
                            revision.as_deref().unwrap_or_default(),
                            analyse.revision.as_deref().unwrap_or_default()
                        ),
                    }));
                }

                // Écriture atomique
                ecrire_fichier_atomique(&chemin_cible, &contenu)?;
                fichiers_ecrits += 1;
                contenu
            };

            // Analyse des dépendances récursives
            let analyse = analyser_module(&texte_yang, FormatSource::Yang)
                .map_err(ErreurConnexion::Schema)?;

            for dep in analyse.dependances {
                let dep_nom = dep.nom;
                let mut dep_rev = dep.revision;

                // Si aucune révision n'est spécifiée dans l'import/include, chercher la plus récente
                if dep_rev.is_none() {
                    if schemas_distants.is_none() && session.capacites().monitoring {
                        schemas_distants = Some(lister_schemas(session).await?);
                    }
                    if let Some(liste) = &schemas_distants {
                        let mut revisions_candidates: Vec<&String> = liste
                            .iter()
                            .filter(|s| s.identifiant == dep_nom)
                            .filter_map(|s| s.version.as_ref())
                            .collect();
                        revisions_candidates.sort();
                        if let Some(plus_recente) = revisions_candidates.last() {
                            dep_rev = Some((*plus_recente).clone());
                        }
                    }
                }

                if deja_vus.insert((dep_nom.clone(), dep_rev.clone())) {
                    if deja_vus.len() > PLAFOND_MODULES {
                        return Err(ErreurConnexion::OperationRefusee {
                            raison: format!(
                                "plafond du nombre de modules ({PLAFOND_MODULES}) dépassé"
                            ),
                        });
                    }
                    valider_nom_et_revision(&dep_nom, dep_rev.as_deref())?;
                    file_a_traiter.push_back((dep_nom, dep_rev));
                }
            }
        }

        Ok(fichiers_ecrits)
    }
}

fn verifier_hors_depot(chemin: &Path) -> Result<(), ErreurConnexion> {
    let absolu = if chemin.is_absolute() {
        chemin.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(chemin),
            Err(e) => {
                return Err(ErreurConnexion::Io {
                    chemin: chemin.to_path_buf(),
                    message: e.to_string(),
                });
            }
        }
    };

    for ancetre in absolu.ancestors() {
        let git = ancetre.join(".git");
        let crates = ancetre.join("crates");
        if git.exists() && crates.is_dir() {
            return Err(ErreurConnexion::CacheDansLeDepot {
                chemin: chemin.to_path_buf(),
            });
        }
    }

    Ok(())
}

fn valider_nom_et_revision(nom: &str, revision: Option<&str>) -> Result<(), ErreurConnexion> {
    if !est_identifiant(nom) {
        return Err(ErreurConnexion::Schema(ErreurYang::BibliothequeInvalide {
            raison: format!("identifiant de module invalide : '{nom}'"),
        }));
    }
    if let Some(r) = revision.filter(|r| !est_revision(r)) {
        return Err(ErreurConnexion::Schema(ErreurYang::BibliothequeInvalide {
            raison: format!("révision invalide (attendu AAAA-MM-JJ) : '{r}'"),
        }));
    }
    Ok(())
}

fn est_identifiant(s: &str) -> bool {
    if s.is_empty() || s.len() > 255 {
        return false;
    }
    let mut chars = s.chars();
    let premier = match chars.next() {
        Some(c) => c,
        None => return false,
    };
    if !(premier.is_ascii_alphabetic() || premier == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn est_revision(s: &str) -> bool {
    if s.len() != 10 {
        return false;
    }
    let b = s.as_bytes();
    b[4] == b'-'
        && b[7] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn ecrire_fichier_atomique(chemin: &Path, contenu: &str) -> Result<(), ErreurConnexion> {
    let parent = chemin.parent().unwrap_or_else(|| Path::new("."));
    let fichier_tmp = parent.join(format!(
        ".tmp-{}-{}",
        chemin.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));

    fs::write(&fichier_tmp, contenu).map_err(|e| ErreurConnexion::Io {
        chemin: fichier_tmp.clone(),
        message: e.to_string(),
    })?;

    fs::rename(&fichier_tmp, chemin).map_err(|e| {
        let _ = fs::remove_file(&fichier_tmp);
        ErreurConnexion::Io {
            chemin: chemin.to_path_buf(),
            message: e.to_string(),
        }
    })
}

impl SourceModules for CacheSchemas {
    fn texte_module(
        &self,
        nom: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, ErreurYang> {
        if !est_identifiant(nom) {
            return Ok(None);
        }
        if revision.is_some_and(|r| !est_revision(r)) {
            return Ok(None);
        }

        if let Some(r) = revision {
            // 2. revision: Some(r) -> nom@r.yang, nom@r.yin, nom.yang, nom.yin
            let cand_yang_rev = self._repertoire.join(format!("{nom}@{r}.yang"));
            if cand_yang_rev.is_file() {
                return lire_source(&cand_yang_rev, FormatSource::Yang);
            }
            let cand_yin_rev = self._repertoire.join(format!("{nom}@{r}.yin"));
            if cand_yin_rev.is_file() {
                return lire_source(&cand_yin_rev, FormatSource::Yin);
            }

            let tester_sans_revision =
                |ext: &str,
                 format: FormatSource|
                 -> Result<Option<(String, FormatSource)>, ErreurYang> {
                    let cand = self._repertoire.join(format!("{nom}.{ext}"));
                    if cand.is_file() {
                        let source = lire_source(&cand, format)?;
                        let correspond = source.as_ref().is_some_and(|(txt, fmt)| {
                            analyser_module(txt, *fmt)
                                .map(|a| a.revision.as_deref() == Some(r))
                                .unwrap_or(false)
                        });
                        if correspond {
                            return Ok(source);
                        }
                    }
                    Ok(None)
                };

            if let Some(res) = tester_sans_revision("yang", FormatSource::Yang)? {
                return Ok(Some(res));
            }
            if let Some(res) = tester_sans_revision("yin", FormatSource::Yin)? {
                return Ok(Some(res));
            }

            Ok(None)
        } else {
            // 3. revision: None -> plus grande révision parmi nom@*.yang / nom@*.yin, sinon nom.yang, nom.yin
            let mut candidats = Vec::new();
            let entries = match fs::read_dir(&self._repertoire) {
                Ok(rd) => rd,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => {
                    return Err(ErreurYang::Io {
                        chemin: self._repertoire.clone(),
                        message: e.to_string(),
                    });
                }
            };

            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                let prefix = format!("{nom}@");
                if let Some(reste) = fname.strip_prefix(&prefix) {
                    if let Some(rev) = reste.strip_suffix(".yang").filter(|r| est_revision(r)) {
                        candidats.push((rev.to_owned(), FormatSource::Yang, entry.path()));
                    } else if let Some(rev) = reste.strip_suffix(".yin").filter(|r| est_revision(r))
                    {
                        candidats.push((rev.to_owned(), FormatSource::Yin, entry.path()));
                    }
                }
            }

            if !candidats.is_empty() {
                // Trier par révision décroissante, YANG avant YIN à révision égale
                candidats.sort_by(|a, b| {
                    b.0.cmp(&a.0).then_with(|| match (a.1, b.1) {
                        (FormatSource::Yang, FormatSource::Yin) => std::cmp::Ordering::Less,
                        (FormatSource::Yin, FormatSource::Yang) => std::cmp::Ordering::Greater,
                        _ => std::cmp::Ordering::Equal,
                    })
                });
                let premier = &candidats[0];
                return lire_source(&premier.2, premier.1);
            }

            let cand_yang = self._repertoire.join(format!("{nom}.yang"));
            if cand_yang.is_file() {
                return lire_source(&cand_yang, FormatSource::Yang);
            }
            let cand_yin = self._repertoire.join(format!("{nom}.yin"));
            if cand_yin.is_file() {
                return lire_source(&cand_yin, FormatSource::Yin);
            }

            Ok(None)
        }
    }
}

fn lire_source(
    chemin: &Path,
    format: FormatSource,
) -> Result<Option<(String, FormatSource)>, ErreurYang> {
    let nom_module = chemin
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("<inconnu>")
        .to_string();

    let octets = fs::read(chemin).map_err(|e| ErreurYang::Io {
        chemin: chemin.to_path_buf(),
        message: e.to_string(),
    })?;

    let texte = String::from_utf8(octets).map_err(|e| ErreurYang::Syntaxe {
        module: nom_module.clone(),
        ligne: None,
        message: format!("UTF-8 invalide dans {} : {e}", chemin.display()),
    })?;

    if format == FormatSource::Yin && texte.contains("<!DOCTYPE") {
        return Err(ErreurYang::Syntaxe {
            module: nom_module,
            ligne: None,
            message: "déclaration <!DOCTYPE interdite dans un fichier YIN".to_owned(),
        });
    }

    Ok(Some((texte, format)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netconf_client::{Capacites, OptionsEdition};
    use crate::profil::ReglagesEffectifs;
    use nos_data::arbre::IdDatastore;
    use std::fs;

    fn creer_repertoire_temp() -> (PathBuf, impl Drop) {
        static COMPTEUR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        struct Nettoyeur(PathBuf);
        impl Drop for Nettoyeur {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let id = COMPTEUR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("test-cache-{}-{id}", std::process::id()));
        let _ = fs::create_dir_all(&p);
        (p.clone(), Nettoyeur(p))
    }

    // exigence: RFC6022-2.1.3-MUST-1
    #[test]
    fn schema_distant_est_yang() {
        let s_yang = SchemaDistant {
            identifiant: "ex".to_owned(),
            version: Some("2024-01-01".to_owned()),
            format: "yang".to_owned(),
            espace_de_noms: "urn:ex".to_owned(),
            emplacements: vec!["NETCONF".to_owned()],
        };
        assert!(s_yang.est_yang());

        let s_yin = SchemaDistant {
            format: "yin".to_owned(),
            ..s_yang.clone()
        };
        assert!(!s_yin.est_yang());

        let s_autre = SchemaDistant {
            format: "autre".to_owned(),
            ..s_yang
        };
        assert!(!s_autre.est_yang());
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[test]
    fn validation_nom_et_revision() {
        assert!(valider_nom_et_revision("mon-module", Some("2024-01-01")).is_ok());
        assert!(valider_nom_et_revision("mon_mod.v1", None).is_ok());

        assert!(valider_nom_et_revision("", None).is_err());
        assert!(valider_nom_et_revision("1module", None).is_err());
        assert!(valider_nom_et_revision("-module", None).is_err());
        assert!(valider_nom_et_revision("mod ule", None).is_err());

        assert!(valider_nom_et_revision("module", Some("2024")).is_err());
        assert!(valider_nom_et_revision("module", Some("2024-1-1")).is_err());
        assert!(valider_nom_et_revision("module", Some("2024-01-01a")).is_err());
    }

    // exigence: BRIEF-JUR-5
    #[test]
    fn nom_fichier_cache_sans_revision() {
        let nom = "ex-simple";
        let rev: Option<&str> = None;
        valider_nom_et_revision(nom, rev).expect("nom valide");
        let nom_fichier = match rev {
            Some(r) => format!("{nom}@{r}.yang"),
            None => format!("{nom}.yang"),
        };
        assert_eq!(nom_fichier, "ex-simple.yang");

        let rev_avec = Some("2024-01-01");
        valider_nom_et_revision(nom, rev_avec).expect("nom et rev valides");
        let nom_fichier_avec = match rev_avec {
            Some(r) => format!("{nom}@{r}.yang"),
            None => format!("{nom}.yang"),
        };
        assert_eq!(nom_fichier_avec, "ex-simple@2024-01-01.yang");
    }

    // exigence: BRIEF-JUR-5
    #[test]
    fn detection_depot_chemin_relatif() {
        // Le dossier de travail actuel contient un dépôt (.git et crates/)
        let chemin_dans_depot = PathBuf::from("crates/nos-connect/cache_test");
        let res = CacheSchemas::nouveau(chemin_dans_depot.clone());
        assert!(
            matches!(res, Err(ErreurConnexion::CacheDansLeDepot { chemin }) if chemin == chemin_dans_depot),
            "un chemin relatif pointant dans le dépôt doit être rejeté"
        );
    }

    // exigence: NSO-DEVICE-SCHEMAS-03
    #[test]
    fn cache_resolution_texte_module() {
        let (dir_path, _nettoyeur) = creer_repertoire_temp();
        let cache = CacheSchemas::nouveau(dir_path.clone()).expect("cache");
        assert_eq!(cache.repertoire(), &dir_path);

        // 1. Identifiant ou révision invalide
        assert_eq!(cache.texte_module("1invalide", None).unwrap(), None);
        assert_eq!(
            cache.texte_module("mod", Some("pas-une-date")).unwrap(),
            None
        );

        // 2. Exact match nom@rev.yang
        let mod_a_content = "module mod-a { yang-version 1.1; namespace \"urn:a\"; prefix a; revision 2024-01-01; }";
        fs::write(dir_path.join("mod-a@2024-01-01.yang"), mod_a_content).unwrap();
        let (txt, fmt) = cache
            .texte_module("mod-a", Some("2024-01-01"))
            .unwrap()
            .expect("trouve");
        assert_eq!(txt, mod_a_content);
        assert_eq!(fmt, FormatSource::Yang);

        // 3. Exact match nom@rev.yin
        let mod_b_yin = "<module name=\"mod-b\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:b\"/><prefix value=\"b\"/><revision date=\"2024-02-01\"/></module>";
        fs::write(dir_path.join("mod-b@2024-02-01.yin"), mod_b_yin).unwrap();
        let (txt, fmt) = cache
            .texte_module("mod-b", Some("2024-02-01"))
            .unwrap()
            .expect("trouve yin");
        assert_eq!(txt, mod_b_yin);
        assert_eq!(fmt, FormatSource::Yin);

        // 4. Fallback nom.yang avec analyse de révision
        let mod_c_content = "module mod-c { yang-version 1.1; namespace \"urn:c\"; prefix c; revision 2024-03-01; }";
        fs::write(dir_path.join("mod-c.yang"), mod_c_content).unwrap();
        let (txt, fmt) = cache
            .texte_module("mod-c", Some("2024-03-01"))
            .unwrap()
            .expect("trouve fallback");
        assert_eq!(txt, mod_c_content);
        assert_eq!(fmt, FormatSource::Yang);
        // Demande une autre révision sur mod-c -> non trouvé
        assert_eq!(
            cache.texte_module("mod-c", Some("2020-01-01")).unwrap(),
            None
        );

        // 5. Sans révision demandée (None) : sélectionne la plus récente
        let mod_d_old = "module mod-d { yang-version 1.1; namespace \"urn:d\"; prefix d; revision 2023-01-01; }";
        let mod_d_new = "module mod-d { yang-version 1.1; namespace \"urn:d\"; prefix d; revision 2024-01-01; }";
        fs::write(dir_path.join("mod-d@2023-01-01.yang"), mod_d_old).unwrap();
        fs::write(dir_path.join("mod-d@2024-01-01.yang"), mod_d_new).unwrap();
        let (txt, _) = cache
            .texte_module("mod-d", None)
            .unwrap()
            .expect("plus recente");
        assert_eq!(txt, mod_d_new);

        // 6. Sans révision demandée (None) : préférence YANG sur YIN à révision égale
        let mod_e_yang = "module mod-e { yang-version 1.1; namespace \"urn:e\"; prefix e; revision 2024-05-01; }";
        let mod_e_yin = "<module name=\"mod-e\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"><namespace uri=\"urn:e\"/><prefix value=\"e\"/><revision date=\"2024-05-01\"/></module>";
        fs::write(dir_path.join("mod-e@2024-05-01.yang"), mod_e_yang).unwrap();
        fs::write(dir_path.join("mod-e@2024-05-01.yin"), mod_e_yin).unwrap();
        let (txt, fmt) = cache
            .texte_module("mod-e", None)
            .unwrap()
            .expect("prefere yang");
        assert_eq!(txt, mod_e_yang);
        assert_eq!(fmt, FormatSource::Yang);

        // 7. Sans révision : se rabat sur nom.yang si aucun versionné
        let mod_f_content = "module mod-f { yang-version 1.1; namespace \"urn:f\"; prefix f; }";
        fs::write(dir_path.join("mod-f.yang"), mod_f_content).unwrap();
        let (txt, _) = cache
            .texte_module("mod-f", None)
            .unwrap()
            .expect("rabat nom.yang");
        assert_eq!(txt, mod_f_content);

        // 8. Fichier avec UTF-8 invalide
        fs::write(dir_path.join("mod-bad@2024-01-01.yang"), [0xFF, 0xFE, 0xFD]).unwrap();
        assert!(matches!(
            cache.texte_module("mod-bad", Some("2024-01-01")),
            Err(ErreurYang::Syntaxe { .. })
        ));

        // 9. Fichier YIN avec <!DOCTYPE interdit
        let mod_doctype =
            "<!DOCTYPE foo><module name=\"mod-doc\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\"/>";
        fs::write(dir_path.join("mod-doc@2024-01-01.yin"), mod_doctype).unwrap();
        assert!(matches!(
            cache.texte_module("mod-doc", Some("2024-01-01")),
            Err(ErreurYang::Syntaxe { .. })
        ));
    }

    struct MockSession {
        caps: Capacites,
        etat_reponse: Option<Result<Vec<u8>, ErreurConnexion>>,
        schema_reponse: Option<Result<String, ErreurConnexion>>,
    }

    impl SessionEquipement for MockSession {
        fn capacites(&self) -> &Capacites {
            &self.caps
        }
        fn est_utilisable(&self) -> bool {
            true
        }
        fn reglages(&self) -> Option<&ReglagesEffectifs> {
            None
        }
        async fn lire_config(
            &mut self,
            _source: IdDatastore,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Ok(Vec::new())
        }
        async fn lire_etat(
            &mut self,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            self.etat_reponse.take().unwrap_or(Ok(Vec::new()))
        }
        async fn obtenir_schema(
            &mut self,
            _id: &str,
            _ver: Option<&str>,
            _fmt: &str,
        ) -> Result<String, ErreurConnexion> {
            self.schema_reponse
                .take()
                .unwrap_or_else(|| Ok("module m {}".to_owned()))
        }
        async fn editer(
            &mut self,
            _cible: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            Ok(())
        }
        async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            Ok(())
        }
        async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            Ok(())
        }
        async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
            Ok(())
        }
        async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
            Ok(())
        }
        async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
            Ok(())
        }
        async fn fermer(self) -> Result<(), ErreurConnexion> {
            Ok(())
        }
    }

    // exigence: NSO-DEVICE-SCHEMAS-04
    #[tokio::test]
    async fn lister_et_telecharger_schemas_session() {
        let mut session = MockSession {
            caps: Capacites {
                monitoring: true,
                ..Capacites::default()
            },
            etat_reponse: Some(Ok(concat!(
                "<data><netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\">",
                "<schemas>",
                "<schema><identifier>mod-z</identifier><version>2024-02-01</version><format>yang</format><namespace>urn:z</namespace></schema>",
                "<schema><identifier>mod-a</identifier><version>2024-01-01</version><format>yang</format><namespace>urn:a</namespace></schema>",
                "</schemas></netconf-state></data>"
            ).as_bytes().to_vec())),
            schema_reponse: Some(Ok("module mod-a { yang-version 1.1; namespace \"urn:a\"; prefix a; revision 2024-01-01; }".to_owned())),
        };

        let liste = lister_schemas(&mut session).await.expect("lister_schemas");
        assert_eq!(liste.len(), 2);
        assert_eq!(liste[0].identifiant, "mod-a");
        assert_eq!(liste[1].identifiant, "mod-z");

        let texte = telecharger_schema(&mut session, "mod-a", Some("2024-01-01"))
            .await
            .expect("telecharger");
        assert!(texte.contains("module mod-a"));

        // Autres méthodes du trait SessionEquipement sur MockSession
        let _ = session.lire_config(IdDatastore::Running, None).await;
        let _ = session
            .editer(IdDatastore::Candidate, b"", &OptionsEdition::default())
            .await;
        let _ = session.verrouiller(IdDatastore::Candidate).await;
        let _ = session.deverrouiller(IdDatastore::Candidate).await;
        let _ = session.valider(IdDatastore::Candidate).await;
        let _ = session.valider_candidat().await;
        let _ = session.abandonner().await;
        let _ = session.fermer().await;

        let mut session_err = MockSession {
            caps: Capacites {
                monitoring: true,
                ..Capacites::default()
            },
            etat_reponse: Some(Ok(
                b"<data><netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><schemas><schema><version>2024</version></schema></schemas></netconf-state></data>".to_vec(),
            )),
            schema_reponse: None,
        };
        assert!(matches!(
            lister_schemas(&mut session_err).await,
            Err(ErreurConnexion::XmlInvalide { .. })
        ));

        let mut session_doc = MockSession {
            caps: Capacites {
                monitoring: true,
                ..Capacites::default()
            },
            etat_reponse: Some(Ok(b"<!DOCTYPE html><data/>".to_vec())),
            schema_reponse: None,
        };
        assert!(matches!(
            lister_schemas(&mut session_doc).await,
            Err(ErreurConnexion::XmlInvalide { .. })
        ));

        let mut session_rpc_err = MockSession {
            caps: Capacites {
                monitoring: true,
                ..Capacites::default()
            },
            etat_reponse: None,
            schema_reponse: Some(Err(ErreurConnexion::DelaiDepasse {
                operation: "get-schema".to_owned(),
                duree: std::time::Duration::from_secs(1),
            })),
        };
        assert!(
            telecharger_schema(&mut session_rpc_err, "mod-a", None)
                .await
                .is_err()
        );

        // Sans monitoring -> CapaciteAbsente
        let mut session_sans_mon = MockSession {
            caps: Capacites::default(),
            etat_reponse: None,
            schema_reponse: None,
        };
        assert!(matches!(
            lister_schemas(&mut session_sans_mon).await,
            Err(ErreurConnexion::CapaciteAbsente { .. })
        ));
        assert!(matches!(
            telecharger_schema(&mut session_sans_mon, "mod-a", None).await,
            Err(ErreurConnexion::CapaciteAbsente { .. })
        ));
    }

    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn lire_bibliotheque_repli_modules_state() {
        use nos_yang::bibliotheque::IdentifiantBibliotheque;
        use std::collections::VecDeque;

        struct MockSessionRepli {
            caps: Capacites,
            reponses: VecDeque<Result<Vec<u8>, ErreurConnexion>>,
        }

        impl SessionEquipement for MockSessionRepli {
            fn capacites(&self) -> &Capacites {
                &self.caps
            }
            fn est_utilisable(&self) -> bool {
                true
            }
            fn reglages(&self) -> Option<&ReglagesEffectifs> {
                None
            }
            async fn lire_config(
                &mut self,
                _source: IdDatastore,
                _filtre: Option<&Filtre>,
            ) -> Result<Vec<u8>, ErreurConnexion> {
                Ok(Vec::new())
            }
            async fn lire_etat(
                &mut self,
                _filtre: Option<&Filtre>,
            ) -> Result<Vec<u8>, ErreurConnexion> {
                self.reponses.pop_front().unwrap_or(Ok(Vec::new()))
            }
            async fn obtenir_schema(
                &mut self,
                _id: &str,
                _ver: Option<&str>,
                _fmt: &str,
            ) -> Result<String, ErreurConnexion> {
                Ok("module m {}".to_owned())
            }
            async fn editer(
                &mut self,
                _cible: IdDatastore,
                _config: &[u8],
                _options: &OptionsEdition,
            ) -> Result<(), ErreurConnexion> {
                Ok(())
            }
            async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
                Ok(())
            }
            async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
                Ok(())
            }
            async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
                Ok(())
            }
            async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
                Ok(())
            }
            async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
                Ok(())
            }
            async fn fermer(self) -> Result<(), ErreurConnexion> {
                Ok(())
            }
        }

        let caps = Capacites {
            bibliotheque: Some(IdentifiantBibliotheque::Rfc8525 {
                revision: "2019-01-04".to_owned(),
                content_id: "id1".to_owned(),
            }),
            ..Default::default()
        };

        // 1er appel (yang-library): erreur RPC
        // 2ème appel (modules-state): succès RFC 7895
        let xml_modules_state = concat!(
            "<data><modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">",
            "<module-set-id>ms1</module-set-id>",
            "<module>",
            "<name>mod-fallback</name>",
            "<revision>2024-01-01</revision>",
            "<namespace>urn:fb</namespace>",
            "<conformance-type>implement</conformance-type>",
            "</module>",
            "</modules-state></data>"
        );

        let mut session = MockSessionRepli {
            caps,
            reponses: VecDeque::from([
                Err(ErreurConnexion::Rpc {
                    equipement: "pe1".to_owned(),
                    erreurs: vec![],
                }),
                Ok(xml_modules_state.as_bytes().to_vec()),
            ]),
        };

        let jeu = lire_bibliotheque(&mut session)
            .await
            .expect("repli modules-state réussi");
        assert!(jeu.entrees().iter().any(|e| e.nom == "mod-fallback"));
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cache_remplir_plafond_modules() {
        let (dir_path, _nettoyeur) = creer_repertoire_temp();
        let mut cache = CacheSchemas::nouveau(dir_path).expect("cache");

        let mut entrees = Vec::new();
        for i in 0..=(PLAFOND_MODULES + 1) {
            entrees.push(nos_yang::bibliotheque::EntreeModule {
                nom: format!("mod-{i}"),
                revision: Some("2024-01-01".to_owned()),
                espace_de_noms: Some(format!("urn:mod-{i}")),
                conformite: nos_yang::bibliotheque::Conformite::Implemente,
                fonctionnalites: Vec::new(),
                deviations: Vec::new(),
                sous_modules: Vec::new(),
                emplacements: Vec::new(),
            });
        }
        let jeu = JeuDeModules::depuis_entrees(entrees).expect("jeu valide");

        let mut session = MockSession {
            caps: Capacites {
                monitoring: true,
                ..Capacites::default()
            },
            etat_reponse: None,
            schema_reponse: None,
        };

        let res = cache.remplir(&mut session, &jeu).await;
        assert!(
            matches!(res, Err(ErreurConnexion::OperationRefusee { .. })),
            "doit refuser le dépassement du nombre maximal de modules"
        );
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cache_remplir_plafond_octets() {
        let (dir_path, _nettoyeur) = creer_repertoire_temp();
        let mut cache = CacheSchemas::nouveau(dir_path).expect("cache");

        let entree = nos_yang::bibliotheque::EntreeModule {
            nom: "grand-mod".to_owned(),
            revision: Some("2024-01-01".to_owned()),
            espace_de_noms: Some("urn:grand".to_owned()),
            conformite: nos_yang::bibliotheque::Conformite::Implemente,
            fonctionnalites: Vec::new(),
            deviations: Vec::new(),
            sous_modules: Vec::new(),
            emplacements: Vec::new(),
        };
        let jeu = JeuDeModules::depuis_entrees(vec![entree]).expect("jeu valide");

        let mut gros_yang = "module grand-mod { yang-version 1.1; namespace \"urn:grand\"; prefix g; revision 2024-01-01; /* ".to_string();
        gros_yang.push_str(&"x".repeat(PLAFOND_OCTETS + 1024));
        gros_yang.push_str(" */ }");

        let mut session = MockSession {
            caps: Capacites {
                monitoring: true,
                ..Capacites::default()
            },
            etat_reponse: None,
            schema_reponse: Some(Ok(gros_yang)),
        };

        let res = cache.remplir(&mut session, &jeu).await;
        assert!(
            matches!(res, Err(ErreurConnexion::MessageTropGrand { limite }) if limite == PLAFOND_OCTETS),
            "doit refuser le dépassement de taille totale de modules"
        );
    }
}
