//! Ressources de données RESTCONF (contrat de WP402, J4) : `/restconf/data`, méthodes `GET`, `HEAD`,
//! `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` (RFC 8040 §3.5, §4), lecture de l'URI, corps d'erreur.
//!
//! # Cycle d'une requête
//!
//! 1. Le routeur de `restconf.rs` (WP427) authentifie le client (`401` sinon), borne l'URI
//!    (`LimitesPortes::longueur_uri_max`, `414`), les en-têtes (`taille_entetes_max`, `431`) et le
//!    corps (`taille_message_max`, `413`), puis appelle [`traiter`] avec la [`RequeteRestconf`].
//! 2. L'URI est analysé **en deux passes** : [`extraire_equipement`] (pure) repère
//!    `devices/device=<id>/config` ; le routeur charge alors le schéma de cet équipement
//!    (`Coeur::schema_equipement`) ; [`analyser_uri`] décode ensuite avec le schéma préchargé.
//! 3. Une lecture appelle `Coeur::lire_config` ou `lire_etat`, puis `encoder_json_cible` ou
//!    l'encodeur XML. Une écriture appelle `Coeur::preparer_plan` puis `appliquer_plan` : **une**
//!    transaction M4, **sans passer par `candidate`** (qui est partagé et protégé par les verrous).
//!    Le comportement est celui de `RFC8040-1.4-MUST-1` (validation puis commit aussitôt). Message
//!    de commit `restconf <MÉTHODE> <uri>` ; la réponse porte `Nos-Transaction-Id`. Un verrou
//!    NETCONF ou un commit confirmé d'une autre session refuse avec `409`.
//! 4. Une erreur devient un corps `ietf-restconf:errors` ([`reponse_erreur`]) avec le statut de
//!    `erreurs::statut_http`. Une réponse plus grande que `taille_reponse_max` est remplacée par une
//!    erreur `too-big`.
//!
//! # En-têtes
//!
//! `OPTIONS` répond `Allow` (et `Accept-Patch: application/yang-data+json, application/yang-data+xml`
//! pour une ressource de données). Un `405` porte aussi `Allow`. Les réponses de lecture portent
//! `Cache-Control: no-cache`. `ETag` et `Last-Modified` accompagnent la configuration.
//!
//! # Statuts
//!
//! Ressource absente (`GET`, `HEAD`, `PATCH`, `DELETE`) : `404` + `invalid-value`, **y compris** une
//! liste ou liste de feuilles du schéma sans entrée (RFC 8040 §4.3). NSO répond `204` à ce dernier
//! cas : l'écart est une question ouverte, à comparer par le scénario n° 06 de WP424T. `POST` d'un
//! enfant existant : `409` + `data-exists`. `Content-Type` absent avec un corps : `400` ; type
//! inconnu : `415` ; méthode non permise : `405`.
//!
//! Corps : WP412 (lecture) et WP414 (écriture).
//!
//! ```no_run
//! use nos_north::restconf::donnees::{traiter, RequeteRestconf};
//!
//! # async fn exemple(contexte: &nos_north::tls::ContextePortes, requete: &RequeteRestconf) {
//! let reponse = traiter(contexte, requete).await;
//! println!("{}", reponse.statut);
//! # }
//! ```

use std::sync::Arc;

use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::codec_json::{
    ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, decoder_json, encoder_json,
    encoder_json_cible,
};
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
use nos_data::defauts::ModeDefauts;
use nos_data::fusion::{OperationParDefaut, appliquer_edition};
use nos_data::validation::Portee;
use nos_store::moteur::IdEquipement;
use nos_txn::plan::CibleModification;
use nos_yang::contexte::ContexteYang;
use sha2::{Digest, Sha256};

use super::requete::MethodeHttp;
use crate::erreurs::{ErreurNord, EtiquetteErreur, SituationHttp, TypeErreur, statut_http};
use crate::tls::{
    ActionAcces, CibleNord, ContextePortes, Datastore, Identite, ModificationNord,
    OptionsCommitNord, VersionLue,
};

/// Format d'un corps RESTCONF.
///
/// ```
/// use nos_north::restconf::donnees::FormatCorps;
///
/// assert_eq!(FormatCorps::Json.type_media(), "application/yang-data+json");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatCorps {
    /// `application/yang-data+json` (RFC 7951).
    Json,
    /// `application/yang-data+xml`.
    Xml,
}

impl FormatCorps {
    /// Le type de média. Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::donnees::FormatCorps;
    ///
    /// assert_eq!(FormatCorps::Xml.type_media(), "application/yang-data+xml");
    /// ```
    pub fn type_media(self) -> &'static str {
        match self {
            FormatCorps::Json => "application/yang-data+json",
            FormatCorps::Xml => "application/yang-data+xml",
        }
    }
}

/// Une requête RESTCONF reçue (déjà authentifiée, corps déjà borné).
///
/// Le `Debug` est écrit à la main : il ne montre **ni en-têtes ni corps** (`Authorization`, cookies,
/// valeurs de configuration), seulement la méthode, l'URI sans requête, le nombre d'en-têtes, la
/// taille du corps et l'identité.
///
/// ```
/// use nos_north::restconf::donnees::RequeteRestconf;
/// use nos_north::restconf::requete::MethodeHttp;
/// use nos_north::tls::{Identite, Methode, Porte};
///
/// let identite = Identite::nouvelle("alice", Methode::MotDePasse, std::net::IpAddr::from([192, 0, 2, 7]), Porte::Restconf);
/// let r = RequeteRestconf {
///     methode: MethodeHttp::Get,
///     uri: "/restconf/data".to_owned(),
///     en_tetes: vec![("Accept".to_owned(), "application/yang-data+json".to_owned())],
///     corps: Vec::new(),
///     identite,
/// };
/// assert_eq!(r.en_tete("accept"), Some("application/yang-data+json"));
/// assert!(!format!("{r:?}").contains("yang-data"));
/// ```
#[derive(Clone)]
pub struct RequeteRestconf {
    /// Méthode.
    pub methode: MethodeHttp,
    /// URI brut : chemin et requête (`/restconf/data/...?depth=2`).
    pub uri: String,
    /// En-têtes (noms comparés sans tenir compte de la casse).
    pub en_tetes: Vec<(String, String)>,
    /// Corps (vide sans corps).
    pub corps: Vec<u8>,
    /// Identité authentifiée du client.
    pub identite: Identite,
}

impl std::fmt::Debug for RequeteRestconf {
    /// Méthode, chemin sans paramètres, nombre d'en-têtes, taille du corps, identité.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequeteRestconf")
            .field("methode", &self.methode)
            .field("chemin", &self.uri.split('?').next().unwrap_or_default())
            .field("en_tetes", &self.en_tetes.len())
            .field("corps", &self.corps.len())
            .field("identite", &self.identite)
            .finish()
    }
}

impl RequeteRestconf {
    /// Valeur du premier en-tête de ce nom (casse ignorée). Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::donnees::RequeteRestconf;
    ///
    /// # fn exemple(r: &RequeteRestconf) {
    /// let _ = r.en_tete("Content-Type");
    /// # }
    /// ```
    pub fn en_tete(&self, nom: &str) -> Option<&str> {
        self.en_tetes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.as_str())
    }
}

/// Une réponse RESTCONF à envoyer. Le `Debug` écrit le statut et les tailles, jamais le corps ni les
/// valeurs d'en-têtes (`Set-Cookie`, `ETag`).
///
/// ```
/// use nos_north::restconf::donnees::ReponseRestconf;
///
/// let r = ReponseRestconf::vide(204);
/// assert!(r.corps.is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ReponseRestconf {
    /// Statut HTTP.
    pub statut: u16,
    /// En-têtes (`Content-Type`, `ETag`, `Last-Modified`, `Location`, `Allow`, `Accept-Patch`,
    /// `Cache-Control`, `Nos-Transaction-Id`...).
    pub en_tetes: Vec<(String, String)>,
    /// Corps.
    pub corps: Vec<u8>,
}

impl std::fmt::Debug for ReponseRestconf {
    /// Statut, nombre d'en-têtes, taille du corps.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReponseRestconf")
            .field("statut", &self.statut)
            .field("en_tetes", &self.en_tetes.len())
            .field("corps", &self.corps.len())
            .finish()
    }
}

impl ReponseRestconf {
    /// Réponse sans en-tête ni corps. Fonction écrite.
    ///
    /// ```
    /// use nos_north::restconf::donnees::ReponseRestconf;
    ///
    /// assert_eq!(ReponseRestconf::vide(201).statut, 201);
    /// ```
    pub fn vide(statut: u16) -> ReponseRestconf {
        ReponseRestconf {
            statut,
            en_tetes: Vec::new(),
            corps: Vec::new(),
        }
    }
}

/// Ce qu'un URI désigne dans l'espace `/restconf`.
///
/// ```
/// use nos_north::restconf::donnees::RessourceRestconf;
///
/// assert_eq!(RessourceRestconf::Operations, RessourceRestconf::Operations);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RessourceRestconf {
    /// `/restconf` : la ressource API (traitée par `decouverte`).
    RacineApi,
    /// `/restconf/data` et dessous : le datastore (cible `CibleNord::Serveur` avec le chemin vide) ou
    /// un nœud.
    Donnees(CibleNord),
    /// `/restconf/operations` : la liste des RPC.
    Operations,
    /// `/restconf/operations/<module>:<rpc>` : une RPC (le chemin est un chemin du serveur).
    Rpc(CibleNord),
    /// `/restconf/yang-library-version`, `/restconf/data/ietf-restconf-monitoring:...` : traitées par
    /// `decouverte`.
    Decouverte,
}

/// Résultat de la première passe de l'analyse d'URI : où se trouve, s'il y en a un, le montage d'un
/// équipement.
///
/// ```
/// use nos_north::restconf::donnees::ExtractionUri;
///
/// let e = ExtractionUri { equipement: None };
/// assert!(e.equipement.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionUri {
    /// L'équipement visé et la partie de l'URI après `config` (déjà décodée en pourcentage), ou
    /// `None` si l'URI reste dans l'arbre du serveur.
    pub equipement: Option<(IdEquipement, String)>,
}

/// **Première passe**, pure et sans schéma : repère `devices/device=<id>/config` dans l'URI (sans la
/// requête `?...`) et rend l'identifiant décodé de l'équipement et le reste de l'URI. Le routeur
/// charge ensuite le schéma de l'équipement. Fonction pure (cible de fuzzing). Identifiant
/// invalide : `Protocole` (`invalid-value`, `400`). Corps : WP412.
///
/// # Erreurs
///
/// [`ErreurNord::Protocole`].
///
/// ```no_run
/// use nos_north::restconf::donnees::extraire_equipement;
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let e = extraire_equipement("/restconf/data/ncs:devices/device=r1/config/interface=eth0")?;
/// assert!(e.equipement.is_some());
/// # Ok(()) }
/// ```
pub fn extraire_equipement(uri: &str) -> Result<ExtractionUri, ErreurNord> {
    let path = uri.split('?').next().unwrap_or_default();
    if path.len() > 8192 {
        return Err(protocole(
            EtiquetteErreur::TooBig,
            "URI RESTCONF trop longue",
        ));
    }
    let segments = path.strip_prefix("/restconf/data/").unwrap_or_default();
    let parts: Vec<&str> = segments.split('/').collect();
    for i in 0..parts.len().saturating_sub(2) {
        if parts[i].ends_with(":devices")
            && parts[i + 1].starts_with("device=")
            && parts[i + 2] == "config"
        {
            let id_texte = decode_pct(parts[i + 1].trim_start_matches("device="))?;
            let id = IdEquipement::nouveau(&id_texte).map_err(|_| {
                protocole(
                    EtiquetteErreur::InvalidValue,
                    "identifiant d'équipement invalide",
                )
            })?;
            let reste = parts.get(i + 3..).unwrap_or_default().join("/");
            return Ok(ExtractionUri {
                equipement: Some((id, reste)),
            });
        }
    }
    Ok(ExtractionUri { equipement: None })
}

/// **Seconde passe** : décode un URI RESTCONF **sans** la requête (`?...`) avec les schémas déjà
/// chargés. `schema_equipement` est `Some` si et seulement si [`extraire_equipement`] a trouvé un
/// équipement ; la partie avant `config` est résolue dans `schema_serveur`, celle après dans le schéma
/// de l'équipement. Fonction pure (lecteur de fuzzing, aucun accès au cœur).
///
/// Règles : encodage en pourcentage (RFC 3986), clés de liste séparées par `,`, préfixe de module sur
/// le premier nœud et quand le module change (RFC 8040 §3.5.3). Une clé fausse, un nœud inconnu ou un
/// schéma d'équipement absent donnent `Protocole` (`invalid-value`, ressource cible absente : `404`).
///
/// # Erreurs
///
/// [`ErreurNord::Protocole`].
///
/// ```no_run
/// use nos_north::restconf::donnees::analyser_uri;
///
/// # fn exemple(serveur: &nos_yang::contexte::ContexteYang, equipement: &nos_yang::contexte::ContexteYang) -> Result<(), nos_north::erreurs::ErreurNord> {
/// let r = analyser_uri("/restconf/data/ncs:devices/device=r1/config", serveur, Some(equipement))?;
/// println!("{r:?}");
/// # Ok(()) }
/// ```
pub fn analyser_uri(
    uri: &str,
    schema_serveur: &ContexteYang,
    schema_equipement: Option<&ContexteYang>,
) -> Result<RessourceRestconf, ErreurNord> {
    let path = uri.split('?').next().unwrap_or_default();
    if path == "/restconf/data" || path == "/restconf/data/" {
        return Ok(RessourceRestconf::Donnees(CibleNord::Serveur(
            CheminDonnees::racine(),
        )));
    }
    if path.starts_with("/restconf/operations/") {
        return Ok(RessourceRestconf::Rpc(CibleNord::Serveur(
            CheminDonnees::racine(),
        )));
    }
    if path == "/restconf/operations" {
        return Ok(RessourceRestconf::Operations);
    }
    if !path.starts_with("/restconf/data/") {
        return Err(protocole(
            EtiquetteErreur::InvalidValue,
            "URI hors de /restconf/data",
        ));
    }
    let extraction = extraire_equipement(path)?;
    let (schema, cible, suffixe) = match &extraction.equipement {
        Some((id, reste)) => {
            let Some(schema) = schema_equipement else {
                return Err(protocole(
                    EtiquetteErreur::InvalidValue,
                    "schéma d'équipement non chargé",
                ));
            };
            (schema, Some(id.clone()), reste.clone())
        }
        None => (
            schema_serveur,
            None,
            path.trim_start_matches("/restconf/data/").to_owned(),
        ),
    };
    if suffixe.is_empty() {
        return Ok(RessourceRestconf::Donnees(if let Some(id) = cible {
            CibleNord::Equipement {
                id,
                chemin: CheminDonnees::racine(),
            }
        } else {
            CibleNord::Serveur(CheminDonnees::racine())
        }));
    }
    let chemin_uri = uri_vers_chemin(&suffixe, schema)?;
    let chemin = chemin_uri;
    let cible_nord = if let Some(id) = cible {
        CibleNord::Equipement { id, chemin }
    } else {
        CibleNord::Serveur(chemin)
    };
    Ok(RessourceRestconf::Donnees(cible_nord))
}

/// Point d'entrée des ressources de données : répartit par méthode vers [`lire`], [`creer`],
/// [`remplacer`], [`modifier`], [`supprimer`] ; `OPTIONS` répond `Allow`. Une méthode non permise sur
/// la ressource : `405` avec `Allow`. Ne rend jamais d'erreur Rust : toute erreur devient une
/// [`ReponseRestconf`].
///
/// ```no_run
/// use nos_north::restconf::donnees::{traiter, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = traiter(c, r).await;
/// # }
/// ```
pub async fn traiter(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    if requete.uri.len() > contexte.limites.longueur_uri_max {
        let mut r = reponse_erreur(
            &protocole(EtiquetteErreur::TooBig, "URI RESTCONF trop longue"),
            SituationHttp::Generale,
            format_accept(requete),
        );
        r.statut = 414;
        return r;
    }
    let path = requete.uri.split('?').next().unwrap_or_default();
    if requete.methode == MethodeHttp::Options
        && path != "/restconf/data"
        && path != "/restconf/data/"
        && !path.starts_with("/restconf/data/")
        && path != "/restconf/operations"
        && !path.starts_with("/restconf/operations/")
    {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::InvalidValue,
                "URI hors de l'espace de données RESTCONF",
            ),
            SituationHttp::RessourceCibleAbsente,
            format_accept(requete),
        );
    }
    if requete.methode == MethodeHttp::Options {
        let extraction = match extraire_equipement(path) {
            Ok(v) => v,
            Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete)),
        };
        let serveur = contexte.coeur.schema_serveur();
        let equipement = if let Some((id, _)) = extraction.equipement {
            match contexte.coeur.schema_equipement(&id).await {
                Ok(s) => Some(s),
                Err(e) => {
                    return reponse_erreur(
                        &erreur_cible_absente(e),
                        SituationHttp::RessourceCibleAbsente,
                        format_accept(requete),
                    );
                }
            }
        } else {
            None
        };
        if let Err(e) = analyser_uri(path, &serveur, equipement.as_deref()) {
            return reponse_erreur(
                &e,
                SituationHttp::RessourceCibleAbsente,
                format_accept(requete),
            );
        }
    }
    let mut rep = match requete.methode {
        MethodeHttp::Get | MethodeHttp::Head => lire(contexte, requete).await,
        MethodeHttp::Options => options(requete),
        MethodeHttp::Post => creer(contexte, requete).await,
        MethodeHttp::Put => remplacer(contexte, requete).await,
        MethodeHttp::Patch => modifier(contexte, requete).await,
        MethodeHttp::Delete => supprimer(contexte, requete).await,
    };
    if !rep
        .en_tetes
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("Cache-Control"))
    {
        rep.en_tetes
            .push(("Cache-Control".into(), "no-cache".into()));
    }
    if requete.methode == MethodeHttp::Head {
        rep.corps.clear();
    }
    rep
}

/// `GET` et `HEAD` : lit un nœud ou le datastore, selon les paramètres (`content`, `depth`, `fields`,
/// `exclude`, `with-defaults`), avec `ETag` et `Last-Modified` pour une ressource de configuration.
/// Tout nœud absent, liste ou liste de feuilles sans entrée comprises : `404` + `invalid-value`.
///
/// ```no_run
/// use nos_north::restconf::donnees::{lire, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = lire(c, r).await;
/// # }
/// ```
pub async fn lire(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    let schema_serveur = contexte.coeur.schema_serveur();
    let extraction = match extraire_equipement(&requete.uri) {
        Ok(x) => x,
        Err(e) => {
            let situation = if matches!(&e, ErreurNord::Protocole { message, .. } if message.contains("hors de /restconf/data"))
            {
                SituationHttp::RessourceCibleAbsente
            } else {
                SituationHttp::Generale
            };
            return reponse_erreur(&e, situation, format_accept(requete));
        }
    };
    let schema_equipement = if let Some((id, _)) = &extraction.equipement {
        match contexte.coeur.schema_equipement(id).await {
            Ok(s) => Some(s),
            Err(e) => {
                return reponse_erreur(
                    &erreur_cible_absente(e),
                    SituationHttp::RessourceCibleAbsente,
                    format_accept(requete),
                );
            }
        }
    } else {
        None
    };
    let ressource = match analyser_uri(
        requete.uri.split('?').next().unwrap_or_default(),
        &schema_serveur,
        schema_equipement.as_deref(),
    ) {
        Ok(RessourceRestconf::Donnees(c)) => c,
        Ok(_) => {
            let mut rep = reponse_erreur(
                &protocole(
                    EtiquetteErreur::OperationNotSupported,
                    "GET non pris en charge sur cette ressource",
                ),
                SituationHttp::MethodeRefusee,
                format_accept(requete),
            );
            rep.en_tetes
                .retain(|(n, _)| !n.eq_ignore_ascii_case("Allow"));
            rep.en_tetes.push(("Allow".into(), "POST, OPTIONS".into()));
            return rep;
        }
        Err(e) => {
            let situation = if matches!(&e, ErreurNord::Protocole { message, .. } if message.contains("hors de /restconf/data"))
            {
                SituationHttp::RessourceCibleAbsente
            } else {
                SituationHttp::Generale
            };
            return reponse_erreur(&e, situation, format_accept(requete));
        }
    };
    if let Err(e) = contexte
        .coeur
        .autoriser(&requete.identite, ActionAcces::Lecture, &ressource)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete));
    }
    let etat = match contexte
        .coeur
        .lire_etat(&requete.identite, &ressource)
        .await
    {
        Ok(arbre) => arbre,
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete)),
    };
    let config = contexte
        .coeur
        .lire_config(
            &requete.identite,
            Datastore::Running,
            &ressource,
            VersionLue::Courante,
        )
        .await;
    let mut arbre = match config {
        Ok(Some(a)) => a,
        Ok(None) => {
            let root = contexte
                .coeur
                .lire_config(
                    &requete.identite,
                    Datastore::Running,
                    &CibleNord::Serveur(CheminDonnees::racine()),
                    VersionLue::Courante,
                )
                .await;
            let Ok(Some(root)) = root else {
                return absent(requete);
            };
            let complet = nos_data::defauts::forme_complete(&root);
            if complet.obtenir(ressource.chemin()).is_some() {
                complet
            } else if etat.is_some() {
                root
            } else {
                return absent(requete);
            }
        }
        Err(e) => {
            let e = erreur_cible_absente(e);
            let situation = if matches!(
                &e,
                ErreurNord::Protocole {
                    etiquette: EtiquetteErreur::InvalidValue,
                    ..
                }
            ) {
                SituationHttp::RessourceCibleAbsente
            } else {
                SituationHttp::Generale
            };
            return reponse_erreur(&e, situation, format_accept(requete));
        }
    };
    if !ressource.chemin().est_racine() && arbre.obtenir(ressource.chemin()).is_none() {
        let root = contexte
            .coeur
            .lire_config(
                &requete.identite,
                Datastore::Running,
                &CibleNord::Serveur(CheminDonnees::racine()),
                VersionLue::Courante,
            )
            .await;
        if let Ok(Some(root)) = root {
            let complet = nos_data::defauts::forme_complete(&root);
            if complet.obtenir(ressource.chemin()).is_some() {
                arbre = complet;
            }
        }
    }
    let etag = empreinte_http(&arbre);
    let last_modified = date_derniere_modification(contexte, &requete.identite).await;
    if ressource.chemin().etapes().iter().any(|e| e.nom == "etat") {
        if let Some(state_tree) = etat.as_ref() {
            arbre = state_tree.clone();
        }
    } else if let Some(a) = etat.as_ref() {
        let vide = nos_data::arbre::ArbreDonnees::nouveau(arbre.schema().clone());
        if let Ok(diff) = nos_data::diff::diff(&vide, a) {
            let edition = diff.en_edition(nos_data::fusion::Suppression::Delete);
            let _ = appliquer_edition(&mut arbre, &edition, OperationParDefaut::Fusion);
        }
    }
    let format = format_accept(requete);
    if let Some(accept) = requete.en_tete("Accept")
        && !accept.contains("*/*")
        && !accept.contains(format.type_media())
    {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::InvalidValue,
                "aucune représentation acceptable",
            ),
            SituationHttp::RepresentationNonServie,
            format,
        );
    }
    if requete
        .en_tete("If-None-Match")
        .is_some_and(|v| v == "*" || v.split(',').any(|x| x.trim() == etag))
    {
        let mut rep = ReponseRestconf::vide(304);
        rep.en_tetes.push(("ETag".into(), etag));
        rep.en_tetes.push(("Last-Modified".into(), last_modified));
        return rep;
    }
    if let Some(date) = requete.en_tete("If-Modified-Since")
        && date_en_secondes(date)
            .zip(date_en_secondes(&last_modified))
            .is_some_and(|(date, modifie)| date >= modifie)
    {
        let mut rep = ReponseRestconf::vide(304);
        rep.en_tetes.push(("ETag".into(), etag));
        rep.en_tetes.push(("Last-Modified".into(), last_modified));
        return rep;
    }
    let chemin = ressource.chemin();
    let encoded = match format {
        FormatCorps::Json if chemin.est_racine() => Ok(encoder_json(
            &arbre,
            &OptionsEncodageJson {
                mode_defauts: query_defaults(&requete.uri),
                portee: Portee::Tout,
                enveloppe: Some(nos_data::codec_json::EnveloppeJson::Data),
                ..OptionsEncodageJson::default()
            },
        )
        .into_bytes()),
        FormatCorps::Json
            if chemin
                .etapes()
                .last()
                .is_some_and(|e| matches!(e.predicat, Predicat::Aucun)) =>
        {
            let mode = if schema_serveur
                .noeud(&chemin_schema_sans_predicats(chemin))
                .is_ok_and(|n| !n.defauts().is_empty())
            {
                ModeDefauts::RapporterTout
            } else {
                query_defaults(&requete.uri)
            };
            let full = encoder_json(
                &arbre,
                &OptionsEncodageJson {
                    mode_defauts: mode,
                    portee: Portee::Tout,
                    ..OptionsEncodageJson::default()
                },
            );
            match extraire_membre_json(&full, chemin) {
                Some(v) => Ok(serde_json::to_vec(&v).unwrap_or_default()),
                None => Err(nos_data::erreurs::ErreurDonnees::CheminInconnu {
                    chemin: chemin.clone(),
                }),
            }
        }
        FormatCorps::Json => encoder_json_cible(
            &arbre,
            chemin,
            &OptionsEncodageJson {
                mode_defauts: if schema_serveur
                    .noeud(&chemin_schema_sans_predicats(chemin))
                    .is_ok_and(|n| !n.defauts().is_empty())
                {
                    ModeDefauts::RapporterTout
                } else {
                    query_defaults(&requete.uri)
                },
                portee: Portee::Tout,
                ..OptionsEncodageJson::default()
            },
        )
        .map(|s| s.into_bytes()),
        FormatCorps::Xml => Ok(encoder_xml(
            &arbre,
            &OptionsEncodage {
                enveloppe: Some(nos_data::codec_xml::Enveloppe::Data),
                ..OptionsEncodage::default()
            },
        )
        .into_bytes()),
    };
    match encoded {
        Ok(corps) => {
            if format == FormatCorps::Xml
                && !chemin.est_racine()
                && schema_noeud_liste(
                    schema_equipement.as_deref().unwrap_or(&schema_serveur),
                    chemin,
                )
            {
                let full = encoder_json(&arbre, &OptionsEncodageJson::default());
                let count = extraire_membre_json(&full, chemin)
                    .and_then(|v| v.as_object().and_then(|o| o.values().next()).cloned())
                    .and_then(|v| v.as_array().map(Vec::len));
                if count.is_some_and(|n| n > 1) {
                    return reponse_erreur(
                        &protocole(
                            EtiquetteErreur::MalformedMessage,
                            "XML ne peut représenter plusieurs instances dans une réponse",
                        ),
                        SituationHttp::Generale,
                        format,
                    );
                }
            }
            let rep = ReponseRestconf {
                statut: 200,
                en_tetes: vec![
                    ("Content-Type".into(), format.type_media().into()),
                    ("Cache-Control".into(), "no-cache".into()),
                    ("ETag".into(), etag.clone()),
                    ("Last-Modified".into(), last_modified.clone()),
                ],
                corps,
            };
            if rep.corps.len() > contexte.limites.taille_reponse_max {
                return reponse_erreur(
                    &protocole(EtiquetteErreur::TooBig, "réponse RESTCONF trop volumineuse"),
                    SituationHttp::ReponseTropGrosse,
                    format,
                );
            }
            rep
        }
        Err(e) => reponse_erreur(
            &erreur_donnees(e, true),
            SituationHttp::RessourceCibleAbsente,
            format,
        ),
    }
}

/// `POST` de création d'un enfant (RFC 8040 §4.4.1) : `201` + `Location`. Enfant existant : `409` +
/// `data-exists`. Si l'URI désigne une action, délègue à `operations::executer_action`.
///
/// ```no_run
/// use nos_north::restconf::donnees::{creer, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = creer(c, r).await;
/// # }
/// ```
pub async fn creer(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    let (schema, cible, chemin) = match cible_et_schema(contexte, requete).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if requete.corps.is_empty() {
        return reponse_erreur(
            &protocole(EtiquetteErreur::MalformedMessage, "POST exige un corps"),
            SituationHttp::Generale,
            format_accept(requete),
        );
    }
    let format = match format_entree(requete) {
        Ok(f) => f,
        Err(r) => return r,
    };
    if format == FormatCorps::Json && json_post_multiple(&requete.corps) {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::MalformedMessage,
                "POST doit contenir une seule instance",
            ),
            SituationHttp::Generale,
            format,
        );
    }
    let parent = chemin.clone();
    let decoded = match decoder_corps(
        schema.clone(),
        requete,
        format,
        ContexteDecodageJson::Enfant(parent),
    ) {
        Ok(a) => a,
        Err(e) => {
            return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
        }
    };
    if let Err(e) = contexte
        .coeur
        .autoriser(&requete.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    let Ok(Some(mut running)) = contexte
        .coeur
        .lire_config(
            &requete.identite,
            Datastore::Running,
            &CibleNord::Serveur(CheminDonnees::racine()),
            VersionLue::Courante,
        )
        .await
    else {
        return absent(requete);
    };
    let location = location_post(&requete.uri, &schema, &chemin, &requete.corps);
    let posted_path = location.as_deref().and_then(|uri| {
        let suffix = uri
            .split('?')
            .next()
            .unwrap_or_default()
            .trim_start_matches("/restconf/data/");
        uri_vers_chemin(suffix, &schema).ok()
    });
    if posted_path
        .as_ref()
        .is_some_and(|path| running.obtenir(path).is_some())
    {
        return reponse_erreur(
            &protocole(EtiquetteErreur::DataExists, "l'instance existe déjà"),
            SituationHttp::Generale,
            format,
        );
    }
    if let Err(e) = fusionner_arbre(&mut running, &decoded) {
        return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
    }
    executer_ecriture(contexte, requete, cible, running, 201, location, format).await
}

/// `PUT` : remplace ou crée la ressource (`201` si créée, `204` sinon). Corps et URI doivent désigner
/// la même ressource (`ValeurInvalide` du codec : `400`). `If-Match` / `If-Unmodified-Since` faux :
/// `412`.
///
/// ```no_run
/// use nos_north::restconf::donnees::{remplacer, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = remplacer(c, r).await;
/// # }
/// ```
pub async fn remplacer(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    ecrire(contexte, requete, false).await
}

/// `PATCH` de fusion en texte simple (RFC 8040 §4.6.1) : `204`. Ressource absente : `404`.
///
/// ```no_run
/// use nos_north::restconf::donnees::{modifier, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = modifier(c, r).await;
/// # }
/// ```
pub async fn modifier(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    ecrire(contexte, requete, true).await
}

/// `DELETE` : `204`. Ressource absente : `404` + `invalid-value`.
///
/// ```no_run
/// use nos_north::restconf::donnees::{supprimer, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = supprimer(c, r).await;
/// # }
/// ```
pub async fn supprimer(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    let (schema, cible, chemin) = match cible_et_schema(contexte, requete).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if chemin.est_racine() {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::InvalidValue,
                "DELETE du datastore entier interdit",
            ),
            SituationHttp::Generale,
            format_accept(requete),
        );
    }
    if chemin
        .etapes()
        .last()
        .is_some_and(|e| matches!(e.predicat, Predicat::Aucun))
        && schema
            .noeud(&chemin_schema_sans_predicats(&chemin))
            .is_ok_and(|n| {
                matches!(
                    n.genre(),
                    nos_yang::schema::GenreNoeud::Liste
                        | nos_yang::schema::GenreNoeud::ListeFeuilles
                )
            })
    {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::InvalidValue,
                "DELETE doit viser une instance unique de liste",
            ),
            SituationHttp::Generale,
            format_accept(requete),
        );
    }
    let Ok(Some(mut running)) = contexte
        .coeur
        .lire_config(
            &requete.identite,
            Datastore::Running,
            &CibleNord::Serveur(CheminDonnees::racine()),
            VersionLue::Courante,
        )
        .await
    else {
        return absent(requete);
    };
    if let Some(rep) = verifier_preconditions(contexte, requete, &cible, &chemin).await {
        return rep;
    }
    match running.supprimer(&chemin) {
        Ok(true) => {}
        _ => return absent(requete),
    }
    executer_ecriture(
        contexte,
        requete,
        cible,
        running,
        204,
        None,
        format_accept(requete),
    )
    .await
}

/// Construit la réponse d'erreur RESTCONF (`ietf-restconf:errors`, RFC 8040 §7.1,
/// `RFC8040-7.1-MUST-1`) au format demandé : statut tiré de `erreurs::statut_http`, type de contenu
/// de l'erreur, tous les champs de l'erreur (`error-type`, `error-tag`, `error-app-tag`,
/// `error-path`, `error-message`, `error-info`), `WWW-Authenticate: Basic realm="nos"` pour un `401`,
/// `Allow` pour un `405`. Aucun secret dans le corps. Partagée par `donnees`, `operations` et
/// `decouverte`.
///
/// ```no_run
/// use nos_north::erreurs::{ErreurNord, SituationHttp};
/// use nos_north::restconf::donnees::{reponse_erreur, FormatCorps};
///
/// let e = ErreurNord::Usage { message: "chemin mal écrit".to_owned() };
/// let r = reponse_erreur(&e, SituationHttp::Generale, FormatCorps::Json);
/// assert_eq!(r.statut, 400);
/// ```
pub fn reponse_erreur(
    erreur: &ErreurNord,
    situation: crate::erreurs::SituationHttp,
    format: FormatCorps,
) -> ReponseRestconf {
    let (tag, kind, message, path, app, info) = match erreur {
        ErreurNord::Protocole {
            type_erreur,
            etiquette,
            chemin,
            message,
            app_tag,
            info,
        } => (
            *etiquette,
            *type_erreur,
            message.clone(),
            chemin.clone(),
            app_tag.clone(),
            info.clone(),
        ),
        ErreurNord::Donnees(e) => (
            EtiquetteErreur::depuis_texte(e.etiquette_netconf())
                .unwrap_or(EtiquetteErreur::OperationFailed),
            TypeErreur::Application,
            e.to_string(),
            None,
            e.etiquette_application().map(str::to_owned),
            Vec::new(),
        ),
        ErreurNord::Limite { limite, maximum } => (
            EtiquetteErreur::TooBig,
            TypeErreur::Transport,
            format!("limite {limite} dépassée (maximum {maximum})"),
            None,
            None,
            Vec::new(),
        ),
        ErreurNord::Authentification { raison } => (
            EtiquetteErreur::AccessDenied,
            TypeErreur::Application,
            raison.clone(),
            None,
            None,
            Vec::new(),
        ),
        ErreurNord::Transaction(e) => match e.as_ref() {
            nos_txn::erreurs::ErreurTxn::EquipementNonSynchronise { equipement } => (
                EtiquetteErreur::OperationFailed,
                TypeErreur::Application,
                format!(
                    "équipement {equipement} jamais synchronisé : aucune copie de configuration"
                ),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::VerrouNonObtenu { .. } => (
                EtiquetteErreur::LockDenied,
                TypeErreur::Application,
                e.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::ConflitTransaction { .. }
            | nos_txn::erreurs::ErreurTxn::ConfirmationExpiree { .. } => (
                EtiquetteErreur::InUse,
                TypeErreur::Application,
                e.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::EquipementInconnu { .. } => (
                EtiquetteErreur::InvalidValue,
                TypeErreur::Application,
                e.to_string(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::ValidationRefusee(rapport) => (
                EtiquetteErreur::InvalidValue,
                TypeErreur::Application,
                e.to_string(),
                rapport.premiere().map(|v| v.chemin.to_string()),
                None,
                Vec::new(),
            ),
            _ => (
                EtiquetteErreur::OperationFailed,
                TypeErreur::Application,
                e.to_string(),
                None,
                None,
                Vec::new(),
            ),
        },
        other => (
            EtiquetteErreur::OperationFailed,
            TypeErreur::Application,
            other.to_string(),
            None,
            None,
            Vec::new(),
        ),
    };
    let statut = if matches!(&erreur, ErreurNord::Transaction(e) if matches!(e.as_ref(), nos_txn::erreurs::ErreurTxn::EquipementNonSynchronise { .. }))
    {
        409
    } else {
        statut_http(tag, situation)
    };
    let mut fields = serde_json::Map::new();
    fields.insert(
        "error-type".into(),
        serde_json::Value::String(kind.texte().into()),
    );
    fields.insert(
        "error-tag".into(),
        serde_json::Value::String(tag.texte().into()),
    );
    fields.insert(
        "error-severity".into(),
        serde_json::Value::String("error".into()),
    );
    if let Some(v) = path {
        fields.insert("error-path".into(), serde_json::Value::String(v));
    }
    if let Some(v) = app {
        fields.insert("error-app-tag".into(), serde_json::Value::String(v));
    }
    fields.insert(
        "error-message".into(),
        serde_json::Value::String(message.clone()),
    );
    if !info.is_empty() {
        let mut details = serde_json::Map::new();
        for (k, v) in &info {
            details.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        fields.insert("error-info".into(), serde_json::Value::Object(details));
    }
    let body_json = serde_json::json!({"ietf-restconf:errors":{"error":[fields]}});
    let body = if format == FormatCorps::Json {
        serde_json::to_vec(&body_json).unwrap_or_default()
    } else {
        format!("<errors xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\"><error><error-type>{}</error-type><error-tag>{}</error-tag><error-severity>error</error-severity><error-message>{}</error-message></error></errors>", kind.texte(), tag.texte(), xml_escape(&message)).into_bytes()
    };
    let mut rep = ReponseRestconf {
        statut,
        en_tetes: vec![
            ("Content-Type".into(), format.type_media().into()),
            ("Cache-Control".into(), "no-cache".into()),
        ],
        corps: body,
    };
    if statut == 401 {
        rep.en_tetes
            .push(("WWW-Authenticate".into(), "Basic realm=\"nos\"".into()));
    }
    if statut == 405 {
        rep.en_tetes
            .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
    }
    rep
}

fn protocole(etiquette: EtiquetteErreur, message: &str) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Application,
        etiquette,
        chemin: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn erreur_donnees(e: nos_data::erreurs::ErreurDonnees, uri: bool) -> ErreurNord {
    let tag = EtiquetteErreur::depuis_texte(e.etiquette_netconf())
        .unwrap_or(EtiquetteErreur::OperationFailed);
    let message = e.to_string();
    let situation = if uri
        && matches!(
            tag,
            EtiquetteErreur::UnknownElement | EtiquetteErreur::InvalidValue
        ) {
        "ressource absente"
    } else {
        "données RESTCONF invalides"
    };
    let chemin = e.chemin().map(ToString::to_string).or_else(|| {
        if let nos_data::erreurs::ErreurDonnees::Validation(rapport) = &e {
            rapport.premiere().map(|v| v.chemin.to_string())
        } else {
            None
        }
    });
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Application,
        etiquette: tag,
        chemin,
        message: format!("{situation} : {message}"),
        app_tag: e.etiquette_application().map(str::to_owned),
        info: Vec::new(),
    }
}

fn erreur_cible_absente(erreur: ErreurNord) -> ErreurNord {
    let inconnu = match &erreur {
        ErreurNord::Transaction(e) => matches!(
            e.as_ref(),
            nos_txn::erreurs::ErreurTxn::EquipementInconnu { .. }
        ),
        ErreurNord::Equipement(e) => matches!(
            e.as_ref(),
            nos_devices::erreurs::ErreurEquipement::EquipementInconnu { .. }
        ),
        _ => false,
    };
    if inconnu {
        protocole(EtiquetteErreur::InvalidValue, &erreur.to_string())
    } else {
        erreur
    }
}

fn json_post_multiple(corps: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(obj)) = serde_json::from_slice::<serde_json::Value>(corps)
    else {
        return false;
    };
    obj.len() != 1
        || obj
            .values()
            .any(|v| v.as_array().is_some_and(|items| items.len() > 1))
}

fn decode_pct(s: &str) -> Result<String, ErreurNord> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(protocole(
                    EtiquetteErreur::InvalidValue,
                    "échappement %xx incomplet dans l'URI",
                ));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|v| u8::from_str_radix(v, 16).ok())
                .ok_or_else(|| {
                    protocole(
                        EtiquetteErreur::InvalidValue,
                        "échappement %xx invalide dans l'URI",
                    )
                })?;
            out.push(hex);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        protocole(
            EtiquetteErreur::InvalidValue,
            "l'URI RESTCONF n'est pas en UTF-8",
        )
    })
}

fn uri_vers_chemin(uri: &str, schema: &ContexteYang) -> Result<CheminDonnees, ErreurNord> {
    let mut chemin = CheminDonnees::racine();
    for segment in uri.split('/').filter(|s| !s.is_empty()) {
        let (nom, brut) = segment
            .split_once('=')
            .map_or((segment, None), |(n, v)| (n, Some(v)));
        let nom = decode_pct(nom)?;
        let (module, local) = match nom.split_once(':') {
            Some((m, n)) => (Some(m.to_owned()), n.to_owned()),
            None => (chemin.etapes().last().and_then(|e| e.module.clone()), nom),
        };
        let schema_parent = CheminDonnees::depuis_etapes(
            chemin
                .etapes()
                .iter()
                .map(|e| Etape::simple(e.module.as_deref(), &e.nom))
                .collect(),
        );
        let base =
            schema_parent.joindre(Etape::nouvelle(module.as_deref(), &local, Predicat::Aucun));
        let noeud = schema
            .noeud(&base.to_string())
            .map_err(|e| protocole(EtiquetteErreur::UnknownElement, &e.to_string()))?;
        let predicat = if let Some(brut) = brut {
            let valeurs = brut
                .split(',')
                .map(decode_pct)
                .collect::<Result<Vec<_>, _>>()?;
            match noeud.genre() {
                nos_yang::schema::GenreNoeud::Liste => {
                    let cles = noeud.cles();
                    if cles.len() != valeurs.len() {
                        return Err(protocole(
                            EtiquetteErreur::InvalidValue,
                            "nombre de clés URI incorrect",
                        ));
                    }
                    Predicat::Cles(
                        cles.iter()
                            .zip(valeurs)
                            .map(|(k, v)| (k.nom().to_owned(), v))
                            .collect(),
                    )
                }
                nos_yang::schema::GenreNoeud::ListeFeuilles if valeurs.len() == 1 => {
                    Predicat::Valeur(valeurs.into_iter().next().unwrap_or_default())
                }
                nos_yang::schema::GenreNoeud::ListeFeuilles => {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "valeur de leaf-list invalide",
                    ));
                }
                _ => {
                    return Err(protocole(
                        EtiquetteErreur::InvalidValue,
                        "clé URI sur un nœud non-list",
                    ));
                }
            }
        } else {
            Predicat::Aucun
        };
        chemin = chemin.joindre(Etape::nouvelle(module.as_deref(), &local, predicat));
    }
    Ok(chemin)
}

fn format_accept(req: &RequeteRestconf) -> FormatCorps {
    match req
        .en_tete("Accept")
        .unwrap_or("application/yang-data+json")
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .split(';')
        .next()
        .unwrap_or("")
    {
        "application/yang-data+xml" => FormatCorps::Xml,
        _ => FormatCorps::Json,
    }
}

fn query_defaults(uri: &str) -> ModeDefauts {
    if uri
        .split_once('?')
        .is_some_and(|(_, q)| q.split('&').any(|p| p == "with-defaults=report-all"))
    {
        ModeDefauts::RapporterTout
    } else {
        ModeDefauts::Explicite
    }
}

fn absent(req: &RequeteRestconf) -> ReponseRestconf {
    reponse_erreur(
        &protocole(
            EtiquetteErreur::InvalidValue,
            "la ressource demandée n'existe pas",
        ),
        SituationHttp::RessourceCibleAbsente,
        format_accept(req),
    )
}

fn options(req: &RequeteRestconf) -> ReponseRestconf {
    let mut r = ReponseRestconf::vide(200);
    let operation = req
        .uri
        .split('?')
        .next()
        .unwrap_or_default()
        .starts_with("/restconf/operations");
    r.en_tetes.push((
        "Allow".into(),
        if operation {
            "POST, OPTIONS"
        } else {
            "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
        }
        .into(),
    ));
    if !operation {
        r.en_tetes.push((
            "Accept-Patch".into(),
            "application/yang-data+json, application/yang-data+xml".into(),
        ));
    }
    r
}

async fn ecrire(ctx: &ContextePortes, req: &RequeteRestconf, fusion: bool) -> ReponseRestconf {
    if req.corps.is_empty() {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::MissingElement,
                "un corps est obligatoire pour cette méthode",
            ),
            SituationHttp::Generale,
            format_accept(req),
        );
    }
    if req.corps.len() > ctx.limites.taille_message_max {
        return reponse_erreur(
            &ErreurNord::Limite {
                limite: "taille-message".into(),
                maximum: ctx.limites.taille_message_max as u64,
            },
            SituationHttp::Generale,
            format_accept(req),
        );
    }
    let format = match format_entree(req) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let (schema, cible, resource) = match cible_et_schema(ctx, req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let decoded = decoder_corps(
        schema.clone(),
        req,
        format,
        if resource.est_racine() {
            ContexteDecodageJson::Donnees
        } else {
            ContexteDecodageJson::Ressource(resource.clone())
        },
    );
    let voulue = match decoded {
        Ok(a) => a,
        Err(e) => {
            return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
        }
    };
    if let Err(e) = ctx
        .coeur
        .autoriser(&req.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    let current = ctx
        .coeur
        .lire_config(
            &req.identite,
            Datastore::Running,
            &match &cible {
                CibleNord::Serveur(_) => CibleNord::Serveur(CheminDonnees::racine()),
                CibleNord::Equipement { id, .. } => CibleNord::Equipement {
                    id: id.clone(),
                    chemin: CheminDonnees::racine(),
                },
            },
            VersionLue::Courante,
        )
        .await;
    let Ok(Some(mut arbre)) = current else {
        return absent(req);
    };
    if let Some(reponse) = verifier_preconditions(ctx, req, &cible, &resource).await {
        return reponse;
    }
    let existait = if resource.est_racine() {
        true
    } else {
        arbre.obtenir(&resource).is_some()
    };
    if fusion && !existait {
        return absent(req);
    }
    if !fusion && !resource.est_racine() {
        let _ = arbre.supprimer(&resource);
    }
    if resource.est_racine() {
        arbre = voulue;
    } else if let Err(e) = fusionner_arbre(&mut arbre, &voulue) {
        return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
    }
    let statut = if fusion || existait { 204 } else { 201 };
    executer_ecriture(
        ctx,
        req,
        cible,
        arbre,
        statut,
        if req.methode == MethodeHttp::Post {
            Some(
                location_post(&req.uri, &schema, &resource, &req.corps)
                    .unwrap_or_else(|| req_location(&req.uri)),
            )
        } else if statut == 201 {
            Some(req_location(&req.uri))
        } else {
            None
        },
        format,
    )
    .await
}

async fn cible_et_schema(
    ctx: &ContextePortes,
    req: &RequeteRestconf,
) -> Result<(Arc<ContexteYang>, CibleNord, CheminDonnees), ReponseRestconf> {
    let extraction = extraire_equipement(&req.uri)
        .map_err(|e| reponse_erreur(&e, SituationHttp::Generale, format_accept(req)))?;
    if let Some((id, reste)) = extraction.equipement {
        let schema = ctx.coeur.schema_equipement(&id).await.map_err(|e| {
            reponse_erreur(&e, SituationHttp::RessourceCibleAbsente, format_accept(req))
        })?;
        let chemin = uri_vers_chemin(&reste, &schema)
            .map_err(|e| reponse_erreur(&e, SituationHttp::Generale, format_accept(req)))?;
        Ok((
            schema,
            CibleNord::Equipement {
                id,
                chemin: chemin.clone(),
            },
            chemin,
        ))
    } else {
        let schema = ctx.coeur.schema_serveur();
        let suffixe = req
            .uri
            .split('?')
            .next()
            .unwrap_or_default()
            .trim_start_matches("/restconf/data")
            .trim_start_matches('/');
        let chemin = uri_vers_chemin(suffixe, &schema)
            .map_err(|e| reponse_erreur(&e, SituationHttp::Generale, format_accept(req)))?;
        Ok((schema, CibleNord::Serveur(chemin.clone()), chemin))
    }
}

fn format_entree(req: &RequeteRestconf) -> Result<FormatCorps, ReponseRestconf> {
    match req.en_tete("Content-Type") {
        None => Err(reponse_erreur(
            &protocole(
                EtiquetteErreur::MalformedMessage,
                "Content-Type absent avec un corps",
            ),
            SituationHttp::Generale,
            format_accept(req),
        )),
        Some(v) if v.starts_with("application/yang-data+json") => Ok(FormatCorps::Json),
        Some(v) if v.starts_with("application/yang-data+xml") => Ok(FormatCorps::Xml),
        Some(_) => Err(reponse_erreur(
            &protocole(
                EtiquetteErreur::InvalidValue,
                "type de contenu non pris en charge",
            ),
            SituationHttp::TypeMediaNonSupporte,
            format_accept(req),
        )),
    }
}

fn decoder_corps(
    schema: Arc<ContexteYang>,
    req: &RequeteRestconf,
    format: FormatCorps,
    contexte: ContexteDecodageJson,
) -> Result<nos_data::arbre::ArbreDonnees, nos_data::erreurs::ErreurDonnees> {
    match format {
        FormatCorps::Json => decoder_json(
            &schema,
            &req.corps,
            &contexte,
            &OptionsDecodageJson::default(),
        ),
        FormatCorps::Xml => decoder_xml(&schema, &req.corps, &OptionsDecodage::default()),
    }
}

fn schema_noeud_liste(schema: &ContexteYang, chemin: &CheminDonnees) -> bool {
    schema
        .noeud(&chemin_schema_sans_predicats(chemin))
        .is_ok_and(|n| {
            matches!(
                n.genre(),
                nos_yang::schema::GenreNoeud::Liste | nos_yang::schema::GenreNoeud::ListeFeuilles
            )
        })
}

fn chemin_schema_sans_predicats(chemin: &CheminDonnees) -> String {
    CheminDonnees::depuis_etapes(
        chemin
            .etapes()
            .iter()
            .map(|e| Etape::simple(e.module.as_deref(), &e.nom))
            .collect(),
    )
    .to_string()
}

fn fusionner_arbre(
    cible: &mut nos_data::arbre::ArbreDonnees,
    source: &nos_data::arbre::ArbreDonnees,
) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    for (chemin, noeud) in source.parcourir() {
        if let Some(valeur) = noeud.valeur() {
            cible.definir_feuille(&chemin, valeur.clone())?;
        } else if matches!(
            noeud.schema().genre(),
            nos_yang::schema::GenreNoeud::Liste
                | nos_yang::schema::GenreNoeud::ListeFeuilles
                | nos_yang::schema::GenreNoeud::Conteneur { presence: true }
        ) {
            let _ = cible.creer(&chemin)?;
        }
    }
    Ok(())
}

fn extraire_membre_json(texte: &str, chemin: &CheminDonnees) -> Option<serde_json::Value> {
    let root: serde_json::Value = serde_json::from_str(texte).ok()?;
    let last = chemin.etapes().last()?;
    let mut value = valeur_membre_recursif(&root, &last.nom)?.clone();
    match &last.predicat {
        Predicat::Cles(keys) => {
            if let Some(items) = value.as_array_mut() {
                items.retain(|item| {
                    keys.iter()
                        .all(|(k, v)| item.get(k).and_then(serde_json::Value::as_str) == Some(v))
                });
            }
        }
        Predicat::Valeur(expected) => {
            if let Some(items) = value.as_array_mut() {
                items.retain(|item| item.as_str() == Some(expected));
            }
        }
        Predicat::Aucun => {}
    }
    let qualified = chemin.etapes().len() == 1
        || chemin.etapes()[chemin.etapes().len() - 2].module != last.module;
    let name = if qualified {
        format!("{}:{}", last.module.as_deref()?, last.nom)
    } else {
        last.nom.clone()
    };
    Some(serde_json::json!({name:value}))
}

fn valeur_membre_recursif<'a>(
    v: &'a serde_json::Value,
    name: &str,
) -> Option<&'a serde_json::Value> {
    match v {
        serde_json::Value::Object(obj) => {
            if let Some((_, value)) = obj.iter().find(|(k, _)| k.rsplit(':').next() == Some(name)) {
                return Some(value);
            }
            obj.values()
                .find_map(|child| valeur_membre_recursif(child, name))
        }
        serde_json::Value::Array(items) => items
            .iter()
            .find_map(|child| valeur_membre_recursif(child, name)),
        _ => None,
    }
}

fn req_location(uri: &str) -> String {
    uri.split('?').next().unwrap_or_default().to_owned()
}

fn location_post(
    uri: &str,
    schema: &ContexteYang,
    parent: &CheminDonnees,
    corps: &[u8],
) -> Option<String> {
    let json: serde_json::Value = serde_json::from_slice(corps).ok()?;
    let obj = json.as_object()?;
    let (qualified, value) = obj.iter().next()?;
    let (module, local) = match qualified.split_once(':') {
        Some((module, local)) => (module, local),
        None => (
            parent.etapes().last()?.module.as_deref()?,
            qualified.as_str(),
        ),
    };
    let path = parent.joindre(Etape::nouvelle(Some(module), local, Predicat::Aucun));
    let schema_node = schema.noeud(&chemin_schema_sans_predicats(&path)).ok()?;
    let entry = value.as_array().and_then(|v| v.first()).or(Some(value));
    let suffix = match schema_node.genre() {
        nos_yang::schema::GenreNoeud::Liste => {
            let entry = entry?.as_object()?;
            let keys = schema_node.cles();
            let vals = keys
                .iter()
                .map(|k| entry.get(k.nom())?.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()?;
            format!(
                "={}",
                vals.iter()
                    .map(|v| percent_uri(v))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        nos_yang::schema::GenreNoeud::ListeFeuilles => {
            format!("={}", percent_uri(entry?.as_str()?))
        }
        _ => String::new(),
    };
    let uri_name = if parent.etapes().last().and_then(|e| e.module.as_deref()) == Some(module) {
        local
    } else {
        qualified.as_str()
    };
    Some(format!(
        "{}/{}{}",
        uri.split('?')
            .next()
            .unwrap_or_default()
            .trim_end_matches('/'),
        uri_name,
        suffix
    ))
}

fn percent_uri(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn empreinte_http(arbre: &nos_data::arbre::ArbreDonnees) -> String {
    let representation = encoder_json(
        arbre,
        &OptionsEncodageJson {
            portee: Portee::Config,
            ..OptionsEncodageJson::default()
        },
    );
    let digest = Sha256::digest(representation.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("\"{hex}\"")
}

async fn date_derniere_modification(ctx: &ContextePortes, identite: &Identite) -> String {
    let ms = ctx
        .coeur
        .historique(identite, 1)
        .await
        .ok()
        .and_then(|v| v.first().map(|c| c.horodatage.0))
        .unwrap_or(0);
    date_http(ms)
}

fn date_http(millis: u64) -> String {
    const JOURS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MOIS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let seconds = millis / 1000;
    let days = (seconds / 86400) as i64;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    let weekday = ((days + 4).rem_euclid(7)) as usize;
    let hour = (seconds % 86400) / 3600;
    let minute = (seconds % 3600) / 60;
    let second = seconds % 60;
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        JOURS[weekday],
        day,
        MOIS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

async fn verifier_preconditions(
    ctx: &ContextePortes,
    req: &RequeteRestconf,
    cible: &CibleNord,
    chemin: &CheminDonnees,
) -> Option<ReponseRestconf> {
    let current = ctx
        .coeur
        .lire_config(
            &req.identite,
            Datastore::Running,
            cible,
            VersionLue::Courante,
        )
        .await
        .ok()
        .flatten();
    let etag = current.as_ref().map(empreinte_http);
    let modifie = date_derniere_modification(ctx, &req.identite).await;
    let invalide = req.en_tete("If-Match").is_some_and(|condition| {
        condition != "*"
            && !condition
                .split(',')
                .any(|candidate| Some(candidate.trim()) == etag.as_deref())
    }) || req.en_tete("If-Unmodified-Since").is_some_and(|condition| {
        match (date_en_secondes(condition), date_en_secondes(&modifie)) {
            (Some(condition), Some(modifie)) => modifie > condition,
            _ => false,
        }
    });
    if !invalide {
        return None;
    }
    let mut erreur = protocole(
        EtiquetteErreur::OperationFailed,
        "précondition HTTP non satisfaite",
    );
    if let ErreurNord::Protocole { chemin: p, .. } = &mut erreur {
        *p = Some(chemin.to_string());
    }
    Some(reponse_erreur(
        &erreur,
        SituationHttp::PreconditionFausse,
        format_accept(req),
    ))
}

fn date_en_secondes(date: &str) -> Option<i64> {
    let mut fields = date.split_whitespace();
    let _weekday = fields.next()?;
    let day = fields.next()?.parse::<i64>().ok()?;
    let month = match fields.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year = fields.next()?.parse::<i64>().ok()?;
    let mut clock = fields.next()?.split(':');
    let hour = clock.next()?.parse::<i64>().ok()?;
    let minute = clock.next()?.parse::<i64>().ok()?;
    let second = clock.next()?.parse::<i64>().ok()?;
    if fields.next()? != "GMT"
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146097 + day_of_era - 719468;
    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

async fn executer_ecriture(
    ctx: &ContextePortes,
    req: &RequeteRestconf,
    cible: CibleNord,
    voulue: nos_data::arbre::ArbreDonnees,
    statut: u16,
    location: Option<String>,
    format: FormatCorps,
) -> ReponseRestconf {
    if let Err(e) = ctx
        .coeur
        .autoriser(&req.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    let modification = ModificationNord {
        equipement: cible.equipement().cloned(),
        cible: CibleModification::Voulue(voulue),
    };
    let plan = match ctx
        .coeur
        .preparer_plan(&req.identite, vec![modification])
        .await
    {
        Ok(p) => p,
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format),
    };
    let operation = match req.methode {
        MethodeHttp::Post => "POST",
        MethodeHttp::Put => "PUT",
        MethodeHttp::Patch => "PATCH",
        MethodeHttp::Delete => "DELETE",
        _ => "WRITE",
    };
    let opts = OptionsCommitNord::nouvelles(&format!(
        "restconf {operation} {}",
        req.uri.split('?').next().unwrap_or_default()
    ));
    match ctx.coeur.appliquer_plan(&req.identite, &plan, &opts).await {
        Ok(resultat) => {
            let mut rep = ReponseRestconf::vide(statut);
            rep.en_tetes.push((
                "Nos-Transaction-Id".into(),
                resultat.transaction.to_string(),
            ));
            if let Some(location) = location {
                rep.en_tetes.push(("Location".into(), location));
            }
            rep
        }
        Err(e) => reponse_erreur(&e, SituationHttp::Generale, format),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FormatCorps, date_en_secondes, date_http, json_post_multiple, protocole, reponse_erreur,
    };
    use crate::erreurs::{EtiquetteErreur, SituationHttp};

    #[test]
    fn date_http_epoch_et_comparaison_conditionnelle() {
        assert_eq!(date_http(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert!(
            date_en_secondes("Fri, 01 Jan 2100 00:00:00 GMT")
                > date_en_secondes("Sat, 01 Jan 2000 00:00:00 GMT")
        );
    }

    #[test]
    fn post_json_reconnait_plusieurs_ressources() {
        assert!(json_post_multiple(br#"{"ex:a":{},"ex:b":{}}"#));
        assert!(json_post_multiple(br#"{"ex:a":[{},{}]}"#));
        assert!(!json_post_multiple(br#"{"ex:a":[{}]}"#));
        assert!(!json_post_multiple(b"{"));
    }

    #[test]
    fn erreur_xml_echappe_le_message() {
        let erreur = protocole(EtiquetteErreur::InvalidValue, "a < b & c");
        let reponse = reponse_erreur(&erreur, SituationHttp::Generale, FormatCorps::Xml);
        let corps = String::from_utf8_lossy(&reponse.corps);
        assert!(corps.contains("a &lt; b &amp; c"));
        assert_eq!(reponse.statut, 400);
    }
}
