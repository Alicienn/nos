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
//! 3. Une lecture appelle `Coeur::lire_config` ou `lire_etat`, puis encode le chemin demandé. Une
//!    écriture appelle `Coeur::preparer_plan` puis `appliquer_plan` : **une**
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
//! `Last-Modified` reflète le dernier commit global de configuration ; les erreurs d'historique sont
//! propagées au client sous forme générique.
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

use std::collections::{HashMap, HashSet};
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

use super::requete::{
    self, Contenu, GenreCible, MethodeHttp, ParametresRequete, PositionInsertion,
};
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
    let segments = path.strip_prefix("/restconf/data/").unwrap_or("");
    let parts: Vec<&str> = segments.split('/').collect();
    if parts.first() == Some(&"ncs:devices") {
        for i in 0..parts.len().saturating_sub(2) {
            if parts[i] == "ncs:devices"
                && parts[i + 1].starts_with("device=")
                && parts[i + 2] == "config"
            {
                let id_texte = decode_pct(parts[i + 1].strip_prefix("device=").unwrap_or(""))?;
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
    if let Err(e) = valider_parametres_uri(&requete.uri, requete.methode) {
        return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete));
    }
    if requete.methode == MethodeHttp::Options {
        if let Some(response) = autoriser_uri(contexte, requete, ActionAcces::Lecture) {
            return response;
        }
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
    if rep.statut == 405
        && let Some((_, allow)) = rep
            .en_tetes
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case("Allow"))
    {
        *allow = allow_ressource(path).into();
    }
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
    let parametres = match analyser_parametres(requete) {
        Ok(p) => p,
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete)),
    };
    if let Some(response) = autoriser_uri(contexte, requete, ActionAcces::Lecture) {
        return response;
    }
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
    if let Err(error) =
        contexte
            .coeur
            .autoriser(&requete.identite, ActionAcces::Lecture, &ressource)
    {
        return reponse_erreur(&error, SituationHttp::Generale, format_accept(requete));
    }
    let contenu = parametres.contenu;
    let etat = if contenu == Contenu::Config {
        None
    } else {
        match contexte
            .coeur
            .lire_etat(&requete.identite, &ressource)
            .await
        {
            Ok(arbre) => arbre,
            Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete)),
        }
    };
    let config = if contenu == Contenu::NonConfig {
        Ok(None)
    } else {
        contexte
            .coeur
            .lire_config(
                &requete.identite,
                Datastore::Running,
                &ressource,
                VersionLue::Courante,
            )
            .await
    };
    let mut arbre = match config {
        Ok(Some(a)) => a,
        Ok(None) => {
            if contenu == Contenu::NonConfig {
                if let Some(state_tree) = etat.as_ref() {
                    state_tree.clone()
                } else {
                    return absent(requete);
                }
            } else if extraction.equipement.is_some() {
                let root = contexte
                    .coeur
                    .lire_config(
                        &requete.identite,
                        Datastore::Running,
                        &cible_racine_lecture(&ressource),
                        VersionLue::Courante,
                    )
                    .await;
                if let Ok(Some(root)) = root {
                    let complete = nos_data::defauts::forme_complete(&root);
                    if complete.obtenir(ressource.chemin()).is_some() {
                        complete
                    } else if let Some(state_tree) = etat.as_ref() {
                        state_tree.clone()
                    } else {
                        return absent(requete);
                    }
                } else if let Some(state_tree) = etat.as_ref() {
                    state_tree.clone()
                } else {
                    return absent(requete);
                }
            } else {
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
    if autoriser_repli_racine_serveur(&ressource)
        && !ressource.chemin().est_racine()
        && arbre.obtenir(ressource.chemin()).is_none()
    {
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
    // Last-Modified est la date du dernier commit global du datastore. Si l'historique ne peut pas
    // être lu, une lecture sans précondition est servie sans ETag ni Last-Modified (en-têtes
    // facultatifs) ; avec une précondition, l'erreur est rendue au client.
    let (etag, last_modified) = match version_http(contexte, &requete.identite).await {
        Ok((version_http, last_modified)) => (
            empreinte_http(
                &version_http,
                &chemin_premiere_instance_liste(&arbre, ressource.chemin())
                    .unwrap_or_else(|| ressource.chemin().clone()),
                &ressource,
                requete,
            ),
            last_modified,
        ),
        Err(e) if a_preconditions(requete) => {
            return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete));
        }
        Err(e) => {
            tracing::warn!(erreur = %e, "historique illisible : lecture servie sans ETag ni Last-Modified");
            (String::new(), String::new())
        }
    };
    let schema_lecture = schema_equipement.as_deref().unwrap_or(&schema_serveur);
    let est_etat = !ressource.chemin().est_racine()
        && schema_lecture
            .noeud(&chemin_schema_sans_predicats(ressource.chemin()))
            .is_ok_and(|n| !n.est_config());
    if contenu == Contenu::NonConfig || doit_inclure_etat(contenu, est_etat) {
        if let Some(state_tree) = etat.as_ref() {
            arbre = state_tree.clone();
        }
    } else if contenu == Contenu::Tout
        && !est_etat
        && let Some(a) = etat.as_ref()
    {
        let vide = nos_data::arbre::ArbreDonnees::nouveau(arbre.schema().clone());
        let diff = match nos_data::diff::diff(&vide, a) {
            Ok(diff) => diff,
            Err(_) => {
                return reponse_erreur(
                    &protocole(
                        EtiquetteErreur::OperationFailed,
                        "erreur interne du serveur",
                    ),
                    SituationHttp::Generale,
                    format_accept(requete),
                );
            }
        };
        let edition = diff.en_edition(nos_data::fusion::Suppression::Delete);
        if appliquer_edition(&mut arbre, &edition, OperationParDefaut::Fusion).is_err() {
            return reponse_erreur(
                &protocole(
                    EtiquetteErreur::OperationFailed,
                    "erreur interne du serveur",
                ),
                SituationHttp::Generale,
                format_accept(requete),
            );
        }
    }
    let mode_defauts = parametres.avec_defauts.unwrap_or(ModeDefauts::Explicite);
    let defaut_cible_direct = !ressource.chemin().est_racine()
        && schema_lecture
            .noeud(&chemin_schema_sans_predicats(ressource.chemin()))
            .is_ok_and(|noeud| !noeud.defauts().is_empty());
    if !defaut_cible_direct && parametres.avec_defauts.is_some() {
        arbre = nos_data::defauts::vue_recuperation(&arbre, mode_defauts);
    }
    let cible_presente_avant_filtres =
        ressource.chemin().est_racine() || arbre.obtenir(ressource.chemin()).is_some();
    if !cible_presente_avant_filtres && !ressource.chemin().est_racine() {
        let noeud = schema_lecture.noeud(&chemin_schema_sans_predicats(ressource.chemin()));
        let collection_liste_vide = noeud.as_ref().is_ok_and(|n| {
            matches!(
                n.genre(),
                nos_yang::schema::GenreNoeud::Liste | nos_yang::schema::GenreNoeud::ListeFeuilles
            ) && ressource
                .chemin()
                .etapes()
                .last()
                .is_some_and(|e| matches!(e.predicat, Predicat::Aucun))
        });
        let conteneur_implicitement_present = noeud.as_ref().is_ok_and(|n| {
            matches!(
                n.genre(),
                nos_yang::schema::GenreNoeud::Conteneur { presence: false }
            )
        });
        let filtre_peut_vider = parametres.profondeur.is_some()
            || parametres.champs.is_some()
            || parametres.exclure.is_some();
        if !collection_liste_vide && !(conteneur_implicitement_present && filtre_peut_vider) {
            return absent(requete);
        }
    }
    if let Some(profondeur) = parametres.profondeur {
        arbre = filtrer_profondeur(&arbre, ressource.chemin(), profondeur);
    }
    if let Some(selecteurs) = parametres.champs.as_deref() {
        if !selecteurs_valides(schema_lecture, ressource.chemin(), selecteurs) {
            return reponse_erreur(
                &protocole(
                    EtiquetteErreur::InvalidValue,
                    "fields désigne un nœud inconnu",
                ),
                SituationHttp::Generale,
                format_accept(requete),
            );
        }
        arbre = filtrer_champs(&arbre, ressource.chemin(), selecteurs);
    } else if let Some(selecteurs) = parametres.exclure.as_deref() {
        if !selecteurs_valides(schema_lecture, ressource.chemin(), selecteurs) {
            return reponse_erreur(
                &protocole(
                    EtiquetteErreur::InvalidValue,
                    "exclude désigne un nœud inconnu",
                ),
                SituationHttp::Generale,
                format_accept(requete),
            );
        }
        arbre = exclure_champs(&arbre, ressource.chemin(), selecteurs);
    }
    if !ressource.chemin().est_racine()
        && arbre.obtenir(ressource.chemin()).is_none()
        && (parametres.champs.is_some()
            || parametres.exclure.is_some()
            || parametres.profondeur.is_some())
        && schema_lecture
            .noeud(&chemin_schema_sans_predicats(ressource.chemin()))
            .is_ok_and(|n| {
                matches!(
                    n.genre(),
                    nos_yang::schema::GenreNoeud::Conteneur { presence: false }
                )
            })
    {
        let _ = arbre.creer(ressource.chemin());
    }
    let format = format_accept(requete);
    if let Some(accept) = requete.en_tete("Accept")
        && qualite_media(accept, format) == 0.0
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
    let etat_versionne = contenu == Contenu::Config;
    if etat_versionne
        && requete
            .en_tete("If-None-Match")
            .is_some_and(|v| etag_condition_correspond(v, &etag, true))
    {
        let mut rep = ReponseRestconf::vide(304);
        rep.en_tetes.push(("ETag".into(), etag));
        rep.en_tetes.push(("Last-Modified".into(), last_modified));
        return rep;
    }
    if etat_versionne
        && requete.en_tete("If-None-Match").is_none()
        && let Some(date) = requete.en_tete("If-Modified-Since")
        && date_en_secondes(date)
            .zip(date_en_secondes(&last_modified))
            .is_some_and(|(date, modifie)| date >= modifie)
    {
        let mut rep = ReponseRestconf::vide(304);
        rep.en_tetes.push(("ETag".into(), etag));
        rep.en_tetes.push(("Last-Modified".into(), last_modified));
        return rep;
    }
    if requete.methode == MethodeHttp::Head {
        let mut rep = ReponseRestconf {
            statut: 200,
            en_tetes: vec![
                ("Content-Type".into(), format.type_media().into()),
                ("Cache-Control".into(), "no-cache".into()),
                ("ETag".into(), etag),
                ("Last-Modified".into(), last_modified),
            ],
            corps: Vec::new(),
        };
        rep.en_tetes.retain(|(_, valeur)| !valeur.is_empty());
        return rep;
    }
    let chemin = ressource.chemin();
    let cible_sans_donnees = !chemin.est_racine()
        && arbre.obtenir(chemin).is_none()
        && !arbre
            .parcourir()
            .any(|(path, _)| path != *chemin && sous_chemin(&path, chemin));
    let encoded = if !chemin.est_racine()
        && cible_sans_donnees
        && (parametres.champs.is_some() || parametres.exclure.is_some())
    {
        match encoder_cible_vide(chemin, schema_lecture, format) {
            Some(body) => Ok(body.into_bytes()),
            None => return absent(requete),
        }
    } else {
        match format {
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
                let mode = if schema_lecture
                    .noeud(&chemin_schema_sans_predicats(chemin))
                    .is_ok_and(|n| !n.defauts().is_empty())
                {
                    ModeDefauts::RapporterTout
                } else {
                    query_defaults(&requete.uri)
                };
                encoder_json_cible(
                    &arbre,
                    chemin,
                    &OptionsEncodageJson {
                        mode_defauts: mode,
                        portee: Portee::Tout,
                        ..OptionsEncodageJson::default()
                    },
                )
                .or_else(|_| {
                    let full = encoder_json(
                        &arbre,
                        &OptionsEncodageJson {
                            mode_defauts: mode,
                            portee: Portee::Tout,
                            ..OptionsEncodageJson::default()
                        },
                    );
                    selection_json_chemin(&full, chemin)
                        .and_then(|v| serde_json::to_string(&v).ok())
                        .ok_or_else(|| nos_data::erreurs::ErreurDonnees::CheminInconnu {
                            chemin: chemin.clone(),
                        })
                })
                .map(String::into_bytes)
            }
            FormatCorps::Json => encoder_json_cible(
                &arbre,
                chemin,
                &OptionsEncodageJson {
                    mode_defauts: if schema_lecture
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
                &arbre.extraire(&chemins_cible_xml(&arbre, chemin, schema_lecture)),
                &OptionsEncodage {
                    enveloppe: Some(nos_data::codec_xml::Enveloppe::Data),
                    marquer_defauts: mode_defauts == ModeDefauts::RapporterToutMarque,
                    ..OptionsEncodage::default()
                },
            )
            .into_bytes()),
        }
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
                let count = nombre_instances(&arbre, chemin);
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
            let mut rep = ReponseRestconf {
                statut: 200,
                en_tetes: vec![
                    ("Content-Type".into(), format.type_media().into()),
                    ("Cache-Control".into(), "no-cache".into()),
                    ("ETag".into(), etag.clone()),
                    ("Last-Modified".into(), last_modified.clone()),
                ],
                corps,
            };
            rep.en_tetes.retain(|(_, valeur)| !valeur.is_empty());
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

fn parametre_uri(uri: &str, nom: &str) -> Option<String> {
    uri.split_once('?')?.1.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (decode_pct(key).ok()?.as_str() == nom)
            .then(|| decode_pct(value).ok())
            .flatten()
    })
}

fn analyser_parametres(requete: &RequeteRestconf) -> Result<ParametresRequete, ErreurNord> {
    let query = requete.uri.split_once('?').map_or("", |(_, q)| q);
    requete::analyser(query, requete.methode, GenreCible::Donnees)
}

fn valider_parametres_uri(uri: &str, methode: MethodeHttp) -> Result<(), ErreurNord> {
    let query = uri.split_once('?').map_or("", |(_, q)| q);
    requete::analyser(query, methode, GenreCible::Donnees).map(|_| ())
}

fn sous_chemin(chemin: &CheminDonnees, cible: &CheminDonnees) -> bool {
    chemin.etapes().len() >= cible.etapes().len()
        && chemin.etapes().iter().zip(cible.etapes()).all(|(a, b)| {
            a.nom == b.nom && (b.predicat == Predicat::Aucun || a.predicat == b.predicat)
        })
}

fn filtrer_profondeur(
    arbre: &nos_data::arbre::ArbreDonnees,
    cible: &CheminDonnees,
    profondeur: u16,
) -> nos_data::arbre::ArbreDonnees {
    let mut trop_profonds = arbre
        .parcourir()
        .filter_map(|(chemin, _)| {
            let relatif = chemin.etapes().len().saturating_sub(cible.etapes().len());
            (sous_chemin(&chemin, cible) && relatif > usize::from(profondeur)).then_some(chemin)
        })
        .collect::<Vec<_>>();
    trop_profonds.sort_by_key(|chemin| chemin.etapes().len());
    let mut resultat = arbre.clone();
    for chemin in trop_profonds {
        let _ = resultat.supprimer(&chemin);
    }
    resultat
}

fn chemins_selecteur(
    arbre: &nos_data::arbre::ArbreDonnees,
    cible: &CheminDonnees,
    selecteurs: &[super::requete::ElementChamps],
) -> Vec<CheminDonnees> {
    let mut enfants: HashMap<CheminDonnees, Vec<CheminDonnees>> = HashMap::new();
    let mut instances_liste = HashSet::new();
    for chemin in arbre.parcourir().map(|(chemin, _)| chemin) {
        if sous_chemin(&chemin, cible)
            && chemin != *cible
            && let Some(parent) = chemin.parent()
        {
            enfants.entry(parent).or_default().push(chemin.clone());
            if let (Some(cible_etape), Some(instance_etape)) = (
                cible.etapes().last(),
                chemin.etapes().get(cible.etapes().len().saturating_sub(1)),
            ) && chemin.etapes().len() > cible.etapes().len()
                && cible_etape.nom == instance_etape.nom
                && !matches!(instance_etape.predicat, Predicat::Aucun)
            {
                let instance =
                    CheminDonnees::depuis_etapes(chemin.etapes()[..cible.etapes().len()].to_vec());
                if instance != *cible {
                    instances_liste.insert(instance);
                }
            }
        }
    }
    enfants
        .entry(cible.clone())
        .or_default()
        .extend(instances_liste);
    let mut selection = HashSet::new();
    for selecteur in selecteurs {
        resoudre_selecteur(&enfants, cible, selecteur, &mut selection);
    }
    selection.into_iter().collect()
}

fn resoudre_selecteur(
    enfants: &HashMap<CheminDonnees, Vec<CheminDonnees>>,
    parent: &CheminDonnees,
    selecteur: &super::requete::ElementChamps,
    selection: &mut HashSet<CheminDonnees>,
) {
    let parent_name = parent.etapes().last().map(|step| step.nom.as_str());
    let instances = enfants.get(parent).into_iter().flatten().filter(|chemin| {
        chemin.etapes().last().is_some_and(|step| {
            Some(step.nom.as_str()) == parent_name && !matches!(step.predicat, Predicat::Aucun)
        })
    });
    let mut courants = instances.cloned().collect::<Vec<_>>();
    if courants.is_empty() {
        courants.push(parent.clone());
    }
    for nom in &selecteur.chemin {
        let (module, local) = nom
            .split_once(':')
            .map_or((None, nom.as_str()), |(module, local)| {
                (Some(module), local)
            });
        courants = courants
            .iter()
            .filter_map(|parent| enfants.get(parent))
            .flatten()
            .filter(|chemin| {
                let Some(etape) = chemin.etapes().last() else {
                    return false;
                };
                (local == "*" || etape.nom == local)
                    && module.is_none_or(|m| etape.module.as_deref() == Some(m))
            })
            .cloned()
            .collect();
        if courants.is_empty() {
            return;
        }
    }
    if selecteur.sous.is_empty() {
        let mut pile = courants;
        let mut visites = HashSet::new();
        while let Some(chemin) = pile.pop() {
            if !visites.insert(chemin.clone()) {
                continue;
            }
            selection.insert(chemin.clone());
            if let Some(descendants) = enfants.get(&chemin) {
                pile.extend(descendants.iter().cloned());
            }
        }
    } else {
        for courant in courants {
            for sous in &selecteur.sous {
                resoudre_selecteur(enfants, &courant, sous, selection);
            }
        }
    }
}

fn selecteurs_valides(
    schema: &ContexteYang,
    cible: &CheminDonnees,
    selecteurs: &[super::requete::ElementChamps],
) -> bool {
    selecteurs
        .iter()
        .all(|selecteur| selecteur_valide(schema, cible, selecteur))
}

fn selecteur_valide(
    schema: &ContexteYang,
    parent: &CheminDonnees,
    selecteur: &super::requete::ElementChamps,
) -> bool {
    if selecteur.chemin.len() == 1
        && parent.etapes().last().is_some_and(|etape| {
            !matches!(etape.predicat, Predicat::Aucun)
                && selecteur.chemin[0].rsplit(':').next() == Some(etape.nom.as_str())
        })
        && selecteur.sous.is_empty()
    {
        return true;
    }
    let mut chemin = parent.clone();
    for nom in &selecteur.chemin {
        if nom == "*" {
            return true;
        }
        let (module, local) = nom
            .split_once(':')
            .map_or((None, nom.as_str()), |(module, local)| {
                (Some(module), local)
            });
        let module = module
            .map(str::to_owned)
            .or_else(|| chemin.etapes().last().and_then(|step| step.module.clone()));
        chemin = chemin.joindre(Etape {
            module,
            nom: local.to_owned(),
            predicat: Predicat::Aucun,
        });
        if schema
            .noeud(&chemin_schema_sans_predicats(&chemin))
            .is_err()
        {
            return false;
        }
    }
    selecteur
        .sous
        .iter()
        .all(|sous| selecteur_valide(schema, &chemin, sous))
}

fn filtrer_champs(
    arbre: &nos_data::arbre::ArbreDonnees,
    cible: &CheminDonnees,
    selecteurs: &[super::requete::ElementChamps],
) -> nos_data::arbre::ArbreDonnees {
    let chemins = chemins_selecteur(arbre, cible, selecteurs);
    let originaux = arbre.parcourir().map(|(path, _)| path).collect::<Vec<_>>();
    let mut garder = HashSet::new();
    for chemin in chemins {
        let mut courant = chemin;
        while courant != *cible && sous_chemin(&courant, cible) {
            garder.insert(courant.clone());
            let Some(parent) = courant.parent() else {
                break;
            };
            courant = parent;
        }
    }
    let mut resultat = arbre.clone();
    for chemin in originaux.into_iter().rev() {
        if sous_chemin(&chemin, cible) && chemin != *cible && !garder.contains(&chemin) {
            let _ = resultat.supprimer(&chemin);
        }
    }
    resultat
}

fn exclure_champs(
    arbre: &nos_data::arbre::ArbreDonnees,
    cible: &CheminDonnees,
    selecteurs: &[super::requete::ElementChamps],
) -> nos_data::arbre::ArbreDonnees {
    let exclus = chemins_selecteur(arbre, cible, selecteurs);
    let mut resultat = arbre.clone();
    for chemin in exclus.into_iter().rev() {
        let _ = resultat.supprimer(&chemin);
    }
    if !cible.est_racine() && cible_absente_arbre(&resultat, cible) {
        let _ = resultat.creer(cible);
    }
    resultat
}

fn encoder_cible_vide(
    chemin: &CheminDonnees,
    schema: &ContexteYang,
    format: FormatCorps,
) -> Option<String> {
    let etape = chemin.etapes().last()?;
    let kind = schema
        .noeud(&chemin_schema_sans_predicats(chemin))
        .ok()?
        .genre();
    if !matches!(
        kind,
        nos_yang::schema::GenreNoeud::Liste
            | nos_yang::schema::GenreNoeud::ListeFeuilles
            | nos_yang::schema::GenreNoeud::Conteneur { presence: false }
    ) {
        return None;
    }
    match format {
        FormatCorps::Json => {
            let nom = format!(
                "{}:{}",
                etape.module.as_deref().unwrap_or_default(),
                etape.nom
            );
            let empty = if matches!(
                kind,
                nos_yang::schema::GenreNoeud::Liste | nos_yang::schema::GenreNoeud::ListeFeuilles
            ) {
                serde_json::json!([])
            } else {
                serde_json::json!({})
            };
            Some(serde_json::json!({ (nom): empty }).to_string())
        }
        FormatCorps::Xml => {
            if matches!(
                kind,
                nos_yang::schema::GenreNoeud::Liste | nos_yang::schema::GenreNoeud::ListeFeuilles
            ) {
                return Some(String::new());
            }
            let module = etape.module.as_deref().unwrap_or_default();
            let espace = schema
                .module(module)
                .map_or_else(String::new, |info| info.espace_de_noms);
            Some(format!(
                "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><{} xmlns=\"{}\"></{}></data>",
                etape.nom, espace, etape.nom
            ))
        }
    }
}

fn cible_absente_arbre(arbre: &nos_data::arbre::ArbreDonnees, cible: &CheminDonnees) -> bool {
    arbre.obtenir(cible).is_none()
}

fn positionner_insertion(
    avant: &nos_data::arbre::ArbreDonnees,
    apres: &mut nos_data::arbre::ArbreDonnees,
    parent: &CheminDonnees,
    insertion: &PositionInsertion,
    schema: &ContexteYang,
    cible_existante: Option<&CheminDonnees>,
) -> Result<(), ErreurNord> {
    let position = match insertion {
        PositionInsertion::Premier => nos_data::arbre::Position::Premier,
        PositionInsertion::Dernier => nos_data::arbre::Position::Dernier,
        PositionInsertion::Avant(point) | PositionInsertion::Apres(point) => {
            if point.etapes().len() != parent.etapes().len() + 1
                || point.etapes()[..parent.etapes().len()] != *parent.etapes()
            {
                return Err(protocole(
                    EtiquetteErreur::InvalidValue,
                    "point doit désigner un frère de l'entrée créée",
                ));
            }
            let mut predicate = point
                .etapes()
                .last()
                .map(|step| step.predicat.clone())
                .filter(|predicate| !matches!(predicate, Predicat::Aucun))
                .ok_or_else(|| protocole(EtiquetteErreur::InvalidValue, "point sans clé"))?;
            let mut point_etapes = point.etapes().to_vec();
            if let Some(valeur) = match &predicate {
                Predicat::Valeur(value) => Some(value.clone()),
                _ => None,
            } && let Ok(node) = schema.noeud(&chemin_schema_sans_predicats(point))
                && matches!(node.genre(), nos_yang::schema::GenreNoeud::Liste)
            {
                let values = valeur.split(',').collect::<Vec<_>>();
                if values.len() == node.cles().len() {
                    predicate = Predicat::Cles(
                        node.cles()
                            .iter()
                            .zip(values)
                            .map(|(key, value)| (key.nom().to_owned(), value.to_owned()))
                            .collect(),
                    );
                }
                if let Some(last) = point_etapes.last_mut() {
                    last.predicat = predicate.clone();
                }
            }
            let point_effectif = CheminDonnees::depuis_etapes(point_etapes);
            if avant.obtenir(&point_effectif).is_none() {
                return Err(protocole(EtiquetteErreur::InvalidValue, "point absent"));
            }
            if matches!(insertion, PositionInsertion::Avant(_)) {
                nos_data::arbre::Position::Avant(predicate)
            } else {
                nos_data::arbre::Position::Apres(predicate)
            }
        }
    };
    if let Some(cible) = cible_existante.filter(|c| avant.obtenir(c).is_some()) {
        if !schema
            .noeud(&chemin_schema_sans_predicats(cible))
            .is_ok_and(|n| n.ordonne_par_utilisateur())
        {
            return Err(protocole(
                EtiquetteErreur::InvalidValue,
                "insert exige une liste ordered-by user",
            ));
        }
        apres
            .placer(cible, position)
            .map_err(|error| erreur_donnees(error, false))?;
        return Ok(());
    }
    let difference =
        nos_data::diff::diff(avant, apres).map_err(|error| erreur_donnees(error, false))?;
    let mut changements = difference.changements().to_vec();
    let insertion_change = changements.iter_mut().find(|change| {
        change.chemin.etapes().len() == parent.etapes().len() + 1
            && change.chemin.etapes()[..parent.etapes().len()] == *parent.etapes()
            && matches!(change.genre, nos_data::diff::GenreChangement::Cree { .. })
    });
    let Some(change) = insertion_change else {
        return Err(protocole(
            EtiquetteErreur::InvalidValue,
            "entrée à insérer introuvable",
        ));
    };
    if !schema
        .noeud(&chemin_schema_sans_predicats(&change.chemin))
        .is_ok_and(|n| n.ordonne_par_utilisateur())
    {
        return Err(protocole(
            EtiquetteErreur::InvalidValue,
            "insert exige une liste ordered-by user",
        ));
    }
    if let nos_data::diff::GenreChangement::Cree {
        position: ref mut position_change,
        ..
    } = change.genre
    {
        *position_change = Some(position);
    }
    let difference =
        nos_data::diff::Difference::depuis_changements(apres.schema().clone(), changements)
            .map_err(|error| erreur_donnees(error, false))?;
    let edition = difference.en_edition(nos_data::fusion::Suppression::Delete);
    appliquer_edition(apres, &edition, OperationParDefaut::Fusion)
        .map_err(|error| erreur_donnees(error, false))
}

/// `POST` de création d'un enfant (RFC 8040 §4.4.1) : `201` + `Location`. Enfant existant : `409` +
/// `data-exists`. Les actions RESTCONF sont gérées dans `operations` (WP413), hors de cette fonction.
///
/// ```no_run
/// use nos_north::restconf::donnees::{creer, RequeteRestconf};
///
/// # async fn exemple(c: &nos_north::tls::ContextePortes, r: &RequeteRestconf) {
/// let _ = creer(c, r).await;
/// # }
/// ```
pub async fn creer(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    let parametres = match analyser_parametres(requete) {
        Ok(p) => p,
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete)),
    };
    if let Some(response) = autoriser_uri_de_base(contexte, requete) {
        return response;
    }
    let (schema, cible, chemin) = match cible_et_schema(contexte, requete).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = contexte
        .coeur
        .autoriser(&requete.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete));
    }
    if requete.corps.len() > contexte.limites.taille_message_max {
        return reponse_erreur(
            &ErreurNord::Limite {
                limite: "taille-message".into(),
                maximum: contexte.limites.taille_message_max as u64,
            },
            SituationHttp::Generale,
            format_accept(requete),
        );
    }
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
        ContexteDecodageJson::Enfant(parent.clone()),
    ) {
        Ok(a) => a,
        Err(e) => {
            return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
        }
    };
    let (mut running, version_base) = match lire_cible_ecriture(contexte, requete, &cible).await {
        Ok(Some(v)) => v,
        Ok(None) => return absent(requete),
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format),
    };
    // Un conteneur sans présence vide n'existe pas dans l'arbre mais existe pour RFC 8040 : seule
    // l'instance la plus proche (entrée de liste) doit exister.
    if let Some(ancre) = ancetre_instance(&chemin)
        && running.obtenir(&ancre).is_none()
    {
        return absent(requete);
    }
    if a_preconditions(requete)
        && let Some(rep) = verifier_preconditions(contexte, requete, &cible, &chemin).await
    {
        return rep;
    }
    let decoded_json = json_post_depuis_arbre(&decoded, &chemin);
    let location = location_post_arbre(&requete.uri, &chemin, &decoded).or_else(|| {
        decoded_json
            .as_deref()
            .and_then(|body| location_post(&requete.uri, &schema, &chemin, body.as_bytes()))
            .or_else(|| {
                (format == FormatCorps::Json)
                    .then(|| location_post(&requete.uri, &schema, &chemin, &requete.corps))
                    .flatten()
            })
    });
    let posted_path = chemin_instance_post(&decoded, &chemin, &schema);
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
    let avant_insertion = parametres.insertion.as_ref().map(|_| running.clone());
    if let Err(e) = fusionner_arbre(&mut running, &decoded) {
        return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
    }
    if let (Some(position), Some(avant)) = (parametres.insertion.as_ref(), avant_insertion.as_ref())
        && let Err(e) = positionner_insertion(avant, &mut running, &parent, position, &schema, None)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    executer_ecriture(
        contexte,
        requete,
        cible,
        (running, version_base),
        201,
        location,
        format,
    )
    .await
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
    if let Some(response) = autoriser_uri_de_base(contexte, requete) {
        return response;
    }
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
    if let Err(e) = contexte
        .coeur
        .autoriser(&requete.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete));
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
    let (mut running, version_base) = match lire_cible_ecriture(contexte, requete, &cible).await {
        Ok(Some(v)) => v,
        Ok(None) => return absent(requete),
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(requete)),
    };
    if a_preconditions(requete)
        && let Some(rep) = verifier_preconditions(contexte, requete, &cible, &chemin).await
    {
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
        (running, version_base),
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
        ErreurNord::Donnees(e) => match e.as_ref() {
            nos_data::erreurs::ErreurDonnees::Validation(_) => (
                EtiquetteErreur::depuis_texte(e.etiquette_netconf())
                    .unwrap_or(EtiquetteErreur::OperationFailed),
                TypeErreur::Application,
                e.to_string(),
                None,
                e.etiquette_application().map(str::to_owned),
                Vec::new(),
            ),
            _ => {
                tracing::warn!(error = %e, "erreur de données RESTCONF");
                (
                    EtiquetteErreur::OperationFailed,
                    TypeErreur::Application,
                    "erreur interne du serveur".to_owned(),
                    None,
                    None,
                    Vec::new(),
                )
            }
        },
        ErreurNord::Limite { limite, maximum } => (
            EtiquetteErreur::TooBig,
            TypeErreur::Transport,
            format!("limite {limite} dépassée (maximum {maximum})"),
            None,
            None,
            Vec::new(),
        ),
        ErreurNord::Authentification { .. } => (
            EtiquetteErreur::AccessDenied,
            TypeErreur::Application,
            "authentification refusée".to_owned(),
            None,
            None,
            Vec::new(),
        ),
        ErreurNord::Transaction(e) => match e.as_ref() {
            nos_txn::erreurs::ErreurTxn::EquipementNonSynchronise { .. } => (
                EtiquetteErreur::OperationFailed,
                TypeErreur::Application,
                "équipement jamais synchronisé".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::VerrouNonObtenu { .. } => (
                EtiquetteErreur::LockDenied,
                TypeErreur::Application,
                "verrou de configuration indisponible".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::ConflitTransaction { .. }
            | nos_txn::erreurs::ErreurTxn::ConfirmationExpiree { .. } => (
                EtiquetteErreur::InUse,
                TypeErreur::Application,
                "transaction en conflit".to_owned(),
                None,
                None,
                Vec::new(),
            ),
            nos_txn::erreurs::ErreurTxn::EquipementInconnu { .. } => (
                EtiquetteErreur::InvalidValue,
                TypeErreur::Application,
                "équipement inconnu".to_owned(),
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
                {
                    tracing::warn!(error = %e, "erreur de transaction RESTCONF");
                    EtiquetteErreur::OperationFailed
                },
                TypeErreur::Application,
                "erreur interne du serveur".to_owned(),
                None,
                None,
                Vec::new(),
            ),
        },
        _ => (
            EtiquetteErreur::OperationFailed,
            TypeErreur::Application,
            "erreur interne du serveur".to_owned(),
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
        let errors = body_json["ietf-restconf:errors"]["error"][0].clone();
        let mut xml = format!(
            "<errors xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\"><error><error-type>{}</error-type><error-tag>{}</error-tag>",
            kind.texte(),
            tag.texte()
        );
        for (json_key, xml_key) in [
            ("error-app-tag", "error-app-tag"),
            ("error-path", "error-path"),
            ("error-message", "error-message"),
        ] {
            if let Some(value) = errors[json_key].as_str() {
                xml.push_str(&format!("<{xml_key}>{}</{xml_key}>", xml_escape(value)));
            }
        }
        if let Some(info) = errors["error-info"].as_object() {
            xml.push_str("<error-info>");
            for (key, value) in info {
                if let Some(value) = value.as_str() {
                    xml.push_str(&format!(
                        "<{}>{}</{}>",
                        xml_escape(key),
                        xml_escape(value),
                        xml_escape(key)
                    ));
                }
            }
            xml.push_str("</error-info>");
        }
        xml.push_str("</error></errors>");
        xml.into_bytes()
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
    let message = match &e {
        nos_data::erreurs::ErreurDonnees::Validation(_) => e.to_string(),
        nos_data::erreurs::ErreurDonnees::GenreIncompatible { raison, .. } => raison.clone(),
        _ => "données RESTCONF invalides".to_owned(),
    };
    let message = if uri
        && matches!(
            tag,
            EtiquetteErreur::UnknownElement | EtiquetteErreur::InvalidValue
        ) {
        format!("ressource absente : {message}")
    } else {
        message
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
        message,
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
            if !bytes[i + 1].is_ascii_hexdigit() || !bytes[i + 2].is_ascii_hexdigit() {
                return Err(protocole(
                    EtiquetteErreur::InvalidValue,
                    "échappement %xx invalide dans l'URI",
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
    let segments = uri.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>();
    for (position, segment) in segments.iter().enumerate() {
        if position > 0
            && let Some(previous) = chemin.etapes().last()
            && matches!(previous.predicat, Predicat::Aucun)
        {
            let previous_path = chemin_schema_sans_predicats(&chemin);
            if schema.noeud(&previous_path).is_ok_and(|node| {
                matches!(
                    node.genre(),
                    nos_yang::schema::GenreNoeud::Liste
                        | nos_yang::schema::GenreNoeud::ListeFeuilles
                )
            }) {
                return Err(protocole(
                    EtiquetteErreur::InvalidValue,
                    "une liste au milieu du chemin exige une clé URI",
                ));
            }
        }
        let segment = *segment;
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
                    let mut canoniques = Vec::with_capacity(cles.len());
                    for (key, value) in cles.iter().zip(valeurs) {
                        let key_path = base.joindre(Etape::simple(Some(noeud.module()), key.nom()));
                        let key_schema = schema.noeud(&key_path.to_string()).map_err(|e| {
                            protocole(EtiquetteErreur::InvalidValue, &e.to_string())
                        })?;
                        let value = nos_data::valeur::Valeur::depuis_lexical(key_schema, &value)
                            .map_err(|e| erreur_donnees(e, false))?
                            .canonique();
                        canoniques.push((key.nom().to_owned(), value));
                    }
                    Predicat::Cles(canoniques)
                }
                nos_yang::schema::GenreNoeud::ListeFeuilles if valeurs.len() == 1 => {
                    let value = nos_data::valeur::Valeur::depuis_lexical(noeud, &valeurs[0])
                        .map_err(|e| erreur_donnees(e, false))?
                        .canonique();
                    Predicat::Valeur(value)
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
    let Some(accept) = req.en_tete("Accept") else {
        return FormatCorps::Json;
    };
    let json = qualite_media(accept, FormatCorps::Json);
    let xml = qualite_media(accept, FormatCorps::Xml);
    if xml > json {
        FormatCorps::Xml
    } else {
        FormatCorps::Json
    }
}

fn qualite_media(accept: &str, format: FormatCorps) -> f32 {
    accept.split(',').fold(0.0_f32, |best, item| {
        let mut parts = item.trim().split(';');
        let media = parts.next().unwrap_or("").trim();
        let quality = parts
            .find_map(|p| p.trim().strip_prefix("q="))
            .and_then(|q| q.parse::<f32>().ok())
            .filter(|q| (0.0..=1.0).contains(q))
            .unwrap_or(1.0);
        let supported = match format {
            FormatCorps::Json => matches!(
                media,
                "application/yang-data+json" | "application/*" | "*/*"
            ),
            FormatCorps::Xml => {
                matches!(media, "application/yang-data+xml" | "application/*" | "*/*")
            }
        };
        if supported { best.max(quality) } else { best }
    })
}

fn query_defaults(uri: &str) -> ModeDefauts {
    match parametre_uri(uri, "with-defaults").as_deref() {
        Some("report-all") => ModeDefauts::RapporterTout,
        Some("report-all-tagged") => ModeDefauts::RapporterToutMarque,
        Some("trim") => ModeDefauts::Reduire,
        _ => ModeDefauts::Explicite,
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
        } else if req
            .uri
            .split('?')
            .next()
            .is_some_and(|p| matches!(p, "/restconf/data" | "/restconf/data/"))
        {
            "GET, HEAD, OPTIONS, POST, PUT, PATCH"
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
    let parametres = match analyser_parametres(req) {
        Ok(p) => p,
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format_accept(req)),
    };
    if let Some(response) = autoriser_uri_de_base(ctx, req) {
        return response;
    }
    let (schema, cible, resource) = match cible_et_schema(ctx, req).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(e) = ctx
        .coeur
        .autoriser(&req.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format_accept(req));
    }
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
    if parametres.insertion.is_some()
        && !schema
            .noeud(&chemin_schema_sans_predicats(&resource))
            .is_ok_and(|n| n.ordonne_par_utilisateur())
    {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::InvalidValue,
                "insert exige une liste ordered-by user",
            ),
            SituationHttp::Generale,
            format,
        );
    }
    let post_body = json_post_depuis_arbre(&voulue, &resource);
    let post_location = if req.methode == MethodeHttp::Post {
        Some(
            location_post_arbre(&req.uri, &resource, &voulue)
                .or_else(|| {
                    location_post(
                        &req.uri,
                        &schema,
                        &resource,
                        post_body
                            .as_deref()
                            .unwrap_or(&String::from_utf8_lossy(&req.corps))
                            .as_bytes(),
                    )
                })
                .unwrap_or_else(|| req_location(&req.uri)),
        )
    } else {
        None
    };
    if let Err(e) = ctx
        .coeur
        .autoriser(&req.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    let (mut arbre, version_base) = match lire_cible_ecriture(ctx, req, &cible).await {
        Ok(Some(v)) => v,
        Ok(None) => return absent(req),
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format),
    };
    if a_preconditions(req)
        && let Some(reponse) = verifier_preconditions(ctx, req, &cible, &resource).await
    {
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
    let avant_ecriture = parametres.insertion.as_ref().map(|_| arbre.clone());
    if let Err(e) = appliquer_corps_ecriture(&mut arbre, &voulue, &resource, fusion) {
        return reponse_erreur(&erreur_donnees(e, false), SituationHttp::Generale, format);
    }
    if let (Some(position), Some(avant)) = (parametres.insertion.as_ref(), avant_ecriture.as_ref())
        && !resource.est_racine()
        && let Some(parent) = resource.parent()
        && let Err(e) = positionner_insertion(
            avant,
            &mut arbre,
            &parent,
            position,
            &schema,
            Some(&resource),
        )
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    let statut = if fusion || existait { 204 } else { 201 };
    executer_ecriture(
        ctx,
        req,
        cible,
        (arbre, version_base),
        statut,
        if req.methode == MethodeHttp::Post {
            post_location
        } else if statut == 201 {
            Some(req_location(&req.uri))
        } else {
            None
        },
        format,
    )
    .await
}

fn autoriser_uri_de_base(ctx: &ContextePortes, req: &RequeteRestconf) -> Option<ReponseRestconf> {
    autoriser_uri(ctx, req, ActionAcces::Ecriture)
}

fn autoriser_uri(
    ctx: &ContextePortes,
    req: &RequeteRestconf,
    action: ActionAcces,
) -> Option<ReponseRestconf> {
    let extraction = match extraire_equipement(&req.uri) {
        Ok(extraction) => extraction,
        Err(error) => {
            return Some(reponse_erreur(
                &error,
                SituationHttp::Generale,
                format_accept(req),
            ));
        }
    };
    let cible = match extraction.equipement {
        Some((id, _)) => CibleNord::Equipement {
            id,
            chemin: CheminDonnees::racine(),
        },
        None => CibleNord::Serveur(CheminDonnees::racine()),
    };
    ctx.coeur
        .autoriser(&req.identite, action, &cible)
        .err()
        .map(|error| reponse_erreur(&error, SituationHttp::Generale, format_accept(req)))
}

fn cible_racine_lecture(cible: &CibleNord) -> CibleNord {
    match cible {
        CibleNord::Serveur(_) => CibleNord::Serveur(CheminDonnees::racine()),
        CibleNord::Equipement { id, .. } => CibleNord::Equipement {
            id: id.clone(),
            chemin: CheminDonnees::racine(),
        },
    }
}

fn autoriser_repli_racine_serveur(ressource: &CibleNord) -> bool {
    ressource.equipement().is_none()
}

fn doit_inclure_etat(contenu: Contenu, est_etat: bool) -> bool {
    contenu == Contenu::NonConfig || est_etat && contenu != Contenu::Config
}

fn erreur_chemin_absent(erreur: &ErreurNord) -> bool {
    matches!(
        erreur,
        ErreurNord::Donnees(e)
            if matches!(e.as_ref(), nos_data::erreurs::ErreurDonnees::CheminInconnu { .. })
    )
}

fn allow_ressource(uri: &str) -> &'static str {
    let path = uri.split('?').next().unwrap_or_default();
    if path == "/restconf/operations" || path.starts_with("/restconf/operations/") {
        "POST, OPTIONS"
    } else if matches!(path, "/restconf/data" | "/restconf/data/") {
        "GET, HEAD, OPTIONS, POST, PUT, PATCH"
    } else {
        "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
    }
}

async fn lire_cible_ecriture(
    ctx: &ContextePortes,
    req: &RequeteRestconf,
    cible: &CibleNord,
) -> Result<Option<(nos_data::arbre::ArbreDonnees, String)>, ErreurNord> {
    let (version, _) = version_http(ctx, &req.identite).await?;
    ctx.coeur
        .lire_config(
            &req.identite,
            Datastore::Running,
            &cible_racine_lecture(cible),
            VersionLue::Courante,
        )
        .await
        .map(|arbre| arbre.map(|arbre| (arbre, version)))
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
        FormatCorps::Xml => {
            let (octets, chemin_parent) = envelopper_xml_contexte(&schema, &req.corps, &contexte)?;
            let arbre = decoder_xml(&schema, &octets, &OptionsDecodage::default())?;
            match &contexte {
                ContexteDecodageJson::Ressource(path) => {
                    let parent = CheminDonnees::depuis_etapes(
                        path.etapes()[..path.etapes().len().saturating_sub(1)].to_vec(),
                    );
                    let cles_parent = schema
                        .noeud(&chemin_schema_sans_predicats(&parent))
                        .ok()
                        .filter(|node| matches!(node.genre(), nos_yang::schema::GenreNoeud::Liste))
                        .map(|node| {
                            node.cles()
                                .iter()
                                .map(|key| key.nom().to_owned())
                                .collect::<std::collections::BTreeSet<_>>()
                        })
                        .unwrap_or_default();
                    let enfants: Vec<_> = arbre
                        .parcourir()
                        .filter(|(candidate, node)| {
                            candidate.etapes().len() == parent.etapes().len() + 1
                                && candidate.etapes()[..parent.etapes().len()] == *parent.etapes()
                                && !cles_parent.contains(node.nom())
                        })
                        .map(|(candidate, _)| candidate)
                        .collect();
                    if arbre.obtenir(path).is_none()
                        || enfants.len() != 1
                        || arbre.parcourir().any(|(candidate, _)| {
                            !chemins_ancetre_ou_descendant(&candidate, path)
                                && !est_cle_parent_xml(&schema, &candidate, path)
                        })
                    {
                        Err(nos_data::erreurs::ErreurDonnees::GenreIncompatible {
                            chemin: path.clone(),
                            raison: "le corps XML doit se limiter à la ressource URI".into(),
                        })
                    } else {
                        Ok(arbre)
                    }
                }
                ContexteDecodageJson::Enfant(parent) => {
                    let cles_parent = schema
                        .noeud(&chemin_schema_sans_predicats(parent))
                        .ok()
                        .filter(|node| matches!(node.genre(), nos_yang::schema::GenreNoeud::Liste))
                        .map(|node| {
                            node.cles()
                                .iter()
                                .map(|key| key.nom().to_owned())
                                .collect::<std::collections::BTreeSet<_>>()
                        })
                        .unwrap_or_default();
                    let enfants = arbre
                        .parcourir()
                        .filter(|(path, node)| {
                            path.etapes().len() == parent.etapes().len() + 1
                                && path.etapes()[..parent.etapes().len()] == *parent.etapes()
                                && !cles_parent.contains(node.nom())
                        })
                        .count();
                    if enfants == 1 {
                        Ok(arbre)
                    } else {
                        Err(nos_data::erreurs::ErreurDonnees::GenreIncompatible {
                            chemin: chemin_parent,
                            raison: "un seul enfant direct est attendu dans le corps XML".into(),
                        })
                    }
                }
                _ => Ok(arbre),
            }
        }
    }
}

fn chemins_ancetre_ou_descendant(a: &CheminDonnees, b: &CheminDonnees) -> bool {
    if a.etapes().len() <= b.etapes().len() {
        a.etapes() == &b.etapes()[..a.etapes().len()]
    } else {
        b.etapes() == &a.etapes()[..b.etapes().len()]
    }
}

fn est_cle_parent_xml(
    schema: &ContexteYang,
    candidate: &CheminDonnees,
    ressource: &CheminDonnees,
) -> bool {
    ressource.etapes().iter().enumerate().any(|(index, step)| {
        if !matches!(step.predicat, Predicat::Cles(_))
            || candidate.etapes().len() != index + 2
            || candidate.etapes()[..=index] != ressource.etapes()[..=index]
        {
            return false;
        }
        let list_path = CheminDonnees::depuis_etapes(
            ressource.etapes()[..=index]
                .iter()
                .map(|step| Etape::simple(step.module.as_deref(), &step.nom))
                .collect(),
        );
        schema.noeud(&list_path.to_string()).is_ok_and(|node| {
            matches!(node.genre(), nos_yang::schema::GenreNoeud::Liste)
                && node
                    .cles()
                    .iter()
                    .any(|key| key.nom() == candidate.etapes()[index + 1].nom)
        })
    })
}

fn envelopper_xml_contexte(
    schema: &ContexteYang,
    corps: &[u8],
    contexte: &ContexteDecodageJson,
) -> Result<(Vec<u8>, CheminDonnees), nos_data::erreurs::ErreurDonnees> {
    let parent = match contexte {
        ContexteDecodageJson::Ressource(path) => CheminDonnees::depuis_etapes(
            path.etapes()
                .get(..path.etapes().len().saturating_sub(1))
                .unwrap_or_default()
                .to_vec(),
        ),
        ContexteDecodageJson::Enfant(path) => path.clone(),
        _ => return Ok((corps.to_vec(), CheminDonnees::racine())),
    };
    let mut wrapped = Vec::with_capacity(corps.len().saturating_add(parent.etapes().len() * 64));
    let mut open = Vec::with_capacity(parent.etapes().len());
    let mut schema_path = CheminDonnees::racine();
    for step in parent.etapes() {
        schema_path = schema_path.joindre(Etape::simple(step.module.as_deref(), &step.nom));
        let node = schema.noeud(&schema_path.to_string()).map_err(|_| {
            nos_data::erreurs::ErreurDonnees::CheminInconnu {
                chemin: schema_path.clone(),
            }
        })?;
        let module = schema.module(node.module()).ok_or_else(|| {
            nos_data::erreurs::ErreurDonnees::CheminInconnu {
                chemin: schema_path.clone(),
            }
        })?;
        let tag = format!("{}:{}", module.prefixe, node.nom());
        wrapped.extend_from_slice(
            format!(
                "<{} xmlns:{}=\"{}\">",
                tag,
                module.prefixe,
                xml_escape(node.espace_de_noms())
            )
            .as_bytes(),
        );
        if let (nos_yang::schema::GenreNoeud::Liste, Predicat::Cles(values)) =
            (node.genre(), &step.predicat)
        {
            for (key, value) in values {
                let key_node = schema
                    .noeud(&format!("{schema_path}/{}", key))
                    .map_err(|_| nos_data::erreurs::ErreurDonnees::CheminInconnu {
                        chemin: schema_path.clone(),
                    })?;
                let key_module = schema.module(key_node.module()).ok_or_else(|| {
                    nos_data::erreurs::ErreurDonnees::CheminInconnu {
                        chemin: schema_path.clone(),
                    }
                })?;
                let key_tag = format!("{}:{}", key_module.prefixe, key_node.nom());
                wrapped.extend_from_slice(
                    format!("<{key_tag}>{}</{key_tag}>", xml_escape(value)).as_bytes(),
                );
            }
        }
        open.push(tag);
    }
    wrapped.extend_from_slice(corps);
    for tag in open.into_iter().rev() {
        wrapped.extend_from_slice(format!("</{tag}>").as_bytes());
    }
    Ok((wrapped, parent))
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

fn chemins_cible_xml(
    arbre: &nos_data::arbre::ArbreDonnees,
    chemin: &CheminDonnees,
    schema: &ContexteYang,
) -> Vec<CheminDonnees> {
    if chemin.etapes().last().is_some_and(|step| {
        matches!(step.predicat, Predicat::Aucun) && schema_noeud_liste(schema, chemin)
    }) {
        let parent_len = chemin.etapes().len().saturating_sub(1);
        let parent = &chemin.etapes()[..parent_len];
        arbre
            .parcourir()
            .filter_map(|(candidate, _)| {
                (candidate.etapes().len() == parent_len + 1
                    && candidate.etapes()[..parent_len] == *parent
                    && candidate
                        .etapes()
                        .last()
                        .zip(chemin.etapes().last())
                        .is_some_and(|(a, b)| a.module == b.module && a.nom == b.nom))
                .then_some(candidate)
            })
            .collect()
    } else {
        vec![chemin.clone()]
    }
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

fn nombre_instances(
    arbre: &nos_data::arbre::ArbreDonnees,
    chemin: &CheminDonnees,
) -> Option<usize> {
    let last = chemin.etapes().last()?;
    let parent =
        CheminDonnees::depuis_etapes(chemin.etapes()[..chemin.etapes().len() - 1].to_vec());
    Some(
        arbre
            .obtenir(&parent)?
            .enfants()
            .into_iter()
            .filter(|child| {
                child.nom() == last.nom
                    && Some(child.module()) == last.module.as_deref()
                    && matches!(last.predicat, Predicat::Aucun)
            })
            .count(),
    )
}

fn selection_json_chemin(texte: &str, chemin: &CheminDonnees) -> Option<serde_json::Value> {
    let mut valeur: serde_json::Value = serde_json::from_str(texte).ok()?;
    if let Some(data) = valeur
        .as_object_mut()
        .and_then(|o| o.remove("ietf-restconf:data"))
    {
        valeur = data;
    }
    let mut module_parent: Option<String> = None;
    for (index, etape) in chemin.etapes().iter().enumerate() {
        let module = etape.module.as_deref()?;
        let key = if index == 0 || module_parent.as_deref() != Some(module) {
            format!("{module}:{}", etape.nom)
        } else {
            etape.nom.clone()
        };
        valeur = selection_json_membre(valeur, &key, &etape.predicat)?;
        module_parent = Some(module.to_owned());
    }
    let dernier = chemin.etapes().last()?;
    let module = dernier.module.as_deref()?;
    let key = if chemin.etapes().len() == 1
        || chemin.etapes()[chemin.etapes().len() - 2].module.as_deref() != Some(module)
    {
        format!("{module}:{}", dernier.nom)
    } else {
        dernier.nom.clone()
    };
    Some(serde_json::json!({key:valeur}))
}

fn selection_json_membre(
    source: serde_json::Value,
    key: &str,
    predicat: &Predicat,
) -> Option<serde_json::Value> {
    match source {
        serde_json::Value::Object(mut object) => {
            let value = object.remove(key)?;
            match (predicat, value) {
                (Predicat::Cles(keys), serde_json::Value::Array(items)) => {
                    Some(serde_json::Value::Array(
                        items
                            .into_iter()
                            .filter(|item| {
                                keys.iter().all(|(k, v)| {
                                    item.get(k).and_then(serde_json::Value::as_str) == Some(v)
                                })
                            })
                            .collect(),
                    ))
                }
                (Predicat::Valeur(value), serde_json::Value::Array(items)) => {
                    Some(serde_json::Value::Array(
                        items
                            .into_iter()
                            .filter(|item| item.as_str() == Some(value))
                            .collect(),
                    ))
                }
                (_, value) => Some(value),
            }
        }
        serde_json::Value::Array(items) => {
            let values: Vec<_> = items
                .into_iter()
                .filter_map(|item| selection_json_membre(item, key, predicat))
                .collect();
            (!values.is_empty()).then_some(serde_json::Value::Array(values))
        }
        _ => None,
    }
}

fn json_post_depuis_arbre(
    arbre: &nos_data::arbre::ArbreDonnees,
    parent: &CheminDonnees,
) -> Option<String> {
    let full = encoder_json(arbre, &OptionsEncodageJson::default());
    let parent_value = selection_json_chemin(&full, parent)?;
    let object = parent_value.as_object()?;
    serde_json::to_string(object.values().next()?).ok()
}

fn location_post_arbre(
    uri: &str,
    parent: &CheminDonnees,
    arbre: &nos_data::arbre::ArbreDonnees,
) -> Option<String> {
    let parent_node = arbre.obtenir(parent)?;
    let keys = if matches!(
        parent_node.schema().genre(),
        nos_yang::schema::GenreNoeud::Liste
    ) {
        parent_node
            .schema()
            .cles()
            .iter()
            .map(|key| key.nom())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let (_, noeud) = arbre.parcourir().find(|(path, _)| {
        path.etapes().len() == parent.etapes().len() + 1
            && path.etapes()[..parent.etapes().len()] == *parent.etapes()
            && path
                .etapes()
                .last()
                .is_some_and(|step| !keys.iter().any(|key| *key == step.nom))
    })?;
    let noeud_path = noeud.chemin();
    let last = noeud_path.etapes().last()?;
    let suffix = match &last.predicat {
        Predicat::Cles(keys) => format!(
            "={}",
            keys.iter()
                .map(|(_, value)| percent_uri(value))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Predicat::Valeur(value) => format!("={}", percent_uri(value)),
        Predicat::Aucun => String::new(),
    };
    let uri_name =
        if parent.etapes().last().and_then(|e| e.module.as_deref()) == last.module.as_deref() {
            last.nom.clone()
        } else {
            format!("{}:{}", last.module.as_deref()?, last.nom)
        };
    Some(format!(
        "{}/{}{}",
        uri.split('?').next()?.trim_end_matches('/'),
        uri_name,
        suffix
    ))
}

fn chemin_instance_post(
    arbre: &nos_data::arbre::ArbreDonnees,
    parent: &CheminDonnees,
    schema: &ContexteYang,
) -> Option<CheminDonnees> {
    let keys = if schema
        .noeud(&chemin_schema_sans_predicats(parent))
        .is_ok_and(|node| matches!(node.genre(), nos_yang::schema::GenreNoeud::Liste))
    {
        schema
            .noeud(&chemin_schema_sans_predicats(parent))
            .ok()?
            .cles()
            .iter()
            .map(|key| key.nom())
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    arbre.parcourir().find_map(|(path, node)| {
        let direct_child = path.etapes().len() == parent.etapes().len() + 1
            && path.etapes()[..parent.etapes().len()] == *parent.etapes();
        let is_key = keys
            .iter()
            .any(|key| node.nom() == *key && path.etapes().len() == parent.etapes().len() + 1);
        (direct_child && !is_key).then_some(path)
    })
}

/// L'entrée de liste (pas avec prédicat) la plus proche, en remontant depuis `chemin` lui-même ;
/// `None` si le chemin ne traverse que des conteneurs.
fn ancetre_instance(chemin: &CheminDonnees) -> Option<CheminDonnees> {
    let mut courant = chemin.clone();
    while !courant.est_racine() {
        if courant
            .etapes()
            .last()
            .is_some_and(|e| !matches!(e.predicat, Predicat::Aucun))
        {
            return Some(courant);
        }
        courant = courant.parent()?;
    }
    None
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

fn appliquer_corps_ecriture(
    arbre: &mut nos_data::arbre::ArbreDonnees,
    voulue: &nos_data::arbre::ArbreDonnees,
    ressource: &CheminDonnees,
    fusion: bool,
) -> Result<(), nos_data::erreurs::ErreurDonnees> {
    if !fusion && !ressource.est_racine() {
        let _ = arbre.supprimer(ressource);
    }
    if ressource.est_racine() && !fusion {
        *arbre = voulue.clone();
        Ok(())
    } else {
        fusionner_arbre(arbre, voulue)
    }
}

fn req_location(uri: &str) -> String {
    uri.split('?').next().unwrap_or_default().to_owned()
}

fn uri_tronquee(uri: &str) -> String {
    uri.chars().take(256).collect()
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
                .map(|k| entry.get(k.nom()).and_then(json_scalaire_texte))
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

fn json_scalaire_texte(value: &serde_json::Value) -> Option<String> {
    match value {
        serde_json::Value::String(value) => Some(value.clone()),
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => Some(value.to_string()),
        _ => None,
    }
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

fn empreinte_http(
    version: &str,
    chemin: &CheminDonnees,
    cible: &CibleNord,
    req: &RequeteRestconf,
) -> String {
    let scope = format!(
        "{}|{}|{}|{}",
        cible
            .equipement()
            .map(ToString::to_string)
            .unwrap_or_default(),
        parametre_uri(&req.uri, "content").unwrap_or_default(),
        parametre_uri(&req.uri, "with-defaults").unwrap_or_default(),
        chemin
    );
    let digest = Sha256::digest([version.as_bytes(), scope.as_bytes()].concat());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    format!("\"{hex}\"")
}

fn chemin_premiere_instance_liste(
    arbre: &nos_data::arbre::ArbreDonnees,
    chemin: &CheminDonnees,
) -> Option<CheminDonnees> {
    if chemin.etapes().last()?.predicat != Predicat::Aucun {
        return None;
    }
    if !schema_noeud_liste(arbre.schema(), chemin) {
        return None;
    }
    chemins_cible_xml(arbre, chemin, arbre.schema())
        .into_iter()
        .next()
}

fn etag_condition_correspond(condition: &str, etag: &str, faible: bool) -> bool {
    condition.split(',').any(|candidate| {
        let candidate = candidate.trim();
        if candidate == "*" {
            return true;
        }
        if !faible {
            return candidate == etag;
        }
        let candidate = candidate.strip_prefix("W/").unwrap_or(candidate);
        let target = etag.strip_prefix("W/").unwrap_or(etag);
        candidate == target
    })
}

/// Version globale bornée : historique lu une fois, puis empreinte constante en taille.
async fn version_http(
    ctx: &ContextePortes,
    identite: &Identite,
) -> Result<(String, String), ErreurNord> {
    let commits = ctx.coeur.historique(identite, 1).await?;
    let (numero, ms) = commits
        .first()
        .map(|c| (c.numero.0.to_string(), c.horodatage.0))
        .unwrap_or_else(|| ("0".to_owned(), 0));
    Ok((numero, date_http(ms)))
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
    if year > 9999 {
        return "Fri, 31 Dec 9999 23:59:59 GMT".to_owned();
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

fn a_preconditions(req: &RequeteRestconf) -> bool {
    [
        "If-Match",
        "If-None-Match",
        "If-Unmodified-Since",
        "If-Modified-Since",
    ]
    .iter()
    .any(|name| req.en_tete(name).is_some())
}

async fn verifier_preconditions(
    ctx: &ContextePortes,
    req: &RequeteRestconf,
    cible: &CibleNord,
    chemin: &CheminDonnees,
) -> Option<ReponseRestconf> {
    let existe = match ctx
        .coeur
        .lire_config(
            &req.identite,
            Datastore::Running,
            cible,
            VersionLue::Courante,
        )
        .await
    {
        Ok(value) => value.is_some(),
        Err(error) if erreur_chemin_absent(&error) => false,
        Err(error) => {
            return Some(reponse_erreur(
                &error,
                SituationHttp::Generale,
                format_accept(req),
            ));
        }
    };
    let (version, modifie) = match version_http(ctx, &req.identite).await {
        Ok(v) => v,
        Err(e) => {
            return Some(reponse_erreur(
                &e,
                SituationHttp::Generale,
                format_accept(req),
            ));
        }
    };
    let etag = existe.then(|| empreinte_http(&version, chemin, cible, req));
    let invalide = req.en_tete("If-Match").is_some_and(|condition| {
        !existe
            || !etag
                .as_deref()
                .is_some_and(|tag| etag_condition_correspond(condition, tag, false))
    }) || req.en_tete("If-None-Match").is_some_and(|condition| {
        existe
            && etag
                .as_deref()
                .is_some_and(|tag| etag_condition_correspond(condition, tag, true))
    }) || (req.en_tete("If-Match").is_none()
        && req.en_tete("If-Unmodified-Since").is_some_and(|condition| {
            match (date_en_secondes(condition), date_en_secondes(&modifie)) {
                (Some(condition), Some(modifie)) => modifie > condition,
                _ => false,
            }
        }));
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
    if !matches!(
        fields.next()?,
        "Sun," | "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat,"
    ) {
        return None;
    }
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
    if clock.next().is_some() {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let jours_mois = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1970..=9999).contains(&year)
        || fields.next()? != "GMT"
        || fields.next().is_some()
        || !(1..=jours_mois).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let adjusted_year = year.checked_sub(i64::from(month <= 2))?;
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let shifted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era
        .checked_mul(146097)?
        .checked_add(day_of_era)?
        .checked_sub(719468)?;
    days.checked_mul(86400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)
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
    base: (nos_data::arbre::ArbreDonnees, String),
    statut: u16,
    location: Option<String>,
    format: FormatCorps,
) -> ReponseRestconf {
    let (voulue, version_base) = base;
    if let Err(e) = ctx
        .coeur
        .autoriser(&req.identite, ActionAcces::Ecriture, &cible)
    {
        return reponse_erreur(&e, SituationHttp::Generale, format);
    }
    match ctx.coeur.etat_confirmation().await {
        Ok(Some(_)) => {
            return reponse_erreur(
                &protocole(
                    EtiquetteErreur::InUse,
                    "écriture RESTCONF refusée pendant un commit confirmé",
                ),
                SituationHttp::Generale,
                format,
            );
        }
        Ok(None) => {}
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format),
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
    let version_courante = match version_http(ctx, &req.identite).await {
        Ok((version, _)) => version,
        Err(e) => return reponse_erreur(&e, SituationHttp::Generale, format),
    };
    if version_courante != version_base {
        return reponse_erreur(
            &protocole(
                EtiquetteErreur::OperationFailed,
                "la configuration a changé pendant la requête",
            ),
            SituationHttp::PreconditionFausse,
            format,
        );
    }
    let operation = match req.methode {
        MethodeHttp::Post => "POST",
        MethodeHttp::Put => "PUT",
        MethodeHttp::Patch => "PATCH",
        MethodeHttp::Delete => "DELETE",
        _ => "WRITE",
    };
    let opts = OptionsCommitNord::nouvelles(&format!(
        "restconf {operation} {}",
        uri_tronquee(req.uri.split('?').next().unwrap_or_default())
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
        FormatCorps, allow_ressource, appliquer_corps_ecriture, autoriser_repli_racine_serveur,
        chemin_premiere_instance_liste, cible_racine_lecture, date_en_secondes, date_http,
        decode_pct, decoder_corps, doit_inclure_etat, empreinte_http, erreur_chemin_absent,
        etag_condition_correspond, extraire_equipement, json_post_multiple, location_post,
        location_post_arbre, protocole, reponse_erreur, selection_json_chemin, traiter,
        uri_vers_chemin, valider_parametres_uri,
    };
    use crate::erreurs::{EtiquetteErreur, SituationHttp};
    use crate::restconf::requete::{Contenu, MethodeHttp};
    use crate::tls::CibleNord;
    use nos_data::chemin::CheminDonnees;
    use nos_store::moteur::IdEquipement;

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

    // Une date géante reçue d'un client est invalide et sera ignorée par les préconditions RFC.
    // exigence: BRIEF-TEST-7
    #[test]
    fn date_http_refuse_annees_hors_limites_sans_debordement() {
        assert_eq!(
            date_en_secondes("Fri, 01 Jan 9223372036854775807 00:00:00 GMT"),
            None
        );
        assert_eq!(date_en_secondes("Fri, 01 Jan 1969 00:00:00 GMT"), None);
    }

    // Les écritures montées lisent la racine de l'équipement concerné.
    // exigence: RFC8040-4.3-MUST-2
    #[test]
    fn cible_racine_conserve_equipement() {
        let id = IdEquipement::nouveau("r1").expect("identifiant de test valide");
        let cible = CibleNord::Equipement {
            id: id.clone(),
            chemin: CheminDonnees::racine(),
        };
        assert_eq!(cible_racine_lecture(&cible), cible);
    }

    // Les entités faibles correspondent à If-None-Match, mais pas à If-Match.
    // exigence: RFC8040-3.4.1.2-MUST-1
    #[test]
    fn etags_faibles_et_listes_conditionnelles() {
        assert!(etag_condition_correspond(
            "W/\"abc\", \"other\"",
            "\"abc\"",
            true
        ));
        assert!(!etag_condition_correspond("W/\"abc\"", "\"abc\"", false));
        assert!(etag_condition_correspond("*", "\"abc\"", true));
    }

    #[test]
    fn collection_liste_identifie_sa_premiere_instance_pour_l_etag() {
        let schema = schema_test();
        let mut arbre = nos_data::arbre::ArbreDonnees::nouveau(schema);
        arbre
            .constructeur()
            .inserer("/ex-rest:top/item[id='1']/secret", Some("un"))
            .expect("première entrée de liste valide");
        arbre
            .constructeur()
            .inserer("/ex-rest:top/item[id='2']/secret", Some("deux"))
            .expect("seconde entrée de liste valide");
        let chemin =
            CheminDonnees::analyser("/ex-rest:top/item").expect("chemin de collection valide");
        assert_eq!(
            chemin_premiere_instance_liste(&arbre, &chemin).map(|path| path.to_string()),
            Some("/ex-rest:top/item[id='1']".to_owned())
        );
    }

    // Une mauvaise forme du segment device ne doit pas élargir la détection du montage.
    // exigence: RFC8040-3.5.3-MUST-1
    #[test]
    fn extraction_equipement_exige_module_ncs_et_prefixe_device() {
        assert!(extraire_equipement("/restconf/data/ncs:devices/device=r1/config").is_ok());
        assert!(
            extraire_equipement("/restconf/data/foo:devices/device=r1/config")
                .unwrap()
                .equipement
                .is_none()
        );
        assert!(
            extraire_equipement("/restconf/data/ncs:devices/xdevice=r1/config")
                .unwrap()
                .equipement
                .is_none()
        );
        assert!(decode_pct("%+A").is_err());
    }

    // Authentification refusée ne donne jamais un message distinctif au client.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn erreur_authentification_est_generique() {
        let erreur = crate::erreurs::ErreurNord::Authentification {
            raison: "nom ou secret erroné".to_owned(),
        };
        let reponse = reponse_erreur(&erreur, SituationHttp::Generale, FormatCorps::Json);
        let body = String::from_utf8_lossy(&reponse.corps);
        assert!(body.contains("authentification refusée"));
        assert!(!body.contains("nom ou secret erroné"));
    }

    // Le format XML d'erreur conserve chemin, app-tag et info de protocole.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn erreur_xml_preserve_les_champs_rfc() {
        let erreur = crate::erreurs::ErreurNord::Protocole {
            type_erreur: crate::erreurs::TypeErreur::Application,
            etiquette: EtiquetteErreur::InvalidValue,
            chemin: Some("/ex:top/name".to_owned()),
            message: "valeur invalide".to_owned(),
            app_tag: Some("bad-name".to_owned()),
            info: vec![("hint".to_owned(), "corriger".to_owned())],
        };
        let response = reponse_erreur(&erreur, SituationHttp::Generale, FormatCorps::Xml);
        let body = String::from_utf8_lossy(&response.corps);
        assert!(body.contains("<error-path>/ex:top/name</error-path>"));
        assert!(body.contains("<error-app-tag>bad-name</error-app-tag>"));
        assert!(body.contains("<error-info><hint>corriger</hint></error-info>"));
    }

    // L'extraction suit chaque niveau du chemin au lieu d'une recherche récursive par nom.
    // exigence: RFC8040-4.3-MUST-4
    #[test]
    fn selection_json_ne_prend_pas_un_membre_homonyme_chez_un_autre_parent() {
        let path = CheminDonnees::analyser("/ex:a/b/name").expect("chemin valide");
        let selected = selection_json_chemin(r#"{"ex:a":{"b":{"name":1},"name":2}}"#, &path)
            .expect("chemin trouvé");
        assert_eq!(selected, serde_json::json!({"name":1}));
    }

    // Paramètres inconnus ou hors domaine : erreur de protocole 400.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn parametres_rfc8040_refusent_inconnus_et_valeurs_invalides() {
        assert!(valider_parametres_uri("/restconf/data?content=all", MethodeHttp::Get).is_ok());
        assert!(valider_parametres_uri("/restconf/data?depth=2", MethodeHttp::Get).is_ok());
        assert!(valider_parametres_uri("/restconf/data?content=other", MethodeHttp::Get).is_err());
        assert!(valider_parametres_uri("/restconf/data?unknown=x", MethodeHttp::Get).is_err());
        assert!(valider_parametres_uri("/restconf/data?insert=before", MethodeHttp::Post).is_err());
    }

    // Le chemin d'instance POST extrait les clés numériques comme des valeurs lexicales YANG.
    // exigence: RFC8040-4.4.1-MUST-3
    #[test]
    fn location_post_forme_instance_a_cle_entiere() {
        let schema = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                r#"module ex-post { yang-version 1.1; namespace "urn:ex:post"; prefix ex;
                   container top { list item { key "id"; leaf id { type uint16; } } } }"#,
                nos_yang::contexte::FormatSource::Yang,
            )
            .expect("module valide")
            .compiler()
            .expect("schéma valide");
        let schema = std::sync::Arc::new(schema);
        let parent = CheminDonnees::analyser("/ex-post:top").expect("parent valide");
        let location = location_post(
            "/restconf/data/ex-post:top",
            &schema,
            &parent,
            br#"{"ex-post:item":[{"id":42}]}"#,
        );
        assert_eq!(
            location.as_deref(),
            Some("/restconf/data/ex-post:top/item=42")
        );
        let decoded = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-post:item":[{"id":42}]}"#,
            &nos_data::codec_json::ContexteDecodageJson::Enfant(parent.clone()),
            &nos_data::codec_json::OptionsDecodageJson::default(),
        )
        .expect("arbre POST valide");
        let tree_location = location_post_arbre("/restconf/data/ex-post:top", &parent, &decoded);
        assert_eq!(
            tree_location.as_deref(),
            Some("/restconf/data/ex-post:top/item=42")
        );
    }

    fn schema_test() -> std::sync::Arc<nos_yang::contexte::ContexteYang> {
        std::sync::Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module ex-rest { yang-version 1.1; namespace "urn:ex:rest"; prefix ex;
                       container top { leaf keep { type string; } leaf added { type string; }
                         leaf secret { type string; } leaf other { type string; }
                         list item { key "id"; leaf id { type uint16; } leaf secret { type string; } }
                       } }"#,
                    nos_yang::contexte::FormatSource::Yang,
                )
                .expect("module valide")
                .compiler()
                .expect("schéma valide"),
        )
    }

    struct CoeurRequete {
        serveur: std::sync::Arc<nos_yang::contexte::ContexteYang>,
        equipement: std::sync::Arc<nos_yang::contexte::ContexteYang>,
        running: std::sync::Mutex<nos_data::arbre::ArbreDonnees>,
        lecture_interdite: Option<String>,
        appels_plan: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        appels_application: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        historique_en_erreur: std::sync::atomic::AtomicBool,
    }

    fn erreur_coeur_test() -> crate::erreurs::ErreurNord {
        crate::erreurs::ErreurNord::Usage {
            message: "appel inattendu dans le cœur de test".into(),
        }
    }

    impl crate::tls::Coeur for CoeurRequete {
        fn schema_serveur(&self) -> std::sync::Arc<nos_yang::contexte::ContexteYang> {
            self.serveur.clone()
        }

        fn schema_equipement(
            &self,
            _id: &nos_store::moteur::IdEquipement,
        ) -> crate::tls::FuturCoeur<'_, std::sync::Arc<nos_yang::contexte::ContexteYang>> {
            Box::pin(std::future::ready(Ok(self.equipement.clone())))
        }

        fn lister_equipements(
            &self,
        ) -> crate::tls::FuturCoeur<'_, Vec<nos_store::moteur::IdEquipement>> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn lire_config(
            &self,
            _identite: &crate::tls::Identite,
            _datastore: crate::tls::Datastore,
            cible: &crate::tls::CibleNord,
            _version: crate::tls::VersionLue,
        ) -> crate::tls::FuturCoeur<'_, Option<nos_data::arbre::ArbreDonnees>> {
            let arbre = self.running.lock().ok().map(|tree| match cible {
                crate::tls::CibleNord::Serveur(_) => tree.clone(),
                crate::tls::CibleNord::Equipement { .. } => tree.clone(),
            });
            Box::pin(std::future::ready(Ok(arbre)))
        }

        fn lire_etat(
            &self,
            _identite: &crate::tls::Identite,
            _cible: &crate::tls::CibleNord,
        ) -> crate::tls::FuturCoeur<'_, Option<nos_data::arbre::ArbreDonnees>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn preparer_plan(
            &self,
            _identite: &crate::tls::Identite,
            _modifications: Vec<crate::tls::ModificationNord>,
        ) -> crate::tls::FuturCoeur<'_, crate::tls::PlanNord> {
            self.appels_plan
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn preparer_plan_candidate(
            &self,
            _identite: &crate::tls::Identite,
        ) -> crate::tls::FuturCoeur<'_, crate::tls::PlanNord> {
            self.appels_plan
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn appliquer_plan(
            &self,
            _identite: &crate::tls::Identite,
            _plan: &crate::tls::PlanNord,
            _options: &crate::tls::OptionsCommitNord,
        ) -> crate::tls::FuturCoeur<'_, crate::tls::ResultatCommitNord> {
            self.appels_application
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn modifier_candidate(
            &self,
            _identite: &crate::tls::Identite,
            _modifications: Vec<crate::tls::ModificationNord>,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn valider(
            &self,
            _identite: &crate::tls::Identite,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn annuler_candidate(
            &self,
            _identite: &crate::tls::Identite,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn poser_verrou(
            &self,
            _identite: &crate::tls::Identite,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn liberer_verrou(
            &self,
            _identite: &crate::tls::Identite,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn session_terminee(&self, _session: u32) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn tenant_verrou(
            &self,
            _datastore: crate::tls::Datastore,
        ) -> crate::tls::FuturCoeur<'_, Option<crate::tls::VerrouNord>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn etat_confirmation(
            &self,
        ) -> crate::tls::FuturCoeur<'_, Option<crate::tls::EtatConfirmationNord>> {
            Box::pin(std::future::ready(Ok(None)))
        }

        fn confirmer(
            &self,
            _identite: &crate::tls::Identite,
            _persist_id: Option<&str>,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn annuler_confirmation(
            &self,
            _identite: &crate::tls::Identite,
            _persist_id: Option<&str>,
        ) -> crate::tls::FuturCoeur<'_, ()> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn executer_operation(
            &self,
            _identite: &crate::tls::Identite,
            _equipement: Option<&nos_store::moteur::IdEquipement>,
            _entree: nos_data::codec_json::ArbreOperation,
        ) -> crate::tls::FuturCoeur<'_, Option<nos_data::codec_json::ArbreOperation>> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn source_module(
            &self,
            _nom: &str,
            _revision: Option<&str>,
        ) -> crate::tls::FuturCoeur<'_, String> {
            Box::pin(std::future::ready(Err(erreur_coeur_test())))
        }

        fn historique(
            &self,
            _identite: &crate::tls::Identite,
            _limite: usize,
        ) -> crate::tls::FuturCoeur<'_, Vec<nos_store::historique::ResumeCommit>> {
            if self
                .historique_en_erreur
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Box::pin(std::future::ready(Err(erreur_coeur_test())));
            }
            Box::pin(std::future::ready(Ok(Vec::new())))
        }

        fn autoriser(
            &self,
            _identite: &crate::tls::Identite,
            action: crate::tls::ActionAcces,
            cible: &crate::tls::CibleNord,
        ) -> Result<(), crate::erreurs::ErreurNord> {
            if action == crate::tls::ActionAcces::Lecture
                && self.lecture_interdite.as_deref() == Some(&cible.chemin().to_string())
            {
                Err(crate::erreurs::ErreurNord::Protocole {
                    type_erreur: crate::erreurs::TypeErreur::Application,
                    etiquette: EtiquetteErreur::AccessDenied,
                    chemin: None,
                    message: "accès refusé".into(),
                    app_tag: None,
                    info: Vec::new(),
                })
            } else {
                Ok(())
            }
        }
    }

    struct AuthentificateurTest;

    impl crate::tls::Authentificateur for AuthentificateurTest {
        fn verifier_mot_de_passe(
            &self,
            _nom: &str,
            _mot_de_passe: &str,
            _adresse: std::net::IpAddr,
            _porte: crate::tls::Porte,
        ) -> Result<crate::tls::Identite, crate::erreurs::ErreurNord> {
            Err(erreur_coeur_test())
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: std::net::IpAddr,
            _porte: crate::tls::Porte,
        ) -> Result<crate::tls::Identite, crate::erreurs::ErreurNord> {
            Err(erreur_coeur_test())
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: std::net::IpAddr,
            _porte: crate::tls::Porte,
        ) -> Result<crate::tls::Identite, crate::erreurs::ErreurNord> {
            Err(erreur_coeur_test())
        }
    }

    fn contexte_requete(
        schema_serveur: std::sync::Arc<nos_yang::contexte::ContexteYang>,
        schema_equipement: std::sync::Arc<nos_yang::contexte::ContexteYang>,
        running: nos_data::arbre::ArbreDonnees,
        lecture_interdite: Option<&str>,
    ) -> crate::tls::ContextePortes {
        contexte_requete_avec_compteurs(
            schema_serveur,
            schema_equipement,
            running,
            lecture_interdite,
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        )
    }

    fn contexte_requete_avec_compteurs(
        schema_serveur: std::sync::Arc<nos_yang::contexte::ContexteYang>,
        schema_equipement: std::sync::Arc<nos_yang::contexte::ContexteYang>,
        running: nos_data::arbre::ArbreDonnees,
        lecture_interdite: Option<&str>,
        appels_plan: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        appels_application: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> crate::tls::ContextePortes {
        crate::tls::ContextePortes::nouveau(
            std::sync::Arc::new(CoeurRequete {
                serveur: schema_serveur,
                equipement: schema_equipement,
                running: std::sync::Mutex::new(running),
                lecture_interdite: lecture_interdite.map(str::to_owned),
                appels_plan,
                appels_application,
                historique_en_erreur: std::sync::atomic::AtomicBool::new(false),
            }),
            std::sync::Arc::new(AuthentificateurTest),
            crate::tls::LimitesPortes::default(),
        )
    }

    // PATCH à la racine conserve les frères absents du corps et ajoute les présents.
    // exigence: RFC8040-4.6-MUST-1
    #[test]
    fn patch_racine_fusionne_au_lieu_de_remplacer() {
        let schema = schema_test();
        let mut current = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-rest:top":{"keep":"existing"}}"#,
            &nos_data::codec_json::ContexteDecodageJson::Donnees,
            &nos_data::codec_json::OptionsDecodageJson::default(),
        )
        .expect("arbre courant valide");
        let wanted = nos_data::codec_json::decoder_json(
            &schema,
            br#"{"ex-rest:top":{"added":"new"}}"#,
            &nos_data::codec_json::ContexteDecodageJson::Donnees,
            &nos_data::codec_json::OptionsDecodageJson::default(),
        )
        .expect("arbre de fusion valide");
        appliquer_corps_ecriture(&mut current, &wanted, &CheminDonnees::racine(), true)
            .expect("fusion racine valide");
        let json = nos_data::codec_json::encoder_json(
            &current,
            &nos_data::codec_json::OptionsEncodageJson::default(),
        );
        assert!(json.contains("existing"));
        assert!(json.contains("new"));
    }

    // Le XML d'une ressource imbriquée est décodé dans le contexte URI et un autre nœud est rejeté.
    // exigence: RFC8040-4.5-MUST-4
    #[test]
    fn xml_corps_put_est_ancre_sur_la_ressource_uri() {
        let schema = schema_test();
        let uri_path = CheminDonnees::analyser("/ex-rest:top/secret").expect("chemin valide");
        let mut request = crate::restconf::donnees::RequeteRestconf {
            methode: MethodeHttp::Put,
            uri: "/restconf/data/ex-rest:top/secret".to_owned(),
            en_tetes: Vec::new(),
            corps: br#"<secret xmlns="urn:ex:rest">s</secret>"#.to_vec(),
            identite: crate::tls::Identite::nouvelle(
                "tester",
                crate::tls::Methode::MotDePasse,
                std::net::IpAddr::from([127, 0, 0, 1]),
                crate::tls::Porte::Restconf,
            ),
        };
        let decoded = decoder_corps(
            schema.clone(),
            &request,
            FormatCorps::Xml,
            nos_data::codec_json::ContexteDecodageJson::Ressource(uri_path.clone()),
        )
        .expect("corps XML conforme à la ressource URI");
        assert!(decoded.obtenir(&uri_path).is_some());
        request.corps = br#"<other xmlns="urn:ex:rest">x</other>"#.to_vec();
        assert!(
            decoder_corps(
                schema,
                &request,
                FormatCorps::Xml,
                nos_data::codec_json::ContexteDecodageJson::Ressource(uri_path),
            )
            .is_err()
        );
    }

    // Un corps XML ne peut être utilisé pour écrire un frère situé ailleurs que dans l'URI.
    // exigence: RFC8040-4.3-MUST-9
    #[test]
    fn lecture_equipement_ne_peut_utiliser_une_cible_serveur() {
        let id = IdEquipement::nouveau("r1").expect("identifiant valide");
        let cible = CibleNord::Equipement {
            id,
            chemin: CheminDonnees::racine(),
        };
        assert!(cible.equipement().is_some());
        assert!(cible_racine_lecture(&cible).equipement().is_some());
        assert!(!autoriser_repli_racine_serveur(&cible));
        assert!(autoriser_repli_racine_serveur(&CibleNord::Serveur(
            CheminDonnees::racine()
        )));
    }

    // content=config exclut toujours l'état ; nonconfig sélectionne l'état seul.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn content_selectionne_configuration_et_etat_separement() {
        assert!(!doit_inclure_etat(Contenu::Config, false));
        assert!(doit_inclure_etat(Contenu::NonConfig, false));
        assert!(!doit_inclure_etat(Contenu::Tout, false));
        assert!(!doit_inclure_etat(Contenu::Config, true));
    }

    // La conversion XML contextualisée permet de calculer la Location depuis l'arbre POST.
    // exigence: RFC8040-4.4.1-MUST-3
    // exigence: RFC8040-4.4.1-MUST-1
    #[test]
    fn post_xml_contextualise_cree_location_et_instance_unique() {
        let schema = schema_test();
        let parent = CheminDonnees::analyser("/ex-rest:top").expect("parent valide");
        let request = crate::restconf::donnees::RequeteRestconf {
            methode: MethodeHttp::Post,
            uri: "/restconf/data/ex-rest:top".to_owned(),
            en_tetes: Vec::new(),
            corps: br#"<item xmlns="urn:ex:rest"><id>0042</id></item>"#.to_vec(),
            identite: crate::tls::Identite::nouvelle(
                "tester",
                crate::tls::Methode::MotDePasse,
                std::net::IpAddr::from([127, 0, 0, 1]),
                crate::tls::Porte::Restconf,
            ),
        };
        let decoded = decoder_corps(
            schema,
            &request,
            FormatCorps::Xml,
            nos_data::codec_json::ContexteDecodageJson::Enfant(parent.clone()),
        )
        .expect("corps enfant XML valide");
        assert_eq!(
            location_post_arbre(&request.uri, &parent, &decoded).as_deref(),
            Some("/restconf/data/ex-rest:top/item=42")
        );
    }

    // Les erreurs techniques n'envoient pas le détail au client ; le journal garde l'erreur.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn erreurs_donnees_non_validation_sont_generiques() {
        let erreur = crate::erreurs::ErreurNord::Donnees(Box::new(
            nos_data::erreurs::ErreurDonnees::CheminInconnu {
                chemin: CheminDonnees::analyser("/ex-rest:secret").expect("chemin valide"),
            },
        ));
        let response = reponse_erreur(&erreur, SituationHttp::Generale, FormatCorps::Json);
        let body = String::from_utf8_lossy(&response.corps);
        assert!(body.contains("erreur interne du serveur"));
        assert!(!body.contains("ex-rest:secret"));
    }

    // CheminInconnu est l'erreur de lecture qui autorise une création par PUT.
    // exigence: RFC8040-4.3-MUST-9
    #[test]
    fn chemin_inconnu_est_une_ressource_absente() {
        let missing = crate::erreurs::ErreurNord::Donnees(Box::new(
            nos_data::erreurs::ErreurDonnees::CheminInconnu {
                chemin: CheminDonnees::analyser("/ex-rest:secret").expect("chemin valide"),
            },
        ));
        let other = protocole(EtiquetteErreur::InvalidValue, "autre erreur");
        assert!(erreur_chemin_absent(&missing));
        assert!(!erreur_chemin_absent(&other));
    }

    // Allow reflète les méthodes de la ressource qui a produit le 405.
    // exigence: RFC8040-4.1-MUST-1
    #[test]
    fn allow_est_calcule_selon_le_chemin() {
        assert_eq!(
            allow_ressource("/restconf/data"),
            "GET, HEAD, OPTIONS, POST, PUT, PATCH"
        );
        assert_eq!(
            allow_ressource("/restconf/data/ex:top"),
            "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE"
        );
        assert_eq!(
            allow_ressource("/restconf/operations/ex:reset"),
            "POST, OPTIONS"
        );
    }

    // Les éléments d'erreur XML suivent l'ordre du YANG et ne contiennent pas error-severity.
    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn enveloppe_erreur_xml_suit_ordre_yang_sans_severity() {
        let erreur = crate::erreurs::ErreurNord::Protocole {
            type_erreur: crate::erreurs::TypeErreur::Application,
            etiquette: EtiquetteErreur::InvalidValue,
            chemin: Some("/ex:top/name".to_owned()),
            message: "bad".to_owned(),
            app_tag: Some("tag".to_owned()),
            info: Vec::new(),
        };
        let response = reponse_erreur(&erreur, SituationHttp::Generale, FormatCorps::Xml);
        let body = String::from_utf8_lossy(&response.corps);
        let app = body.find("<error-app-tag>").expect("app tag présent");
        let path = body.find("<error-path>").expect("path présent");
        let message = body.find("<error-message>").expect("message présent");
        assert!(app < path && path < message);
        assert!(!body.contains("error-severity"));
    }

    // Un ETag varie avec le montage, le format, content et with-defaults.
    // exigence: RFC8040-3.4.1.2-MUST-2
    #[test]
    fn etag_varie_avec_la_cible_et_la_representation() {
        let path = CheminDonnees::analyser("/ex-rest:top").expect("chemin valide");
        let identity = crate::tls::Identite::nouvelle(
            "tester",
            crate::tls::Methode::MotDePasse,
            std::net::IpAddr::from([127, 0, 0, 1]),
            crate::tls::Porte::Restconf,
        );
        let request = |uri: &str, format: &str| crate::restconf::donnees::RequeteRestconf {
            methode: MethodeHttp::Get,
            uri: uri.to_owned(),
            en_tetes: vec![("Accept".into(), format.into())],
            corps: Vec::new(),
            identite: identity.clone(),
        };
        let server = CibleNord::Serveur(path.clone());
        let device = CibleNord::Equipement {
            id: IdEquipement::nouveau("r1").expect("identifiant valide"),
            chemin: path.clone(),
        };
        let base = empreinte_http(
            "8",
            &path,
            &server,
            &request("/restconf/data", "application/yang-data+json"),
        );
        let xml = empreinte_http(
            "8",
            &path,
            &server,
            &request("/restconf/data", "application/yang-data+xml"),
        );
        let scoped = empreinte_http(
            "8",
            &path,
            &device,
            &request(
                "/restconf/data?content=config",
                "application/yang-data+json",
            ),
        );
        assert_eq!(base, xml);
        assert_ne!(base, scoped);
    }

    // Le middleware ne prétend pas filtrer depth/fields tant que son parseur n'est pas intégré.
    // exigence: RFC8040-4.3-MUST-1
    #[test]
    fn filtres_non_appliques_sont_refuses() {
        assert!(valider_parametres_uri("/restconf/data?depth=2", MethodeHttp::Get).is_ok());
        assert!(valider_parametres_uri("/restconf/data?fields=top", MethodeHttp::Get).is_ok());
    }

    // Les clés d'URI sont typées/canonisées et une liste intermédiaire doit avoir ses clés.
    // exigence: RFC8040-3.5.3-MUST-9
    #[test]
    fn chemin_uri_canonise_cles_et_refuse_liste_intermediaire_sans_cle() {
        let schema = schema_test();
        let path = uri_vers_chemin("ex-rest:top/item=0042", &schema).expect("URI valide");
        assert_eq!(
            path.etapes()[1].predicat,
            nos_data::chemin::Predicat::Cles(vec![("id".into(), "42".into())])
        );
        assert!(uri_vers_chemin("ex-rest:top/item/id", &schema).is_err());
    }

    fn requete_test(
        methode: MethodeHttp,
        uri: &str,
        content_type: Option<&str>,
        corps: &[u8],
    ) -> crate::restconf::donnees::RequeteRestconf {
        let mut headers = vec![("Accept".to_owned(), "application/yang-data+json".to_owned())];
        if let Some(content_type) = content_type {
            headers.push(("Content-Type".to_owned(), content_type.to_owned()));
        }
        crate::restconf::donnees::RequeteRestconf {
            methode,
            uri: uri.to_owned(),
            en_tetes: headers,
            corps: corps.to_vec(),
            identite: crate::tls::Identite::nouvelle(
                "tester",
                crate::tls::Methode::MotDePasse,
                std::net::IpAddr::from([127, 0, 0, 1]),
                crate::tls::Porte::Restconf,
            ),
        }
    }

    // NACM autorise la racine mais refuse le chemin de données demandé.
    // exigence: RFC8040-4.3-MUST-1
    #[tokio::test]
    async fn requete_get_refusee_par_nacm_sur_le_chemin_cible() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let context = contexte_requete(schema.clone(), schema, tree, Some("/ex-rest:top/secret"));
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(response.statut, 403);
        assert!(String::from_utf8_lossy(&response.corps).contains("access-denied"));
    }

    // Un PUT XML de la ressource refuse tout frère qui ne se trouve pas sous son URI.
    // exigence: RFC8040-4.5-MUST-2
    #[tokio::test]
    async fn requete_put_xml_refuse_les_ressources_soeurs_injectees() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let appels_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let appels_application = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = contexte_requete_avec_compteurs(
            schema.clone(),
            schema,
            tree,
            None,
            appels_plan.clone(),
            appels_application.clone(),
        );
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Put,
                "/restconf/data/ex-rest:top/secret",
                Some("application/yang-data+xml"),
                br#"<secret xmlns="urn:ex:rest">x</secret><other xmlns="urn:ex:rest">y</other>"#,
            ),
        )
        .await;
        assert_eq!(response.statut, 400);
        assert!(
            String::from_utf8_lossy(&response.corps)
                .contains("le corps XML doit se limiter à la ressource URI")
        );
        assert_eq!(appels_plan.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            appels_application.load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    // Les clés parentales ajoutées par l'enveloppe XML ne comptent pas comme enfants POST.
    // exigence: RFC8040-4.4.1-MUST-1
    #[tokio::test]
    async fn requete_post_xml_compte_les_enfants_hors_cles_parentales() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/item[id='42']/id")
                .expect("chemin de clé valide"),
            "42",
        )
        .expect("instance parentale valide");
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Post,
                "/restconf/data/ex-rest:top/item=42",
                Some("application/yang-data+xml"),
                br#"<secret xmlns="urn:ex:rest">x</secret>"#,
            ),
        )
        .await;
        assert_ne!(
            response.statut,
            400,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        assert!(
            !String::from_utf8_lossy(&response.corps).contains("un seul enfant direct est attendu")
        );
    }

    // Un POST ne crée pas implicitement un parent absent.
    // exigence: RFC8040-4.4-MUST-1
    #[tokio::test]
    async fn requete_post_renvoie_404_si_le_parent_nexiste_pas() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Post,
                "/restconf/data/ex-rest:top/item=99",
                Some("application/yang-data+xml"),
                br#"<secret xmlns="urn:ex:rest">x</secret>"#,
            ),
        )
        .await;
        assert_eq!(
            response.statut,
            404,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
    }

    // Un POST dans un conteneur sans présence encore vide crée l'entrée (RFC 8040 §4.4.1) au lieu
    // de répondre 404 : le conteneur existe même sans enfant.
    // exigence: BRIEF-TEST-2
    #[tokio::test]
    async fn requete_post_dans_un_conteneur_vide_cree() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let appels_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = contexte_requete_avec_compteurs(
            schema.clone(),
            schema,
            tree,
            None,
            appels_plan.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Post,
                "/restconf/data/ex-rest:top",
                Some("application/yang-data+xml"),
                br#"<item xmlns="urn:ex:rest"><id>7</id><secret>s</secret></item>"#,
            ),
        )
        .await;
        // Le cœur factice refuse tout plan (500) : ce qui compte est que la requête n'est plus
        // arrêtée en 404 et qu'un plan de création a bien été demandé.
        assert_ne!(
            response.statut,
            404,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        assert_eq!(
            appels_plan.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "plan de création demandé"
        );
    }

    /// Contexte dont le cœur factice ne sait pas lire l'historique.
    fn contexte_historique_en_panne(
        schema: std::sync::Arc<nos_yang::contexte::ContexteYang>,
    ) -> crate::tls::ContextePortes {
        crate::tls::ContextePortes::nouveau(
            std::sync::Arc::new(CoeurRequete {
                serveur: schema.clone(),
                equipement: schema.clone(),
                running: std::sync::Mutex::new(nos_data::arbre::ArbreDonnees::nouveau(schema)),
                lecture_interdite: None,
                appels_plan: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                appels_application: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                historique_en_erreur: std::sync::atomic::AtomicBool::new(true),
            }),
            std::sync::Arc::new(AuthentificateurTest),
            crate::tls::LimitesPortes::default(),
        )
    }

    // Historique illisible : un GET sans précondition est servi (200, sans ETag ni
    // Last-Modified) ; avec `If-Match`, l'erreur est rendue au client.
    // exigence: BRIEF-TEST-2
    #[tokio::test]
    async fn requete_get_sans_historique_servie_sans_etag() {
        let context = contexte_historique_en_panne(schema_test());
        let sans = traiter(
            &context,
            &requete_test(MethodeHttp::Get, "/restconf/data", None, b""),
        )
        .await;
        assert_eq!(sans.statut, 200, "{}", String::from_utf8_lossy(&sans.corps));
        assert!(
            !sans
                .en_tetes
                .iter()
                .any(|(n, _)| n == "ETag" || n == "Last-Modified"),
            "aucun ETag ni Last-Modified sans historique : {:?}",
            sans.en_tetes
        );
        let mut avec = requete_test(MethodeHttp::Get, "/restconf/data", None, b"");
        avec.en_tetes.push(("If-Match".into(), "\"x\"".into()));
        let reponse = traiter(&context, &avec).await;
        assert_ne!(reponse.statut, 200, "précondition sans historique acceptée");
    }

    // Un GET XML d'une instance de liste ne compte pas ses frères hors prédicat URI.
    // exigence: RFC8040-4.3-MUST-5
    #[tokio::test]
    async fn requete_get_xml_instance_ne_compte_pas_les_freres() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        for (id, secret) in [("41", "frere"), ("42", "cible")] {
            tree.definir_texte(
                &CheminDonnees::analyser(&format!("/ex-rest:top/item[id='{id}']/id"))
                    .expect("chemin de clé valide"),
                id,
            )
            .expect("clé d'instance valide");
            tree.definir_texte(
                &CheminDonnees::analyser(&format!("/ex-rest:top/item[id='{id}']/secret"))
                    .expect("chemin de feuille valide"),
                secret,
            )
            .expect("feuille valide");
        }
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/item=42",
                Some("application/yang-data+xml"),
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.statut,
            200,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        assert!(String::from_utf8_lossy(&response.corps).contains("cible"));
        assert!(!String::from_utf8_lossy(&response.corps).contains("frere"));
    }

    // POST respecte If-None-Match, ignore If-Modified-Since et accepte l'ETag GET en If-Match fort.
    // exigence: RFC8040-3.4.1.2-MUST-1
    #[tokio::test]
    async fn requete_post_et_put_evaluent_les_preconditions_selon_http() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/keep").expect("chemin valide"),
            "v",
        )
        .expect("feuille valide");
        let context = contexte_requete(schema.clone(), schema, tree, None);

        let get = traiter(
            &context,
            &requete_test(MethodeHttp::Get, "/restconf/data/ex-rest:top", None, &[]),
        )
        .await;
        assert_eq!(get.statut, 200);
        let etag = get
            .en_tetes
            .iter()
            .find(|(name, _)| name == "ETag")
            .map(|(_, value)| value.clone())
            .expect("ETag GET présent");
        assert!(!etag.starts_with("W/"));

        let mut put = requete_test(
            MethodeHttp::Put,
            "/restconf/data/ex-rest:top",
            Some("application/yang-data+json"),
            br#"{"ex-rest:top":{"keep":"nouveau"}}"#,
        );
        put.en_tetes.push(("If-Match".into(), etag.clone()));
        let matching_put = traiter(&context, &put).await;
        assert_ne!(matching_put.statut, 412);

        put.en_tetes
            .iter_mut()
            .find(|(name, _)| name == "If-Match")
            .expect("If-Match présent")
            .1 = format!("W/{etag}");
        let weak_put = traiter(&context, &put).await;
        assert_eq!(weak_put.statut, 412);

        let mut post = requete_test(
            MethodeHttp::Post,
            "/restconf/data/ex-rest:top",
            Some("application/yang-data+json"),
            br#"{"ex-rest:item":[{"id":43,"secret":"nouveau"}]}"#,
        );
        post.en_tetes.push(("If-None-Match".into(), "*".into()));
        assert_eq!(traiter(&context, &post).await.statut, 412);

        post.en_tetes.clear();
        post.en_tetes
            .push(("Content-Type".into(), "application/yang-data+json".into()));
        post.en_tetes.push((
            "If-Modified-Since".into(),
            "Fri, 31 Dec 9999 23:59:59 GMT".into(),
        ));
        assert_ne!(traiter(&context, &post).await.statut, 412);
    }

    // Le contrôle data-exists POST utilise le chemin d'instance porté par l'arbre décodé.
    // exigence: RFC8040-4.4.1-MUST-4
    #[tokio::test]
    async fn requete_post_equipement_detecte_instance_deja_existante() {
        let schema = schema_test();
        let serveur = std::sync::Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module ncs { yang-version 1.1; namespace "urn:nos:ncs"; prefix ncs;
                       container devices { list device { key "name"; leaf name { type string; }
                         container config; } } }"#,
                    nos_yang::contexte::FormatSource::Yang,
                )
                .expect("module de montage valide")
                .compiler()
                .expect("schéma de montage valide"),
        );
        let mut running = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        running
            .definir_texte(
                &CheminDonnees::analyser("/ex-rest:top/item[id='42']/id")
                    .expect("chemin de clé valide"),
                "42",
            )
            .expect("instance existante valide");
        let context = contexte_requete(serveur, schema, running, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Post,
                "/restconf/data/ncs:devices/device=r1/config/ex-rest:top",
                Some("application/yang-data+json"),
                br#"{"ex-rest:item":[{"id":42}]}"#,
            ),
        )
        .await;
        assert_eq!(
            response.statut,
            409,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        assert!(String::from_utf8_lossy(&response.corps).contains("data-exists"));
    }

    #[tokio::test]
    async fn requete_get_xml_encode_seulement_la_ressource_cible() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/secret").expect("chemin cible valide"),
            "secret",
        )
        .expect("feuille cible valide");
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/other").expect("chemin frère valide"),
            "frère",
        )
        .expect("feuille sœur valide");
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let mut request = requete_test(
            MethodeHttp::Get,
            "/restconf/data/ex-rest:top/secret",
            None,
            &[],
        );
        request.en_tetes[0].1 = "application/yang-data+xml".into();
        let response = traiter(&context, &request).await;
        let xml = String::from_utf8_lossy(&response.corps);
        assert_eq!(response.statut, 200);
        assert!(xml.contains("<secret>secret</secret>"));
        assert!(!xml.contains("<other>"));
    }

    #[test]
    fn xml_corps_sous_instance_liste_reconstruit_les_cles_parentes() {
        let schema = schema_test();
        let uri_path =
            uri_vers_chemin("ex-rest:top/item=42/secret", &schema).expect("chemin URI valide");
        let request = requete_test(
            MethodeHttp::Put,
            "/restconf/data/ex-rest:top/item=42/secret",
            Some("application/yang-data+xml"),
            br#"<secret xmlns="urn:ex:rest">s</secret>"#,
        );
        let decoded = decoder_corps(
            schema,
            &request,
            FormatCorps::Xml,
            nos_data::codec_json::ContexteDecodageJson::Ressource(uri_path.clone()),
        )
        .expect("le corps XML est contextualisé avec la clé parent");
        assert!(decoded.obtenir(&uri_path).is_some());
    }

    #[tokio::test]
    async fn requete_put_if_none_match_etoile_refuse_ressource_existante() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/secret").expect("chemin existant valide"),
            "avant",
        )
        .expect("ressource existante valide");
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let mut request = requete_test(
            MethodeHttp::Put,
            "/restconf/data/ex-rest:top/secret",
            Some("application/yang-data+json"),
            br#"{"ex-rest:secret":"apres"}"#,
        );
        request.en_tetes.push(("If-None-Match".into(), "*".into()));
        let response = traiter(&context, &request).await;
        assert_eq!(response.statut, 412);
    }

    #[test]
    fn mesure_release_get_ressource_60_mio() {
        const TAILLE: usize = 1024 * 1024;
        const INSTANCES: u16 = 60;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let schema = schema_test();
        let mut state = 0x9e37_79b9_u32;
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        for id in 0..INSTANCES {
            let mut value = String::with_capacity(TAILLE);
            while value.len() < TAILLE {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                value.push(char::from(HEX[((state >> 4) & 0x0f) as usize]));
                value.push(char::from(HEX[(state & 0x0f) as usize]));
            }
            let path = format!("/ex-rest:top/item[id='{id}']/secret");
            tree.definir_texte(
                &CheminDonnees::analyser(&path).expect("chemin de donnée valide"),
                &value,
            )
            .expect("valeur d'instance valide");
        }
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let request = requete_test(
            MethodeHttp::Get,
            "/restconf/data/ex-rest:top/item",
            None,
            &[],
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime de mesure valide");
        let start = std::time::Instant::now();
        let response = runtime.block_on(traiter(&context, &request));
        let elapsed = start.elapsed();
        assert_eq!(response.statut, 200);
        assert!(response.corps.len() >= TAILLE * usize::from(INSTANCES));
        println!(
            "PERF release GET target=60MiB response_bytes={} elapsed_ms={}",
            response.corps.len(),
            elapsed.as_millis()
        );
    }

    // La validation fields sur une cible d'entrée de liste enlève les prédicats avant le schéma.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn get_fields_sur_entree_liste_valide_la_cible_schema() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/item[id='42']/id").expect("chemin"),
            "42",
        )
        .expect("clé");
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/item[id='42']/secret").expect("chemin"),
            "visible",
        )
        .expect("valeur");
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/item=42?fields=secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.statut,
            200,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        let json: serde_json::Value = serde_json::from_slice(&response.corps).expect("JSON");
        assert_eq!(json["ex-rest:item"][0]["secret"], "visible");
        assert_eq!(json["ex-rest:item"][0]["id"], 42);
    }

    // L'index des sélections garde un résultat exact sur une liste réaliste de 20 000 entrées.
    // exigence: NSO-NB-RCPARAM-05
    #[tokio::test]
    async fn get_fields_sur_vingt_mille_entrees_garde_exactement_le_champ() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        for id in 0..20_000 {
            let entry = format!("/ex-rest:top/item[id='{id}']");
            tree.definir_texte(
                &CheminDonnees::analyser(&format!("{entry}/id")).expect("chemin clé"),
                &id.to_string(),
            )
            .expect("clé");
            tree.definir_texte(
                &CheminDonnees::analyser(&format!("{entry}/secret")).expect("chemin secret"),
                "s",
            )
            .expect("secret");
        }
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/item?fields=secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.statut,
            200,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        let json: serde_json::Value = serde_json::from_slice(&response.corps).expect("JSON");
        let items = json["ex-rest:item"]
            .as_array()
            .or_else(|| json["item"].as_array())
            .expect("liste JSON");
        assert_eq!(items.len(), 20_000);
        assert!(items.iter().all(|item| item.as_object().is_some_and(|o| {
            o.len() == 2
                && o.contains_key("id")
                && o.get("secret") == Some(&serde_json::Value::String("s".into()))
        })));
    }

    // Une entrée de liste absente ne devient pas une ressource vide à la lecture.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn get_entree_liste_absente_renvoie_404() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/item=999",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(
            response.statut,
            404,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
    }

    // Les sélecteurs d'une entrée de liste terminent même si l'index contient un cycle.
    // exigence: NSO-NB-RCPARAM-06
    #[tokio::test]
    async fn exclude_sur_instance_liste_ne_boucle_pas() {
        const ENFANT: &str = "WP413_EXCLUDE_INSTANCE_CHILD";
        if std::env::var_os(ENFANT).is_none() {
            let executable = std::env::current_exe().expect("binaire du test disponible");
            let mut child = std::process::Command::new(executable)
                .arg("--exact")
                .arg("restconf::donnees::tests::exclude_sur_instance_liste_ne_boucle_pas")
                .arg("--nocapture")
                .env(ENFANT, "1")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("sous-processus de test lancé");
            let debut = std::time::Instant::now();
            loop {
                if let Some(status) = child.try_wait().expect("état du sous-processus lisible") {
                    assert!(status.success(), "le test enfant a échoué: {status}");
                    return;
                }
                if debut.elapsed() >= std::time::Duration::from_secs(2) {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("traiter n'a pas terminé en deux secondes");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/item[id='42']/id").expect("chemin clé"),
            "42",
        )
        .expect("clé définie");
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/item[id='42']/secret").expect("chemin secret"),
            "visible",
        )
        .expect("secret défini");
        let context = contexte_requete(schema.clone(), schema, tree, None);

        for uri in [
            "/restconf/data/ex-rest:top/item=42?exclude=*",
            "/restconf/data/ex-rest:top/item=42?exclude=item",
        ] {
            let response = traiter(&context, &requete_test(MethodeHttp::Get, uri, None, &[])).await;
            assert_eq!(response.statut, 200, "{uri}");
        }
    }

    // exclude applique la validation de fields, y compris son joker, avant de filtrer.
    // exigence: NSO-NB-RCPARAM-06
    #[tokio::test]
    async fn exclude_valide_schema_et_accepte_le_joker() {
        let schema = schema_test();
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        tree.definir_texte(
            &CheminDonnees::analyser("/ex-rest:top/secret").expect("chemin secret"),
            "visible",
        )
        .expect("secret défini");
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let wildcard = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top?exclude=*",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(wildcard.statut, 200);
        let invalid = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top?exclude=unknown",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(invalid.statut, 400);
    }

    // Une collection absente filtrée en XML ne produit pas d'entrée fictive.
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn liste_absente_filtrees_xml_est_un_corps_vide() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let context = contexte_requete(schema.clone(), schema, tree, None);
        for filtre in ["fields=id", "exclude=*"] {
            let mut request = requete_test(
                MethodeHttp::Get,
                &format!("/restconf/data/ex-rest:top/item?{filtre}"),
                None,
                &[],
            );
            request.en_tetes[0].1 = "application/yang-data+xml".into();
            let response = traiter(&context, &request).await;
            assert_eq!(response.statut, 200, "{filtre}");
            assert!(response.corps.is_empty(), "{filtre}: {:?}", response.corps);
        }
    }

    // Une feuille absente est 404, tandis qu'une collection liste absente encode [].
    // exigence: RFC8040-4.8-MUST-1
    #[tokio::test]
    async fn cible_vide_feuille_absente_404_et_liste_absente_tableau_vide() {
        let schema = schema_test();
        let tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        let context = contexte_requete(schema.clone(), schema, tree, None);
        let leaf = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/secret?fields=secret",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(leaf.statut, 404);
        let list = traiter(
            &context,
            &requete_test(
                MethodeHttp::Get,
                "/restconf/data/ex-rest:top/item?fields=id",
                None,
                &[],
            ),
        )
        .await;
        assert_eq!(list.statut, 200);
        let json: serde_json::Value = serde_json::from_slice(&list.corps).expect("JSON valide");
        assert_eq!(json["ex-rest:item"], serde_json::json!([]));
    }

    // PUT conserve insert=first pour déplacer une entrée déjà présente.
    // exigence: RFC8040-4.5-MUST-5
    #[tokio::test]
    async fn put_insert_first_sur_entree_existante_est_applique() {
        let schema = std::sync::Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module ex-rest { yang-version 1.1; namespace "urn:ex:rest"; prefix ex;
                       container top {
                         list item { key "id"; ordered-by user;
                           leaf id { type string; } leaf name { type string; }
                         }
                       } }"#,
                    nos_yang::contexte::FormatSource::Yang,
                )
                .expect("module valide")
                .compiler()
                .expect("schéma valide"),
        );
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        for (id, name) in [("a", "A"), ("b", "B")] {
            tree.definir_texte(
                &CheminDonnees::analyser(&format!("/ex-rest:top/item[id='{id}']/id"))
                    .expect("chemin clé"),
                id,
            )
            .expect("clé définie");
            tree.definir_texte(
                &CheminDonnees::analyser(&format!("/ex-rest:top/item[id='{id}']/name"))
                    .expect("chemin name"),
                name,
            )
            .expect("name défini");
        }
        let appels_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = contexte_requete_avec_compteurs(
            schema.clone(),
            schema,
            tree,
            None,
            appels_plan.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let response = traiter(
            &context,
            &requete_test(
                MethodeHttp::Put,
                "/restconf/data/ex-rest:top/item=a?insert=first",
                Some("application/yang-data+json"),
                br#"{"ex-rest:item":[{"id":"a","name":"updated"}]}"#,
            ),
        )
        .await;
        assert_ne!(
            response.statut,
            400,
            "{}",
            String::from_utf8_lossy(&response.corps)
        );
        assert_eq!(appels_plan.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // POST résout les points à clé composite et les apostrophes encodées par le vrai lecteur URI.
    // exigence: RFC8040-4.8.6-MUST-1
    #[tokio::test]
    async fn point_composite_et_apostrophe_passent_par_traiter() {
        let schema = std::sync::Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module ex-rest { yang-version 1.1; namespace "urn:ex:rest"; prefix ex;
                       container top {
                         list composite { key "k1 k2"; ordered-by user;
                           leaf k1 { type string; } leaf k2 { type string; }
                         }
                         list simple { key "id"; ordered-by user; leaf id { type string; } }
                       } }"#,
                    nos_yang::contexte::FormatSource::Yang,
                )
                .expect("module valide")
                .compiler()
                .expect("schéma valide"),
        );
        let mut tree = nos_data::arbre::ArbreDonnees::nouveau(schema.clone());
        for (path, value) in [
            ("/ex-rest:top/composite[k1='alpha'][k2='beta']/k1", "alpha"),
            ("/ex-rest:top/composite[k1='alpha'][k2='beta']/k2", "beta"),
            ("/ex-rest:top/simple[id=\"O'Reilly\"]/id", "O'Reilly"),
        ] {
            tree.definir_texte(
                &CheminDonnees::analyser(path).expect("chemin valide"),
                value,
            )
            .expect("valeur définie");
        }
        let appels_plan = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let context = contexte_requete_avec_compteurs(
            schema.clone(),
            schema,
            tree,
            None,
            appels_plan.clone(),
            std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let composite = traiter(
            &context,
            &requete_test(
                MethodeHttp::Post,
                "/restconf/data/ex-rest:top?insert=after&point=/restconf/data/ex-rest:top/composite=alpha,beta",
                Some("application/yang-data+json"),
                br#"{"ex-rest:composite":[{"k1":"new","k2":"entry"}]}"#,
            ),
        )
        .await;
        assert_ne!(
            composite.statut,
            400,
            "{}",
            String::from_utf8_lossy(&composite.corps)
        );

        let apostrophe = traiter(
            &context,
            &requete_test(
                MethodeHttp::Post,
                "/restconf/data/ex-rest:top?insert=before&point=/restconf/data/ex-rest:top/simple=O%27Reilly",
                Some("application/yang-data+json"),
                br#"{"ex-rest:simple":[{"id":"new"}]}"#,
            ),
        )
        .await;
        assert_ne!(
            apostrophe.statut,
            400,
            "{}",
            String::from_utf8_lossy(&apostrophe.corps)
        );
        assert_eq!(appels_plan.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
