//! Client gNMI (contrat de WP501, réalisation WP510).
//!
//! gNMI (spécification OpenConfig) est le protocole de gestion d'Arista EOS en J5. Ce module donne
//! un client qui parle **gRPC sur TLS** (`tonic`) et rend uniquement des types du projet : les types
//! générés par `tonic` et `prost` restent **privés** à la crate (`BRIEF-TECH-6`).
//!
//! # Ce que le client fait en J5
//!
//! | RPC | Méthode | Exigences |
//! |---|---|---|
//! | `Capabilities` | [`ClientGnmi::connecter`] (au démarrage), [`ClientGnmi::capacites`] | `gNMI-spec-3.2-MUST-1` |
//! | `Get` | [`ClientGnmi::lire`], [`ClientGnmi::lire_notifications`] | `gNMI-spec-3.3-MUST-1`, `gNMI-spec-2.4.1-MUST-1` |
//! | `Set` | [`ClientGnmi::appliquer`] | `gNMI-spec-3.4-MUST-1`, `BRIEF-SIG-1` |
//! | `Subscribe` | **absent** (J7, WP713) | types réservés : [`OperationGnmi`] et [`MessageGnmi`] sont `non_exhaustive` |
//!
//! # Sécurité (`BRIEF-SEC-1`, `gNMI-spec-3.1-MUST-1`)
//!
//! - **TLS obligatoire**, version 1.2 au minimum. Il n'existe **aucune** option qui désactive TLS ou
//!   la vérification du certificat : [`VerificationTls`] n'a que deux familles (autorité, empreinte
//!   SHA-256). Le « mode de test explicite » du paquet est TLS avec un certificat de test (`rcgen`),
//!   pas un canal en clair.
//! - Le certificat du serveur est vérifié **avant** toute authentification ; refus : toujours
//!   [`ErreurConnexion::CertificatInvalide`], jamais de repli en clair.
//! - Identifiants : nom d'utilisateur et mot de passe dans les **métadonnées gRPC** de chaque appel
//!   (`gNMI-spec-3.1-MUST-3`), seulement sur le canal TLS établi. Le mot de passe est un
//!   [`Secret`] ; il n'apparaît dans aucun `Debug`, `Display`, message d'erreur ni événement
//!   `tracing` (les tests de WP510T capturent les traces).
//! - Les métadonnées d'authentification sont marquées **sensibles** (`MetadataValue::set_sensitive`) :
//!   `tonic` et `hyper` ne les affichent pas dans leurs traces. Aucun intercepteur du client ne les
//!   journalise ; l'observateur ne les reçoit jamais.
//! - Mode `Empreinte` : l'empreinte du certificat feuille est comparée **d'abord** ; la vérification
//!   des **signatures** de la poignée de main est déléguée au fournisseur cryptographique de `rustls`
//!   (`aws-lc-rs`) ; les **dates** de validité sont vérifiées (`x509-parser`). **Pas de CRL ni d'OCSP en
//!   J5** : un certificat révoqué mais valide en date et de la bonne empreinte est accepté ; le dire
//!   dans la documentation utilisateur.
//! - Certificat client (TLS mutuel) : **facultatif**, choix à valider par l'humain.
//! - Limites **avant allocation** : `tonic` refuse toute réponse supérieure au plus petit de
//!   [`LimitesGnmi::message_recu_max`] et 4 Mio (`max_decoding_message_size`) ; la taille envoyée est
//!   donnée à `max_encoding_message_size` ; la **compression
//!   gRPC est désactivée** (aucun encodage annoncé : pas de bombe de décompression). Après le
//!   décodage : éléments par chemin, longueur des noms et des clés, nombre de chemins, de
//!   notifications et de nœuds JSON sont bornés par [`LimitesGnmi`]. Un message refusé ne modifie
//!   rien. Aucune entrée ne fait paniquer le décodeur (`BRIEF-TEST-7`, fuzzing de WP517).
//! - Tout texte rendu par un équipement dans une erreur passe par
//!   [`crate::erreurs::borner_message`] (nettoyé et borné à 512 caractères).
//!
//! # Erreurs (spécification 2.5)
//!
//! - Toute erreur des méthodes de [`ClientGnmi`] est enveloppée dans [`ErreurConnexion::Operation`]
//!   (`operation` : `connexion`, `capabilities`, `get`, `set`) ; tester avec
//!   [`ErreurConnexion::cause`].
//! - Statut gRPC d'erreur de l'équipement : [`ErreurConnexion::GnmiStatut`], code conservé tel quel
//!   (`UNAUTHENTICATED` 16, `NOT_FOUND` 5 pour un chemin absent, `INVALID_ARGUMENT` 3...).
//! - Délai dépassé côté client : [`ErreurConnexion::DelaiDepasse`] (`operation` : `capabilities`,
//!   `get`, `set`), jamais un gel du processus.
//! - Réponse illisible ou hors limites : [`ErreurConnexion::ReponseGnmiInvalide`]. Elle ne modifie
//!   rien.
//! - **Aucun nouvel essai automatique**, nulle part. Après une coupure ou un délai pendant un `Set`,
//!   le résultat est **incertain** : l'erreur le dit dans `details`, [`ClientGnmi::est_utilisable`]
//!   devient `false`, et l'appelant (M4) relit l'équipement avant toute autre écriture.
//!
//! # Chemins, préfixes, origine (`gNMI-spec-2.2.2-MUST-1`, `2.4.1-MUST-1`, `2.7`)
//!
//! Un chemin est une liste d'éléments, pas un texte ([`CheminGnmi`]). Le client écrit toujours des
//! chemins **absolus**, avec l'`origin` dans **chaque** chemin et **sans** préfixe, sauf `target`
//! (seul champ du préfixe, jamais dans un chemin ordinaire : `2.2.2.1-MUST-1`). Il sait **lire** un
//! préfixe reçu : [`NotificationGnmi::chemins_absolus`] le concatène devant chaque chemin.
//!
//! # Valeurs et encodages (`gNMI-spec-2.3.1-MUST-2`, `-MUST-4`)
//!
//! La spécification n'impose que `JSON` (`2.3.1-MUST-4`) ; **écart voulu** : le client **exige
//! `JSON_IETF`** (RFC 7951), seul encodage écrit et lu en J5, et le vérifie dans `Capabilities` à la
//! connexion : absent, la connexion échoue avec [`ErreurConnexion::FonctionNonSupportee`]. `Json` et
//! `JsonIetf` sont **deux encodages distincts** : le client ne bascule jamais de l'un à l'autre, ne
//! les mélange pas (`2.3.1-MUST-3`) et refuse une valeur `Json` reçue (`ReponseGnmiInvalide`). Choix à
//! valider par l'humain. Une réponse peut porter des valeurs
//! scalaires typées ([`ScalaireGnmi`]) : le client les convertit en JSON RFC 7951 avant de les passer
//! au codec de M2 (`int64`, `uint64`, `decimal64` en chaîne).
//!
//! # Projection d'un plan en `Set` (`BRIEF-SIG-1`)
//!
//! Voir [`PlanSet::depuis_edition`] : **un seul** `SetRequest` par plan et par équipement, dans
//! l'ordre `delete`, `replace`, `update` ; un plan vide n'envoie **rien**.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::gnmi::{
//!     ClientGnmi, OrigineGnmi, ParametresGnmi, PlanSet, OptionsProjection, TypeDonneesGnmi,
//!     VerificationTls, CheminGnmi, ElementCheminGnmi,
//! };
//! use nos_connect::netconf_transport::Secret;
//! # async fn exemple(
//! #     contexte: Arc<nos_yang::contexte::ContexteYang>,
//! #     edition: nos_data::fusion::Edition,
//! # ) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let params = ParametresGnmi::nouveau(
//!     "eos1", "198.51.100.8", "eos1.exemple.test",
//!     VerificationTls::Empreinte("ab".repeat(32)),
//!     "admin", Secret::depuis_env("NOS_MDP_EOS1")?,
//! );
//! let mut client = ClientGnmi::connecter(params).await?.avec_schema(contexte);
//! let racine = CheminGnmi::racine(OrigineGnmi::Openconfig)
//!     .joindre(ElementCheminGnmi::nouveau("interfaces"));
//! let arbre = client.lire(&[racine], TypeDonneesGnmi::Config).await?;
//! let plan = PlanSet::depuis_edition(&edition, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))?;
//! if !plan.est_vide() {
//!     client.appliquer(&plan).await?;
//! }
//! # let _ = arbre;
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::fusion::{Edition, GenreOperation, NoeudEdition};
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;
use crate::netconf_transport::{DelaisTransport, Secret};
use crate::profil::correspond_motif;

/// Port gNMI par défaut (IANA, 9339). Arista EOS écoute sur 6030 : le profil le dit.
///
/// ```
/// assert_eq!(nos_connect::gnmi::PORT_GNMI_DEFAUT, 9339);
/// ```
pub const PORT_GNMI_DEFAUT: u16 = 9339;

// ---------------------------------------------------------------------------------------------
// Chemins
// ---------------------------------------------------------------------------------------------

/// Origine (`origin`) d'un chemin gNMI : dit dans quel ensemble de modèles le chemin se lit
/// (spécification 2.7). Texte vide = modèles natifs de l'équipement.
///
/// Règles d'écriture des noms de nœud, selon l'origine : `Openconfig` et `Native` : **nom local**
/// sans préfixe de module (`interfaces`, `interface`) ; `Rfc7951` : nom qualifié par le **nom du
/// module** au premier pas et à chaque changement de module (`ex-reseau:reseau`), comme en RFC 7951.
///
/// ```
/// use nos_connect::gnmi::OrigineGnmi;
/// assert_eq!(OrigineGnmi::Openconfig.comme_texte(), "openconfig");
/// assert_eq!(OrigineGnmi::depuis_texte(""), OrigineGnmi::Native);
/// assert_eq!(OrigineGnmi::depuis_texte("eos_native"), OrigineGnmi::Autre("eos_native".to_owned()));
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OrigineGnmi {
    /// Champ `origin` absent ou vide : modèles natifs (valeur par défaut de la cible).
    #[default]
    Native,
    /// `openconfig`.
    Openconfig,
    /// `rfc7951` : arbre YANG de l'équipement, noms qualifiés par le module.
    Rfc7951,
    /// Toute autre origine annoncée par un constructeur (`eos_native`...). Invariant : texte non
    /// vide et différent de `openconfig` et `rfc7951` ([`OrigineGnmi::depuis_texte`] le garantit).
    Autre(String),
}

impl OrigineGnmi {
    /// Texte du champ `origin` : `""`, `openconfig`, `rfc7951` ou le texte de `Autre`.
    ///
    /// ```
    /// use nos_connect::gnmi::OrigineGnmi;
    /// assert_eq!(OrigineGnmi::Native.comme_texte(), "");
    /// ```
    pub fn comme_texte(&self) -> &str {
        match self {
            OrigineGnmi::Native => "",
            OrigineGnmi::Openconfig => "openconfig",
            OrigineGnmi::Rfc7951 => "rfc7951",
            OrigineGnmi::Autre(texte) => texte,
        }
    }

    /// Lit le texte du champ `origin` (sensible à la casse, comme la spécification).
    ///
    /// ```
    /// use nos_connect::gnmi::OrigineGnmi;
    /// assert_eq!(OrigineGnmi::depuis_texte("rfc7951"), OrigineGnmi::Rfc7951);
    /// ```
    pub fn depuis_texte(texte: &str) -> OrigineGnmi {
        match texte {
            "" => OrigineGnmi::Native,
            "openconfig" => OrigineGnmi::Openconfig,
            "rfc7951" => OrigineGnmi::Rfc7951,
            autre => OrigineGnmi::Autre(autre.to_owned()),
        }
    }
}

/// Un élément de chemin gNMI (`PathElem`) : nom et clés de liste (`gNMI-spec-2.2.2-MUST-1`).
///
/// Les clés sont dans une table nom vers valeur **en forme canonique de M2** (texte), triée par nom
/// (`BTreeMap`) : l'ordre des clés n'a pas de sens sur le fil. Les jokers `*` (nom ou valeur) et
/// `...` (nom) sont permis dans un chemin de **lecture** ; jamais dans un chemin d'écriture.
///
/// ```
/// use nos_connect::gnmi::ElementCheminGnmi;
/// let e = ElementCheminGnmi::nouveau("interface").avec_cle("name", "Ethernet1");
/// assert_eq!(e.cles.get("name").map(String::as_str), Some("Ethernet1"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ElementCheminGnmi {
    /// Nom du nœud (non vide).
    pub nom: String,
    /// Clés de l'entrée de liste ; vide pour un conteneur ou une feuille.
    pub cles: BTreeMap<String, String>,
}

impl ElementCheminGnmi {
    /// Élément sans clé.
    ///
    /// ```
    /// use nos_connect::gnmi::ElementCheminGnmi;
    /// assert!(ElementCheminGnmi::nouveau("config").cles.is_empty());
    /// ```
    pub fn nouveau(nom: &str) -> ElementCheminGnmi {
        ElementCheminGnmi {
            nom: nom.to_owned(),
            cles: BTreeMap::new(),
        }
    }

    /// Ajoute une clé (remplace une clé de même nom).
    ///
    /// ```
    /// use nos_connect::gnmi::ElementCheminGnmi;
    /// let e = ElementCheminGnmi::nouveau("vlan").avec_cle("vlan-id", "100");
    /// assert_eq!(e.cles.len(), 1);
    /// ```
    pub fn avec_cle(mut self, nom: &str, valeur: &str) -> ElementCheminGnmi {
        self.cles.insert(nom.to_owned(), valeur.to_owned());
        self
    }
}

/// Chemin gNMI : origine et liste d'éléments, **de la racine** au nœud (`gNMI-spec-2.2.2-MUST-1`,
/// `2.2.2-MUST-2` : toujours absolu). La liste vide est la racine.
///
/// `Display` donne la forme texte des conventions gNMI : `/interfaces/interface[name=Ethernet1]/config`
/// (`\` protège `\`, `]` et `/` dans une valeur), **précédée de l'origine** quand elle n'est pas
/// `Native` (`openconfig:/interfaces/...`) : deux chemins d'origines différentes ne s'affichent jamais
/// pareil, donc le plan affiché ne ment pas.
///
/// ```
/// use nos_connect::gnmi::{CheminGnmi, ElementCheminGnmi, OrigineGnmi};
/// let c = CheminGnmi::racine(OrigineGnmi::Openconfig)
///     .joindre(ElementCheminGnmi::nouveau("interfaces"))
///     .joindre(ElementCheminGnmi::nouveau("interface").avec_cle("name", "Ethernet1"));
/// assert_eq!(c.to_string(), "openconfig:/interfaces/interface[name=Ethernet1]");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminGnmi {
    /// Origine du chemin.
    pub origine: OrigineGnmi,
    /// Éléments, de la racine au nœud.
    pub elements: Vec<ElementCheminGnmi>,
}

impl CheminGnmi {
    /// La racine de cette origine.
    ///
    /// ```
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// assert_eq!(CheminGnmi::racine(OrigineGnmi::Native).to_string(), "/");
    /// ```
    pub fn racine(origine: OrigineGnmi) -> CheminGnmi {
        CheminGnmi {
            origine,
            elements: Vec::new(),
        }
    }

    /// Ajoute un élément à la fin.
    ///
    /// ```
    /// use nos_connect::gnmi::{CheminGnmi, ElementCheminGnmi, OrigineGnmi};
    /// let c = CheminGnmi::racine(OrigineGnmi::Native).joindre(ElementCheminGnmi::nouveau("a"));
    /// assert_eq!(c.elements.len(), 1);
    /// ```
    pub fn joindre(mut self, element: ElementCheminGnmi) -> CheminGnmi {
        self.elements.push(element);
        self
    }

    /// Vrai si un élément est un joker (`*` ou `...` en nom, `*` en valeur de clé).
    ///
    /// ```
    /// use nos_connect::gnmi::{CheminGnmi, ElementCheminGnmi, OrigineGnmi};
    /// let c = CheminGnmi::racine(OrigineGnmi::Native).joindre(ElementCheminGnmi::nouveau("*"));
    /// assert!(c.a_joker());
    /// ```
    pub fn a_joker(&self) -> bool {
        self.elements
            .iter()
            .any(|e| e.nom == "*" || e.nom == "..." || e.cles.values().any(|valeur| valeur == "*"))
    }

    /// Lit un chemin en texte (`[origine:]/a/b[k=v][k2=v2]/c`), avec l'origine donnée. Si le texte
    /// commence par `origine:` (forme de `Display`), cette origine doit être celle donnée, sinon refus.
    ///
    /// Règles : commence par `/` (après l'origine éventuelle) ; `/` seul est la racine ; pas de `//` ;
    /// nom non vide ; valeur de clé protégée par `\` ; clé en double : refus ; texte de plus de 4096
    /// octets, plus de 64 éléments, nom de plus de 256 octets ou valeur de clé de plus de 1 024 octets :
    /// refus (bornes de [`LimitesGnmi`]).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CheminGnmiInvalide`] (chemin tel que reçu, raison précise). Ne panique
    /// jamais.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let c = CheminGnmi::analyser("/interfaces/interface[name=Ethernet1]/config", OrigineGnmi::Openconfig)?;
    /// assert_eq!(c.elements.len(), 3);
    /// # Ok(()) }
    /// ```
    pub fn analyser(texte: &str, origine: OrigineGnmi) -> Result<CheminGnmi, ErreurConnexion> {
        let invalide = |raison: &str| ErreurConnexion::CheminGnmiInvalide {
            chemin: texte.to_owned(),
            raison: raison.to_owned(),
        };
        if texte.len() > 4096 {
            return Err(invalide("le chemin dépasse 4096 octets"));
        }
        let mut reste = texte;
        if let Some((prefixe, chemin)) = texte.split_once(":/") {
            if prefixe != origine.comme_texte() {
                return Err(invalide(
                    "l'origine du texte ne correspond pas à l'origine fournie",
                ));
            }
            reste = &texte[prefixe.len() + 1..];
            let _ = chemin;
        }
        if !reste.starts_with('/') {
            return Err(invalide("un chemin absolu doit commencer par /"));
        }
        if reste == "/" {
            return Ok(CheminGnmi::racine(origine));
        }
        let mut result = CheminGnmi::racine(origine);
        let mut segments = Vec::new();
        let mut start = 1usize;
        let mut escaped = false;
        for (i, b) in reste.bytes().enumerate().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                continue;
            }
            if b == b'/' {
                segments.push(&reste[start..i]);
                start = i + 1;
            }
        }
        segments.push(&reste[start..]);
        for segment in segments {
            if segment.is_empty() {
                return Err(invalide("segment vide"));
            }
            let name_end = segment.find('[').unwrap_or(segment.len());
            let nom = &segment[..name_end];
            if nom.is_empty() || nom.len() > 256 {
                return Err(invalide("nom vide ou trop long"));
            }
            let mut elem = ElementCheminGnmi::nouveau(nom);
            let mut pos = name_end;
            while pos < segment.len() {
                if segment.as_bytes().get(pos) != Some(&b'[') {
                    return Err(invalide("prédicat mal formé"));
                }
                let mut end = None;
                let mut esc = false;
                for (j, b) in segment.bytes().enumerate().skip(pos + 1) {
                    if esc {
                        esc = false;
                        continue;
                    }
                    if b == b'\\' {
                        esc = true;
                        continue;
                    }
                    if b == b']' {
                        end = Some(j);
                        break;
                    }
                }
                let end = end.ok_or_else(|| invalide("crochet fermant absent"))?;
                let pair = &segment[pos + 1..end];
                let mut eq = None;
                let mut esc = false;
                for (j, b) in pair.bytes().enumerate() {
                    if esc {
                        esc = false;
                        continue;
                    }
                    if b == b'\\' {
                        esc = true;
                        continue;
                    }
                    if b == b'=' {
                        eq = Some(j);
                        break;
                    }
                }
                let eq = eq.ok_or_else(|| invalide("clé sans valeur"))?;
                let (key, value) = (&pair[..eq], &pair[eq + 1..]);
                if key.is_empty()
                    || key.len() > 256
                    || value.len() > 1024
                    || elem.cles.len() >= 16
                    || elem.cles.contains_key(key)
                {
                    return Err(invalide("clé vide, dupliquée ou trop longue"));
                }
                let mut decoded = String::new();
                let mut chars = value.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some(escaped @ ('\\' | ']' | '/')) => decoded.push(escaped),
                            _ => return Err(invalide("échappement invalide")),
                        }
                    } else {
                        decoded.push(c);
                    }
                }
                elem.cles.insert(key.to_owned(), decoded);
                pos = end + 1;
            }
            result.elements.push(elem);
            if result.elements.len() > 64 {
                return Err(invalide("plus de 64 éléments"));
            }
        }
        Ok(result)
    }

    /// Convertit un chemin de M2 en chemin gNMI (`gNMI-spec-2.2.2-MUST-1`).
    ///
    /// Règles : un pas de M2 devient un élément ; les clés (`Predicat::Cles`) deviennent la table
    /// de clés ; une entrée de liste de feuilles (`Predicat::Valeur`) devient l'élément avec la clé
    /// spéciale de nom `.` (convention gNMI pour `[.=valeur]`). Nom du nœud : voir [`OrigineGnmi`]
    /// (local pour `Openconfig` et `Native`, qualifié par le module pour `Rfc7951`). La conversion
    /// aller-retour avec [`CheminGnmi::vers_chemin_donnees`] ne perd rien (`v01`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CheminGnmiInvalide`] si un pas n'a pas de module et que l'origine est
    /// `Rfc7951` (chemin M2 non normalisé).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// use nos_data::chemin::CheminDonnees;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let m2 = CheminDonnees::analyser("/ex-reseau:reseau/interface[nom='eth0']/mtu")?;
    /// let g = CheminGnmi::depuis_chemin_donnees(&m2, OrigineGnmi::Openconfig)?;
    /// assert_eq!(g.to_string(), "openconfig:/reseau/interface[nom=eth0]/mtu");
    /// # Ok(()) }
    /// ```
    pub fn depuis_chemin_donnees(
        chemin: &CheminDonnees,
        origine: OrigineGnmi,
    ) -> Result<CheminGnmi, ErreurConnexion> {
        let mut elements = Vec::new();
        let mut module_precedent: Option<&str> = None;
        for e in chemin.etapes() {
            let nom = match origine {
                OrigineGnmi::Rfc7951 => match &e.module {
                    Some(m) => {
                        let q = if module_precedent != Some(m.as_str()) {
                            format!("{m}:{}", e.nom)
                        } else {
                            e.nom.clone()
                        };
                        module_precedent = Some(m);
                        q
                    }
                    None => {
                        return Err(ErreurConnexion::CheminGnmiInvalide {
                            chemin: chemin.to_string(),
                            raison: "module absent du chemin M2".into(),
                        });
                    }
                },
                _ => e.nom.clone(),
            };
            let mut item = ElementCheminGnmi::nouveau(&nom);
            match &e.predicat {
                Predicat::Aucun => {}
                Predicat::Cles(cles) => {
                    for (k, v) in cles {
                        item.cles.insert(k.clone(), v.clone());
                    }
                }
                Predicat::Valeur(v) => {
                    item.cles.insert(".".into(), v.clone());
                }
            }
            elements.push(item);
        }
        Ok(CheminGnmi { origine, elements })
    }

    /// Convertit un chemin gNMI en chemin de M2, **résolu** contre le schéma (le résultat est normalisé :
    /// chaque pas porte son module).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CheminGnmiInvalide`] si le chemin a un joker ou ne se résout pas dans le
    /// schéma (nœud inconnu, clé manquante) ; la raison reprend l'erreur de M2.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi};
    /// # fn exemple(ctx: &nos_yang::contexte::ContexteYang) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let g = CheminGnmi::analyser("/reseau/interface[nom=eth0]", OrigineGnmi::Openconfig)?;
    /// let m2 = g.vers_chemin_donnees(ctx)?;
    /// println!("{m2}");
    /// # Ok(()) }
    /// ```
    pub fn vers_chemin_donnees(
        &self,
        contexte: &ContexteYang,
    ) -> Result<CheminDonnees, ErreurConnexion> {
        if self.a_joker() {
            return Err(ErreurConnexion::CheminGnmiInvalide {
                chemin: self.to_string(),
                raison: "les jokers ne sont pas convertibles en chemin de données".into(),
            });
        }
        let mut etapes = Vec::new();
        for e in &self.elements {
            let (module, nom) = if self.origine == OrigineGnmi::Rfc7951 {
                e.nom
                    .split_once(':')
                    .map(|(m, n)| (Some(m.to_owned()), n.to_owned()))
                    .unwrap_or((None, e.nom.clone()))
            } else {
                (None, e.nom.clone())
            };
            let predicat = if let Some(v) = e.cles.get(".") {
                Predicat::Valeur(v.clone())
            } else if e.cles.is_empty() {
                Predicat::Aucun
            } else {
                Predicat::Cles(e.cles.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            };
            etapes.push(Etape {
                module,
                nom,
                predicat,
            });
        }
        let mut c = CheminDonnees::depuis_etapes(etapes);
        if self.origine != OrigineGnmi::Rfc7951
            && c.etapes().first().is_some_and(|e| e.module.is_none())
        {
            let mut trouve = None;
            for module in contexte.modules() {
                let mut candidate = c.etapes().to_vec();
                if let Some(root) = candidate.first_mut() {
                    root.module = Some(module.nom.clone());
                }
                let p = CheminDonnees::depuis_etapes(candidate);
                if let Ok((normalise, _)) = p.resoudre(contexte) {
                    trouve = Some(normalise);
                    break;
                }
                if let Ok(noeud) = contexte.noeud(&p.to_string())
                    && matches!(noeud.genre(), nos_yang::schema::GenreNoeud::Liste)
                {
                    trouve = Some(p);
                    break;
                }
            }
            if let Some(p) = trouve {
                c = p;
            } else {
                return Err(ErreurConnexion::CheminGnmiInvalide {
                    chemin: self.to_string(),
                    raison: "aucun module du schéma ne résout le chemin".into(),
                });
            }
        }
        match c.resoudre(contexte) {
            Ok((normalise, _)) => Ok(normalise),
            Err(_)
                if c.etapes()
                    .last()
                    .is_some_and(|e| e.predicat == Predicat::Aucun)
                    && contexte.noeud(&c.to_string()).is_ok_and(|n| {
                        matches!(n.genre(), nos_yang::schema::GenreNoeud::Liste)
                    }) =>
            {
                Ok(c)
            }
            Err(e) => Err(ErreurConnexion::CheminGnmiInvalide {
                chemin: self.to_string(),
                raison: e.to_string(),
            }),
        }
    }
}

fn ecrire_valeur_protegee(f: &mut fmt::Formatter<'_>, valeur: &str) -> fmt::Result {
    for caractere in valeur.chars() {
        if matches!(caractere, '\\' | ']' | '/') {
            write!(f, "\\")?;
        }
        write!(f, "{caractere}")?;
    }
    Ok(())
}

impl fmt::Display for CheminGnmi {
    /// Forme texte `[origine:]/a/b[k=v]` ; la racine s'écrit `/`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.origine != OrigineGnmi::Native {
            write!(f, "{}:", self.origine.comme_texte())?;
        }
        if self.elements.is_empty() {
            return write!(f, "/");
        }
        for element in &self.elements {
            write!(f, "/{}", element.nom)?;
            for (cle, valeur) in &element.cles {
                write!(f, "[{cle}=")?;
                ecrire_valeur_protegee(f, valeur)?;
                write!(f, "]")?;
            }
        }
        Ok(())
    }
}

/// Préfixe d'un message (`gNMI-spec-2.4.1-MUST-1`) : `target` éventuel et chemin commun.
///
/// Le client n'écrit de préfixe que pour `target` ; il comprend tout préfixe reçu.
///
/// ```
/// use nos_connect::gnmi::PrefixeGnmi;
/// assert!(PrefixeGnmi::default().cible.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrefixeGnmi {
    /// `target` : nom logique de l'équipement visé (`gNMI-spec-2.2.2.1-MUST-1`) ; seulement ici.
    pub cible: Option<String>,
    /// Chemin commun.
    pub chemin: CheminGnmi,
}

// ---------------------------------------------------------------------------------------------
// Valeurs
// ---------------------------------------------------------------------------------------------

/// Encodage d'une valeur (`Encoding` de gNMI, spécification 2.3).
///
/// ```
/// use nos_connect::gnmi::EncodageGnmi;
/// assert_eq!(EncodageGnmi::JsonIetf.nom(), "JSON_IETF");
/// assert_eq!(EncodageGnmi::depuis_numero(4), Some(EncodageGnmi::JsonIetf));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodageGnmi {
    /// `JSON` (0) : JSON valide, sans les règles de la RFC 7951 ; seul encodage imposé par la
    /// spécification (`gNMI-spec-2.3.1-MUST-4`). **Non pris en charge par le client en J5** (écart
    /// voulu : il exige `JSON_IETF`) ; reconnu seulement dans `Capabilities`.
    Json,
    /// `BYTES` (1) : reconnu dans `Capabilities`, pas utilisé par le client.
    Octets,
    /// `PROTO` (2) : reconnu, pas utilisé.
    Proto,
    /// `ASCII` (3) : reconnu, pas utilisé.
    Ascii,
    /// `JSON_IETF` (4) : JSON de la RFC 7951 (`gNMI-spec-2.3.1-MUST-2`).
    JsonIetf,
}

impl EncodageGnmi {
    /// Nom dans le protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::EncodageGnmi;
    /// assert_eq!(EncodageGnmi::Json.nom(), "JSON");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            EncodageGnmi::Json => "JSON",
            EncodageGnmi::Octets => "BYTES",
            EncodageGnmi::Proto => "PROTO",
            EncodageGnmi::Ascii => "ASCII",
            EncodageGnmi::JsonIetf => "JSON_IETF",
        }
    }

    /// Valeur numérique du protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::EncodageGnmi;
    /// assert_eq!(EncodageGnmi::JsonIetf.numero(), 4);
    /// ```
    pub fn numero(&self) -> i32 {
        match self {
            EncodageGnmi::Json => 0,
            EncodageGnmi::Octets => 1,
            EncodageGnmi::Proto => 2,
            EncodageGnmi::Ascii => 3,
            EncodageGnmi::JsonIetf => 4,
        }
    }

    /// Lit la valeur numérique ; `None` hors de 0 à 4 (une valeur inconnue annoncée par un
    /// équipement est ignorée dans [`CapacitesGnmi::encodages`]).
    ///
    /// ```
    /// use nos_connect::gnmi::EncodageGnmi;
    /// assert_eq!(EncodageGnmi::depuis_numero(9), None);
    /// ```
    pub fn depuis_numero(numero: i32) -> Option<EncodageGnmi> {
        match numero {
            0 => Some(EncodageGnmi::Json),
            1 => Some(EncodageGnmi::Octets),
            2 => Some(EncodageGnmi::Proto),
            3 => Some(EncodageGnmi::Ascii),
            4 => Some(EncodageGnmi::JsonIetf),
            _ => None,
        }
    }
}

/// Valeur scalaire typée (`TypedValue` non JSON, `gNMI-spec-2.2.3-MUST-2`).
///
/// ```
/// use nos_connect::gnmi::ScalaireGnmi;
/// assert_eq!(ScalaireGnmi::Entier(-1), ScalaireGnmi::Entier(-1));
/// ```
#[derive(Clone, PartialEq)]
pub enum ScalaireGnmi {
    /// `string_val`.
    Texte(String),
    /// `int_val`.
    Entier(i64),
    /// `uint_val`.
    EntierNonSigne(u64),
    /// `bool_val`.
    Booleen(bool),
    /// `float_val`. **`NaN` et les infinis sont refusés au décodage** (`ReponseGnmiInvalide`) : sans
    /// cela `PartialEq` ne serait pas réflexive et les propriétés d'aller-retour de WP510T seraient
    /// fausses (`NaN != NaN`). `-0.0` et `0.0` sont distingués par leurs bits dans la comparaison de
    /// WP510T.
    Flottant(f64),
    /// `bytes_val`.
    Octets(Vec<u8>),
}

impl fmt::Debug for ScalaireGnmi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Texte(_) => f.write_str("Texte([masqué])"),
            Self::Entier(value) => f.debug_tuple("Entier").field(value).finish(),
            Self::EntierNonSigne(value) => f.debug_tuple("EntierNonSigne").field(value).finish(),
            Self::Booleen(value) => f.debug_tuple("Booleen").field(value).finish(),
            Self::Flottant(value) => f.debug_tuple("Flottant").field(value).finish(),
            Self::Octets(value) => f.debug_tuple("Octets").field(&value.len()).finish(),
        }
    }
}

/// Valeur d'un nœud (`TypedValue`) : exactement une forme (`gNMI-spec-2.2.3-MUST-2`).
///
/// Le client écrit seulement `JsonIetf` et `Json`. À la lecture, il accepte aussi les scalaires et
/// `Tableau` (`leaflist_val`, éléments **scalaires** : `gNMI-spec-2.2.3-MUST-1`) ; `NonSupportee`
/// garde le nom de l'encodage reçu (`PROTO`, `ASCII`, `any_val`...) et la conversion vers M2 le
/// refuse par [`ErreurConnexion::ReponseGnmiInvalide`].
///
/// `Debug` ne montre **que la forme et la taille**, jamais le contenu (une configuration peut
/// contenir des secrets).
///
/// ```
/// use nos_connect::gnmi::ValeurGnmi;
/// let v = ValeurGnmi::JsonIetf(br#"{"mtu":1500}"#.to_vec());
/// assert_eq!(v.taille(), 12);
/// assert!(!format!("{v:?}").contains("1500"));
/// ```
#[derive(Clone, PartialEq)]
pub enum ValeurGnmi {
    /// `json_ietf_val` : JSON de la RFC 7951.
    JsonIetf(Vec<u8>),
    /// `json_val` : JSON valide.
    Json(Vec<u8>),
    /// Un scalaire typé.
    Scalaire(ScalaireGnmi),
    /// `leaflist_val` : tableau de scalaires.
    Tableau(Vec<ScalaireGnmi>),
    /// Forme que le client ne sait pas lire ; porte le nom de l'encodage.
    NonSupportee(String),
}

impl ValeurGnmi {
    /// Taille en octets du contenu (JSON : longueur du texte ; tableau : nombre d'éléments ;
    /// scalaire et non supportée : 0).
    ///
    /// ```
    /// use nos_connect::gnmi::ValeurGnmi;
    /// assert_eq!(ValeurGnmi::Json(b"1".to_vec()).taille(), 1);
    /// ```
    pub fn taille(&self) -> usize {
        match self {
            ValeurGnmi::JsonIetf(octets) | ValeurGnmi::Json(octets) => octets.len(),
            ValeurGnmi::Tableau(elements) => elements.len(),
            ValeurGnmi::Scalaire(_) | ValeurGnmi::NonSupportee(_) => 0,
        }
    }
}

impl fmt::Debug for ValeurGnmi {
    /// Forme et taille seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let forme = match self {
            ValeurGnmi::JsonIetf(_) => "JsonIetf",
            ValeurGnmi::Json(_) => "Json",
            ValeurGnmi::Scalaire(_) => "Scalaire",
            ValeurGnmi::Tableau(_) => "Tableau",
            ValeurGnmi::NonSupportee(_) => "NonSupportee",
        };
        write!(
            f,
            "ValeurGnmi::{forme}({} octets ou éléments)",
            self.taille()
        )
    }
}

/// Chemin et valeur : un `Update` gNMI.
///
/// ```
/// use nos_connect::gnmi::{CheminGnmi, MiseAJourGnmi, OrigineGnmi, ValeurGnmi};
/// let m = MiseAJourGnmi { chemin: CheminGnmi::racine(OrigineGnmi::Native), valeur: ValeurGnmi::Json(b"{}".to_vec()) };
/// assert_eq!(m.chemin.elements.len(), 0);
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MiseAJourGnmi {
    /// Chemin (relatif au préfixe de la notification, s'il y en a un).
    pub chemin: CheminGnmi,
    /// Valeur.
    pub valeur: ValeurGnmi,
}

/// Une `Notification` (`gNMI-spec-2.1`) : mises à jour et suppressions avec horodatage.
///
/// ```
/// use nos_connect::gnmi::NotificationGnmi;
/// let n = NotificationGnmi::default();
/// assert!(n.mises_a_jour.is_empty() && n.suppressions.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NotificationGnmi {
    /// Horodatage en nanosecondes depuis l'époque Unix (`int64`, `gNMI-spec-2.2.1-MUST-1` et `-2`).
    pub horodatage_ns: i64,
    /// Préfixe commun.
    pub prefixe: PrefixeGnmi,
    /// Valeurs, dans l'ordre reçu.
    pub mises_a_jour: Vec<MiseAJourGnmi>,
    /// Chemins supprimés.
    pub suppressions: Vec<CheminGnmi>,
}

impl NotificationGnmi {
    /// Mises à jour avec **chemin absolu** : le préfixe puis le chemin (`gNMI-spec-2.4.1-MUST-1`,
    /// test `v03`). Une origine donnée à la fois par le préfixe et par un chemin est refusée
    /// (`gNMI-spec-2.7-MUST-2`). Si un chemin complet est cité deux fois, **la dernière** mise à
    /// jour l'emporte et la première est retirée (`gNMI-spec-2.1-MUST-2`). Ordre de sortie : celui
    /// des dernières apparitions.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::ReponseGnmiInvalide`] (double origine).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::NotificationGnmi;
    /// # fn exemple(n: &NotificationGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// for m in n.chemins_absolus()? {
    ///     println!("{}", m.chemin);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn chemins_absolus(&self) -> Result<Vec<MiseAJourGnmi>, ErreurConnexion> {
        let mut sorties: Vec<MiseAJourGnmi> = Vec::new();
        for update in &self.mises_a_jour {
            if self.prefixe.chemin.origine != OrigineGnmi::Native
                && update.chemin.origine != OrigineGnmi::Native
            {
                return Err(ErreurConnexion::ReponseGnmiInvalide {
                    raison: "origine présente à la fois dans le préfixe et le chemin".into(),
                });
            }
            let mut chemin = self.prefixe.chemin.clone();
            chemin.elements.extend(update.chemin.elements.clone());
            if update.chemin.origine != OrigineGnmi::Native {
                chemin.origine = update.chemin.origine.clone();
            }
            if let Some(i) = sorties.iter().position(|u| u.chemin == chemin) {
                sorties.remove(i);
            }
            sorties.push(MiseAJourGnmi {
                chemin,
                valeur: update.valeur.clone(),
            });
        }
        Ok(sorties)
    }
}

// ---------------------------------------------------------------------------------------------
// Capacités
// ---------------------------------------------------------------------------------------------

/// Un modèle annoncé par `Capabilities` (`ModelData`).
///
/// ```
/// use nos_connect::gnmi::ModeleGnmi;
/// let m = ModeleGnmi { nom: "openconfig-interfaces".to_owned(), organisation: "OpenConfig working group".to_owned(), version: "2.3.0".to_owned() };
/// assert_eq!(m.nom, "openconfig-interfaces");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModeleGnmi {
    /// Nom du module YANG.
    pub nom: String,
    /// Organisation (peut être vide).
    pub organisation: String,
    /// Version ou révision (peut être vide).
    pub version: String,
}

/// Réponse de `Capabilities` (`gNMI-spec-3.2.2-MUST-1`), en types du projet.
///
/// ```
/// use nos_connect::gnmi::{CapacitesGnmi, EncodageGnmi};
/// let c = CapacitesGnmi { version_gnmi: "0.10.0".to_owned(), encodages: vec![EncodageGnmi::Json], modeles: Vec::new() };
/// assert!(c.prend_en_charge(EncodageGnmi::Json));
/// assert!(!c.prend_en_charge(EncodageGnmi::JsonIetf));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapacitesGnmi {
    /// `gNMI_version` (version sémantique, texte).
    pub version_gnmi: String,
    /// `supported_encodings` (valeurs inconnues ignorées), dans l'ordre reçu.
    pub encodages: Vec<EncodageGnmi>,
    /// `supported_models`, dans l'ordre reçu.
    pub modeles: Vec<ModeleGnmi>,
}

impl CapacitesGnmi {
    /// L'équipement annonce cet encodage.
    ///
    /// ```
    /// use nos_connect::gnmi::{CapacitesGnmi, EncodageGnmi};
    /// assert!(!CapacitesGnmi::default().prend_en_charge(EncodageGnmi::Json));
    /// ```
    pub fn prend_en_charge(&self, encodage: EncodageGnmi) -> bool {
        self.encodages.contains(&encodage)
    }

    /// Au moins un modèle annoncé a un nom qui correspond au motif (`*` = toute suite de
    /// caractères, voir `correspond_motif`).
    ///
    /// ```
    /// use nos_connect::gnmi::CapacitesGnmi;
    /// assert!(!CapacitesGnmi::default().a_modele("openconfig-*"));
    /// ```
    pub fn a_modele(&self, motif: &str) -> bool {
        self.modeles.iter().any(|m| correspond_motif(motif, &m.nom))
    }

    /// Exige un encodage.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::FonctionNonSupportee`] avec `fonction` = `encodage <NOM>` (test `p02`).
    ///
    /// ```
    /// use nos_connect::gnmi::{CapacitesGnmi, EncodageGnmi};
    /// let e = CapacitesGnmi::default().exiger_encodage("arista-eos", EncodageGnmi::JsonIetf);
    /// assert!(e.is_err());
    /// ```
    pub fn exiger_encodage(
        &self,
        profil: &str,
        encodage: EncodageGnmi,
    ) -> Result<(), ErreurConnexion> {
        if self.prend_en_charge(encodage) {
            Ok(())
        } else {
            Err(ErreurConnexion::FonctionNonSupportee {
                profil: profil.to_owned(),
                fonction: format!("encodage {}", encodage.nom()),
            })
        }
    }

    /// Exige que chaque motif corresponde à au moins un modèle annoncé (test `p02` de WP513T).
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::ModeleAbsent`] pour le **premier** motif sans correspondance, dans l'ordre
    /// donné.
    ///
    /// ```
    /// use nos_connect::gnmi::CapacitesGnmi;
    /// let e = CapacitesGnmi::default().exiger_modeles("arista-eos", &["openconfig-interfaces".to_owned()]);
    /// assert!(e.is_err());
    /// ```
    pub fn exiger_modeles(&self, profil: &str, motifs: &[String]) -> Result<(), ErreurConnexion> {
        match motifs.iter().find(|motif| !self.a_modele(motif)) {
            None => Ok(()),
            Some(motif) => Err(ErreurConnexion::ModeleAbsent {
                profil: profil.to_owned(),
                module: motif.clone(),
            }),
        }
    }
}

/// Ce que `Get` demande (`DataType` de gNMI, spécification 3.3.1).
///
/// ```
/// use nos_connect::gnmi::TypeDonneesGnmi;
/// assert_eq!(TypeDonneesGnmi::Config.numero(), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeDonneesGnmi {
    /// `ALL` (0) : configuration, état et opérationnel (`gNMI-spec-3.3.1-MUST-5`).
    Tout,
    /// `CONFIG` (1).
    Config,
    /// `STATE` (2).
    Etat,
    /// `OPERATIONAL` (3).
    Operationnel,
}

impl TypeDonneesGnmi {
    /// Valeur numérique du protocole.
    ///
    /// ```
    /// use nos_connect::gnmi::TypeDonneesGnmi;
    /// assert_eq!(TypeDonneesGnmi::Operationnel.numero(), 3);
    /// ```
    pub fn numero(&self) -> i32 {
        match self {
            TypeDonneesGnmi::Tout => 0,
            TypeDonneesGnmi::Config => 1,
            TypeDonneesGnmi::Etat => 2,
            TypeDonneesGnmi::Operationnel => 3,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Plan et Set
// ---------------------------------------------------------------------------------------------

/// Genre d'une opération de `Set`, dans l'ordre canonique d'application
/// (`gNMI-spec-3.4-MUST-1`).
///
/// ```
/// use nos_connect::gnmi::GenreOperationSet;
/// assert!(GenreOperationSet::Suppression < GenreOperationSet::Remplacement);
/// assert!(GenreOperationSet::Remplacement < GenreOperationSet::MiseAJour);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreOperationSet {
    /// `delete`.
    Suppression,
    /// `replace`.
    Remplacement,
    /// `update`.
    MiseAJour,
}

/// Réglages de la projection d'une édition de M4 en `Set`.
///
/// ```
/// use nos_connect::gnmi::{EncodageGnmi, OptionsProjection, OrigineGnmi};
/// let o = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
/// assert_eq!(o.encodage, EncodageGnmi::JsonIetf);
/// assert!(o.cible.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsProjection {
    /// Origine écrite dans chaque chemin (du profil : `openconfig` pour Arista).
    pub origine: OrigineGnmi,
    /// Encodage des valeurs : `JsonIetf` seulement en J5. Tout autre encodage est refusé par
    /// `depuis_edition` (`FonctionNonSupportee`).
    pub encodage: EncodageGnmi,
    /// `target` du préfixe, ou `None` (défaut).
    pub cible: Option<String>,
}

impl OptionsProjection {
    /// Options par défaut pour une origine : `JsonIetf`, sans `target`.
    ///
    /// ```
    /// use nos_connect::gnmi::{OptionsProjection, OrigineGnmi};
    /// assert_eq!(OptionsProjection::nouvelles(OrigineGnmi::Native).origine, OrigineGnmi::Native);
    /// ```
    pub fn nouvelles(origine: OrigineGnmi) -> OptionsProjection {
        OptionsProjection {
            origine,
            encodage: EncodageGnmi::JsonIetf,
            cible: None,
        }
    }
}

/// Ce que le client envoie dans **un** `SetRequest` : suppressions, remplacements, mises à jour.
///
/// L'ordre `delete` puis `replace` puis `update` est celui des **champs** (`gNMI-spec-3.4-MUST-1`) ;
/// dans chaque liste, l'ordre est celui de l'édition (`3.4-MUST-3` : il compte). Un `PlanSet` est
/// **exactement** ce qui part sur le fil : le décodage du `SetRequest` capturé
/// ([`decoder_message_gnmi`]) redonne un `PlanSet` égal (`BRIEF-SIG-1`, tests `s01`, `p04`).
///
/// ```
/// use nos_connect::gnmi::PlanSet;
/// let p = PlanSet::default();
/// assert!(p.est_vide());
/// assert_eq!(p.nombre_operations(), 0);
/// ```
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PlanSet {
    /// `target` du préfixe, ou `None`.
    pub cible: Option<String>,
    /// Chemins de `delete` (récursifs ; supprimer l'absent réussit : `gNMI-spec-3.4.6-MUST-3`).
    pub suppressions: Vec<CheminGnmi>,
    /// `replace`.
    pub remplacements: Vec<MiseAJourGnmi>,
    /// `update`.
    pub mises_a_jour: Vec<MiseAJourGnmi>,
}

impl PlanSet {
    /// Aucune opération : le client n'envoie **rien** (test `s02`).
    ///
    /// ```
    /// use nos_connect::gnmi::PlanSet;
    /// assert!(PlanSet::default().est_vide());
    /// ```
    pub fn est_vide(&self) -> bool {
        self.nombre_operations() == 0
    }

    /// Nombre total d'opérations.
    ///
    /// ```
    /// use nos_connect::gnmi::PlanSet;
    /// assert_eq!(PlanSet::default().nombre_operations(), 0);
    /// ```
    pub fn nombre_operations(&self) -> usize {
        self.suppressions
            .len()
            .saturating_add(self.remplacements.len())
            .saturating_add(self.mises_a_jour.len())
    }

    /// Projette l'édition de M4 (`Plan::edition_envoyee`) en un `PlanSet` (`BRIEF-SIG-1`).
    ///
    /// Fonction **pure** et déterministe : mêmes entrées, mêmes opérations, dans le même ordre. Règles
    /// complètes dans la proposition de contrat (section 2.4) ; l'essentiel :
    ///
    /// 1. Parcours en profondeur, dans l'ordre de l'édition. L'opération d'un nœud est la sienne, sinon
    ///    celle de l'ancêtre le plus proche, sinon `Fusion`.
    /// 2. `Effacement` et `Retrait` donnent un `delete` du chemin du nœud (les enfants sont ignorés).
    /// 3. `Remplacement` donne un `replace` du nœud avec tout son sous-arbre en valeur.
    /// 4. `Creation` et `Fusion` donnent un `update`. On descend tant que le nœud est sans valeur, sans
    ///    opération propre et n'a qu'**un** enfant **hors clés** : les feuilles clés d'une entrée de liste
    ///    sont déjà dans les prédicats du chemin, elles ne comptent pas comme enfants. Une entrée de
    ///    liste **créée** (`Creation`) n'est jamais descendue : elle est écrite entière, clés comprises,
    ///    pour qu'elle existe au complet. Un nœud qui porte une valeur (feuille) ou plusieurs enfants
    ///    est écrit **entier**.
    /// 5. Les valeurs sont encodées par le codec JSON de M2 (RFC 7951) ; une feuille s'écrit en valeur
    ///    nue (`gNMI-spec-2.3.1-MUST-1`).
    /// 6. Refus : une entrée `ordered-by user` avec position (`insertion`) n'a pas d'équivalent gNMI :
    ///    [`ErreurConnexion::FonctionNonSupportee`] (`fonction` : `insertion ordered-by user`).
    ///
    /// 7. **Chevauchement refusé** : un chemin qui est ancêtre ou descendant d'un autre chemin du plan,
    ///    qu'ils soient dans la même liste ou dans deux listes différentes (`delete /a` avec
    ///    `update /a/b`, `replace /a` avec `update /a/b`) : [`ErreurConnexion::OperationRefusee`].
    ///    Un chemin cité deux fois est refusé de la même façon. Le résultat serait indépendant de
    ///    l'ordre canonique seulement si les chemins sont disjoints.
    /// 8. **Origine** : toutes les opérations ont la même origine, sinon `OperationRefusee`. Si
    ///    `options.cible` est donnée, l'origine est écrite **dans le préfixe** (avec `target`) et dans
    ///    aucun chemin (`gNMI-spec-2.7-MUST-2`) ; en mémoire, les chemins du `PlanSet` gardent
    ///    leur `origine` (l'encodeur la remonte dans le préfixe, le décodeur la redescend : l'aller-retour
    ///    est égal). Sans cible, l'origine est dans chaque chemin et il n'y a pas de préfixe.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{OptionsProjection, OrigineGnmi, PlanSet};
    /// # fn exemple(edition: &nos_data::fusion::Edition) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let plan = PlanSet::depuis_edition(edition, &OptionsProjection::nouvelles(OrigineGnmi::Openconfig))?;
    /// println!("{} opération(s)", plan.nombre_operations());
    /// # Ok(()) }
    /// ```
    pub fn depuis_edition(
        edition: &Edition,
        options: &OptionsProjection,
    ) -> Result<PlanSet, ErreurConnexion> {
        if options.encodage != EncodageGnmi::JsonIetf {
            return Err(ErreurConnexion::FonctionNonSupportee {
                profil: String::new(),
                fonction: format!("encodage {}", options.encodage.nom()),
            });
        }
        fn verifier_operations(
            n: &NoeudEdition,
            parent: Option<GenreOperation>,
        ) -> Result<(), ErreurConnexion> {
            if parent == Some(GenreOperation::Remplacement)
                && n.operation
                    .is_some_and(|op| op != GenreOperation::Remplacement)
            {
                return Err(ErreurConnexion::OperationRefusee {
                    raison: "opération enfant contradictoire avec un remplacement parent".into(),
                });
            }
            let courant = n.operation.or(parent);
            for enfant in &n.enfants {
                verifier_operations(enfant, courant)?;
            }
            Ok(())
        }
        for n in &edition.racines {
            verifier_operations(n, None)?;
        }
        let mut arbre = ArbreDonnees::nouveau(edition.schema.clone());
        {
            let mut constructeur = arbre.constructeur();
            fn remplir(
                c: &mut nos_data::arbre::ConstructeurArbre<'_>,
                n: &NoeudEdition,
                schema: &ContexteYang,
            ) -> Result<(), ErreurConnexion> {
                let genre = n.chemin.resoudre(schema).ok().map(|(_, n)| n.genre());
                let presence = matches!(
                    genre,
                    Some(nos_yang::schema::GenreNoeud::Conteneur { presence: true })
                );
                let liste = matches!(
                    n.chemin.etapes().last().map(|e| &e.predicat),
                    Some(Predicat::Cles(_))
                );
                if n.valeur.is_some() || presence || liste {
                    c.inserer(
                        &n.chemin.to_string(),
                        n.valeur.as_ref().map(|v| v.canonique()).as_deref(),
                    )
                    .map_err(ErreurConnexion::Donnees)?;
                }
                for x in &n.enfants {
                    remplir(c, x, schema)?;
                }
                Ok(())
            }
            for n in &edition.racines {
                remplir(&mut constructeur, n, &edition.schema)?;
            }
        }
        let mut plan = PlanSet {
            cible: options.cible.clone(),
            ..Default::default()
        };
        fn visiter(
            n: &NoeudEdition,
            herite: GenreOperation,
            arbre: &ArbreDonnees,
            options: &OptionsProjection,
            plan: &mut PlanSet,
        ) -> Result<(), ErreurConnexion> {
            if n.insertion.is_some() {
                return Err(ErreurConnexion::FonctionNonSupportee {
                    profil: String::new(),
                    fonction: "insertion ordered-by user".into(),
                });
            }
            let op = n.operation.unwrap_or(herite);
            let creation_liste = op == GenreOperation::Creation
                && matches!(
                    n.chemin.etapes().last().map(|e| &e.predicat),
                    Some(Predicat::Cles(_))
                );
            if matches!(op, GenreOperation::Effacement | GenreOperation::Retrait) {
                plan.suppressions.push(CheminGnmi::depuis_chemin_donnees(
                    &n.chemin,
                    options.origine.clone(),
                )?);
                return Ok(());
            }
            let key_names = n
                .chemin
                .etapes()
                .last()
                .and_then(|e| match &e.predicat {
                    Predicat::Cles(keys) => {
                        Some(keys.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>())
                    }
                    _ => None,
                })
                .unwrap_or_default();
            let children: Vec<&NoeudEdition> = n
                .enfants
                .iter()
                .filter(|child| {
                    !child
                        .chemin
                        .etapes()
                        .last()
                        .is_some_and(|e| key_names.contains(&e.nom.as_str()))
                })
                .collect();
            let descend = op != GenreOperation::Remplacement
                && !creation_liste
                && n.valeur.is_none()
                && children.len() == 1
                && n.operation.is_none();
            if descend {
                return visiter(children[0], op, arbre, options, plan);
            }
            let chemin = CheminGnmi::depuis_chemin_donnees(&n.chemin, options.origine.clone())?;
            let valeur = encoder_valeur_gnmi(arbre, &n.chemin, options.encodage)?;
            let item = MiseAJourGnmi { chemin, valeur };
            if op == GenreOperation::Remplacement {
                plan.remplacements.push(item)
            } else {
                plan.mises_a_jour.push(item)
            }
            Ok(())
        }
        for n in &edition.racines {
            visiter(n, GenreOperation::Fusion, &arbre, options, &mut plan)?;
        }
        let all: Vec<&CheminGnmi> = plan
            .suppressions
            .iter()
            .chain(plan.remplacements.iter().map(|u| &u.chemin))
            .chain(plan.mises_a_jour.iter().map(|u| &u.chemin))
            .collect();
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                let a = &all[i].elements;
                let b = &all[j].elements;
                let common = a.iter().zip(b).take_while(|(x, y)| x == y).count();
                if common == a.len() || common == b.len() {
                    return Err(ErreurConnexion::OperationRefusee {
                        raison: "opérations gNMI sur des chemins qui se chevauchent".into(),
                    });
                }
            }
        }
        Ok(plan)
    }

    /// Texte du plan pour l'affichage : une ligne par opération, dans l'ordre d'envoi
    /// (`delete <chemin>`, `replace <chemin> <JSON>`, `update <chemin> <JSON>`).
    ///
    /// Les valeurs **sensibles** sont remplacées par `***` : feuille dont le type YANG est
    /// `crypt-hash` (RFC 7317) ou dont l'extension `nacm:default-deny-all` est posée (le schéma de
    /// `contexte` le dit ; sans `contexte`, seuls les motifs jouent), et tout nœud dont le chemin
    /// correspond à un motif de [`MasqueValeurs`] (motifs du profil, `particularites.motifs_sensibles`).
    /// Le texte reste malgré cela à traiter comme de la configuration : jamais dans un journal.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::MasqueValeurs;
    /// # fn exemple(plan: &nos_connect::gnmi::PlanSet) {
    /// println!("{}", plan.decrire(None, &MasqueValeurs::par_defaut()));
    /// # }
    /// ```
    pub fn decrire(&self, contexte: Option<&ContexteYang>, masque: &MasqueValeurs) -> String {
        let mut lignes = Vec::new();
        for c in &self.suppressions {
            lignes.push(format!("delete {}", c));
        }
        for (genre, items) in [
            ("replace", &self.remplacements),
            ("update", &self.mises_a_jour),
        ] {
            for item in items {
                let chemin = item.chemin.to_string();
                let chemin_masque = chemin
                    .strip_prefix("openconfig:")
                    .or_else(|| chemin.strip_prefix("rfc7951:"))
                    .unwrap_or(&chemin);
                let nom = item
                    .chemin
                    .elements
                    .last()
                    .map(|e| e.nom.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let schema_secret = contexte
                    .and_then(|ctx| item.chemin.vers_chemin_donnees(ctx).ok())
                    .and_then(|path| contexte.and_then(|ctx| ctx.noeud(&path.to_string()).ok()))
                    .is_some_and(|node| {
                        node.type_feuille()
                            .and_then(|t| t.nom_typedef())
                            .is_some_and(|name| name.ends_with("crypt-hash"))
                            || node.extension("nacm", "default-deny-all").is_some()
                    });
                let secret = schema_secret
                    || masque
                        .mots_cles
                        .iter()
                        .any(|m| !m.is_empty() && nom.contains(&m.to_ascii_lowercase()))
                    || masque
                        .motifs_chemins
                        .iter()
                        .any(|m| correspond_motif(m, chemin_masque));
                let valeur = if secret {
                    "***".to_owned()
                } else {
                    match &item.valeur {
                        ValeurGnmi::JsonIetf(v) | ValeurGnmi::Json(v) => {
                            String::from_utf8_lossy(v).into_owned()
                        }
                        _ => format!("{:?}", item.valeur),
                    }
                };
                lignes.push(format!("{genre} {chemin} {valeur}"));
            }
        }
        lignes.join("\n")
    }
}

/// Motifs qui désignent des valeurs sensibles, pour l'affichage d'un plan.
///
/// ```
/// use nos_connect::gnmi::MasqueValeurs;
/// let m = MasqueValeurs::par_defaut();
/// assert!(m.motifs_chemins.is_empty());
/// assert!(m.mots_cles.iter().any(|mot| mot == "password"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasqueValeurs {
    /// Motifs de chemin (`*` = toute suite de caractères, sur le texte `Display` sans l'origine) :
    /// la valeur du nœud est masquée. Vient du profil (`particularites.motifs_sensibles`).
    pub motifs_chemins: Vec<String>,
    /// Mots (insensibles à la casse) qui, dans un **nom de nœud**, rendent la valeur sensible.
    pub mots_cles: Vec<String>,
}

impl MasqueValeurs {
    /// Masque par défaut : aucun motif de chemin, mots `password`, `secret`, `key`, `community`,
    /// `token`.
    ///
    /// ```
    /// use nos_connect::gnmi::MasqueValeurs;
    /// assert_eq!(MasqueValeurs::par_defaut().mots_cles.len(), 5);
    /// ```
    pub fn par_defaut() -> MasqueValeurs {
        MasqueValeurs {
            motifs_chemins: Vec::new(),
            mots_cles: ["password", "secret", "key", "community", "token"]
                .iter()
                .map(|m| (*m).to_owned())
                .collect(),
        }
    }

    /// Ajoute des motifs de chemin (ceux du profil).
    ///
    /// ```
    /// use nos_connect::gnmi::MasqueValeurs;
    /// let m = MasqueValeurs::par_defaut().avec_motifs(&["/system/*/auth".to_owned()]);
    /// assert_eq!(m.motifs_chemins.len(), 1);
    /// ```
    pub fn avec_motifs(mut self, motifs: &[String]) -> MasqueValeurs {
        self.motifs_chemins.extend(motifs.iter().cloned());
        self
    }
}

/// Une opération réussie d'un `Set` (`UpdateResult`, `gNMI-spec-3.4.2-MUST-2`).
///
/// ```
/// use nos_connect::gnmi::{CheminGnmi, GenreOperationSet, OrigineGnmi, ResultatOperationSet};
/// let r = ResultatOperationSet { genre: GenreOperationSet::MiseAJour, chemin: CheminGnmi::racine(OrigineGnmi::Native) };
/// assert_eq!(r.genre, GenreOperationSet::MiseAJour);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatOperationSet {
    /// `op` : `DELETE`, `REPLACE` ou `UPDATE`.
    pub genre: GenreOperationSet,
    /// Chemin de l'opération, tel que rendu par l'équipement.
    pub chemin: CheminGnmi,
}

/// Résultat d'un `Set` **réussi** (toute erreur est une [`ErreurConnexion`]).
///
/// ```
/// use nos_connect::gnmi::SetResultat;
/// assert!(SetResultat::vide().operations.is_empty());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetResultat {
    /// Horodatage du `SetResponse`, en nanosecondes depuis l'époque Unix ; `0` pour un plan vide.
    pub horodatage_ns: i64,
    /// Un résultat par opération, dans l'ordre de la requête (`gNMI-spec-3.4-MUST-5`).
    pub operations: Vec<ResultatOperationSet>,
}

impl SetResultat {
    /// Résultat d'un plan vide : rien n'a été envoyé.
    ///
    /// ```
    /// use nos_connect::gnmi::SetResultat;
    /// assert_eq!(SetResultat::vide().horodatage_ns, 0);
    /// ```
    pub fn vide() -> SetResultat {
        SetResultat::default()
    }

    /// Effet du succès : `Inchange` pour un plan vide (rien n'est parti), `Modifie` sinon.
    ///
    /// ```
    /// use nos_connect::erreurs::EffetEcriture;
    /// use nos_connect::gnmi::SetResultat;
    /// assert_eq!(SetResultat::vide().effet(), EffetEcriture::Inchange);
    /// ```
    pub fn effet(&self) -> crate::erreurs::EffetEcriture {
        if self.operations.is_empty() {
            crate::erreurs::EffetEcriture::Inchange
        } else {
            crate::erreurs::EffetEcriture::Modifie
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Conversion M2 <-> gNMI
// ---------------------------------------------------------------------------------------------

/// Encode le nœud désigné de l'arbre de M2 en valeur gNMI (`gNMI-spec-2.3.1-MUST-2`, `RFC7951-6.8`,
/// `RFC7951-6.10`).
///
/// `JsonIetf` : RFC 7951 (`int64`, `uint64`, `decimal64` en chaîne ; `empty` en `[null]` ;
/// `identityref` qualifié par le **nom du module** ; union selon le type retenu). `Json` n'est **pas**
/// pris en charge en J5 : [`ErreurConnexion::FonctionNonSupportee`]. Une feuille s'écrit en valeur
/// nue, un conteneur ou une entrée de liste en objet, une liste en tableau.
///
/// # Erreurs
///
/// [`ErreurConnexion::Donnees`] (chemin absent de l'arbre) ; [`ErreurConnexion::FonctionNonSupportee`]
/// pour tout encodage autre que `JsonIetf`.
///
/// ```no_run
/// use nos_connect::gnmi::{encoder_valeur_gnmi, EncodageGnmi};
/// use nos_data::chemin::CheminDonnees;
/// # fn exemple(arbre: &nos_data::arbre::ArbreDonnees) -> Result<(), Box<dyn std::error::Error>> {
/// let chemin = CheminDonnees::analyser("/ex-reseau:reseau/description")?;
/// let valeur = encoder_valeur_gnmi(arbre, &chemin, EncodageGnmi::JsonIetf)?;
/// assert!(valeur.taille() > 0);
/// # Ok(()) }
/// ```
pub fn encoder_valeur_gnmi(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    encodage: EncodageGnmi,
) -> Result<ValeurGnmi, ErreurConnexion> {
    if encodage != EncodageGnmi::JsonIetf {
        return Err(ErreurConnexion::FonctionNonSupportee {
            profil: String::new(),
            fonction: format!("encodage {}", encodage.nom()),
        });
    }
    let json = nos_data::codec_json::encoder_json_cible(
        arbre,
        chemin,
        &nos_data::codec_json::OptionsEncodageJson {
            portee: nos_data::validation::Portee::Tout,
            ..Default::default()
        },
    )
    .map_err(ErreurConnexion::Donnees)?;
    let raw = json.as_bytes();
    let type_genre = chemin
        .resoudre(arbre.schema())
        .ok()
        .and_then(|(_, noeud)| noeud.type_feuille().map(|type_| type_.genre()));
    if raw.first() != Some(&b'{') || raw.get(1) != Some(&b'"') {
        return Err(invalide("sortie JSON M2 sans membre"));
    }
    let mut key_end = 2usize;
    let mut escaped = false;
    while key_end < raw.len() {
        let byte = raw[key_end];
        key_end += 1;
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            break;
        }
    }
    if raw.get(key_end) != Some(&b':') {
        return Err(invalide("sortie JSON M2 sans membre"));
    }
    let mut value_start = key_end + 1;
    while raw.get(value_start).is_some_and(u8::is_ascii_whitespace) {
        value_start += 1;
    }
    let mut value = raw[value_start..]
        .strip_suffix(b"}")
        .unwrap_or(&raw[value_start..]);
    if chemin
        .etapes()
        .last()
        .is_some_and(|e| matches!(e.predicat, Predicat::Cles(_)))
    {
        let trimmed = trim_ascii(value);
        if trimmed.first() == Some(&b'[') && trimmed.last() == Some(&b']') {
            let body = trim_ascii(&trimmed[1..trimmed.len() - 1]);
            if body.first() == Some(&b'{') {
                value = body;
            }
        }
    }
    let encoded = value.to_vec();
    let mut decimals = Vec::new();
    for (chemin_valeur, vue) in arbre.parcourir() {
        if !chemin_valeur.to_string().starts_with(&format!("{chemin}/")) {
            continue;
        }
        if let Some(nos_data::valeur::Valeur::Decimal64 { mantisse, chiffres }) = vue.valeur() {
            let precision = 10_i128.pow(u32::from(*chiffres));
            let valeur = i128::from(*mantisse);
            let signe = if valeur < 0 { "-" } else { "" };
            let magnitude = valeur.abs();
            let lexical = format!(
                "{signe}{}.{:0width$}",
                magnitude / precision,
                magnitude % precision,
                width = usize::from(*chiffres)
            );
            if let Some(valeur) = vue.valeur() {
                decimals.push((valeur.canonique(), lexical));
            }
        }
    }
    if let Some(nos_yang::schema::GenreType::Decimal64 { chiffres }) = type_genre
        && let ValeurJsonGnmi::Texte(decimal) =
            parser_json_complet(&encoded, LimitesGnmi::par_defaut())?
    {
        decimals.push((decimal.clone(), decimal_formate(&decimal, chiffres)));
    }
    let mut texte = String::from_utf8(encoded).map_err(|_| invalide("JSON produit non UTF-8"))?;
    for (source, cible) in decimals {
        texte = texte.replace(&format!("\"{source}\""), &format!("\"{cible}\""));
    }
    Ok(ValeurGnmi::JsonIetf(texte.into_bytes()))
}

fn decimal_formate(decimal: &str, chiffres: u8) -> String {
    let (signe, magnitude) = decimal
        .strip_prefix('-')
        .map_or(("", decimal), |m| ("-", m));
    let (entier, fraction) = magnitude.split_once('.').unwrap_or((magnitude, ""));
    let mut fraction = fraction.to_owned();
    fraction.truncate(chiffres as usize);
    fraction.extend(std::iter::repeat_n(
        '0',
        (chiffres as usize).saturating_sub(fraction.len()),
    ));
    format!("{signe}{entier}.{fraction}")
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Décode la valeur gNMI du nœud désigné en arbre de M2 (arbre **complet depuis la racine** : les
/// ancêtres et les clés sont tirés du chemin, comme `ContexteDecodageJson::Ressource`).
///
/// Une feuille en valeur nue est enveloppée sous le nom qualifié du nœud avant d'appeler le codec de M2.
/// Les scalaires typés sont d'abord convertis en JSON RFC 7951 ; une valeur `Json` est refusée. Le
/// décodage est **strict** (membre inconnu refusé) et borné par [`LimitesGnmi`] (taille, profondeur,
/// nombre de nœuds, avant d'allouer l'arbre). Rien n'est modifié si une
/// erreur est rendue.
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`] (JSON invalide, taille ou profondeur excessive, forme non
/// supportée, valeur incompatible avec le schéma : la raison reprend l'erreur de M2).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::gnmi::{decoder_valeur_gnmi, ValeurGnmi};
/// use nos_data::chemin::CheminDonnees;
/// # fn exemple(ctx: &Arc<nos_yang::contexte::ContexteYang>) -> Result<(), Box<dyn std::error::Error>> {
/// let chemin = CheminDonnees::analyser("/ex-reseau:reseau/description")?;
/// let arbre = decoder_valeur_gnmi(ctx, &chemin, &ValeurGnmi::JsonIetf(br#""coeur""#.to_vec()))?;
/// assert_eq!(arbre.taille(), 2);
/// # Ok(()) }
/// ```
pub fn decoder_valeur_gnmi(
    contexte: &Arc<ContexteYang>,
    chemin: &CheminDonnees,
    valeur: &ValeurGnmi,
) -> Result<ArbreDonnees, ErreurConnexion> {
    if let ValeurGnmi::Json(_) = valeur {
        return Err(invalide("JSON classique non accepté; JSON_IETF requis"));
    }
    let resolu = chemin
        .resoudre(contexte)
        .ok()
        .map(|(_, n)| n)
        .or_else(|| contexte.noeud(&chemin.to_string()).ok());
    let noeud_genre = resolu.as_ref().map(|n| n.genre());
    let type_genre = resolu.and_then(|n| n.type_feuille().map(|t| t.genre()));
    if let (ValeurGnmi::JsonIetf(raw), Some(nos_yang::schema::GenreNoeud::Liste)) =
        (valeur, noeud_genre)
        && chemin.etapes().len() == 1
        && chemin.etapes()[0].predicat == Predicat::Aucun
    {
        if raw.len() > LimitesGnmi::par_defaut().message_recu_max {
            return Err(invalide("valeur JSON trop grande"));
        }
        controler_limites_json(raw, LimitesGnmi::par_defaut())?;
        let etape = &chemin.etapes()[0];
        let valeur_json = parser_json_complet(raw, LimitesGnmi::par_defaut())?;
        if !matches!(
            valeur_json,
            ValeurJsonGnmi::Tableau(_) | ValeurJsonGnmi::Objet
        ) {
            return Err(invalide("une liste JSON doit être un tableau ou un objet"));
        }
        let module = etape
            .module
            .as_deref()
            .ok_or_else(|| invalide("module manquant au chemin de liste"))?;
        let wrapped = format!(
            "{{\"{module}:{}\":{}}}",
            etape.nom,
            std::str::from_utf8(raw).map_err(|_| invalide("JSON non UTF-8"))?
        );
        let options = nos_data::codec_json::OptionsDecodageJson {
            portee: nos_data::validation::Portee::Tout,
            profondeur_max: LimitesGnmi::par_defaut().profondeur_json_max,
            taille_max: LimitesGnmi::par_defaut().message_recu_max,
            ..Default::default()
        };
        return nos_data::codec_json::decoder_json(
            contexte,
            wrapped.as_bytes(),
            &nos_data::codec_json::ContexteDecodageJson::Donnees,
            &options,
        )
        .map_err(|e| invalide(&e.to_string()));
    }
    if let (ValeurGnmi::JsonIetf(raw), Some(nos_yang::schema::GenreNoeud::ListeFeuilles)) =
        (valeur, noeud_genre)
    {
        if raw.len() > LimitesGnmi::par_defaut().message_recu_max {
            return Err(invalide("valeur JSON trop grande"));
        }
        let scalars = parse_json_leaflist(raw, LimitesGnmi::par_defaut().noeuds_json_max)?;
        return decoder_valeur_gnmi(contexte, chemin, &ValeurGnmi::Tableau(scalars));
    }
    if let (ValeurGnmi::Tableau(values), Some(nos_yang::schema::GenreNoeud::ListeFeuilles)) =
        (valeur, noeud_genre)
    {
        if values.len() > LimitesGnmi::par_defaut().noeuds_json_max {
            return Err(invalide("trop de valeurs dans la leaf-list"));
        }
        let Some(_) = chemin.etapes().last() else {
            return Err(invalide("leaf-list sans chemin"));
        };
        let mut arbre = ArbreDonnees::nouveau(contexte.clone());
        for value in values {
            let text = match value {
                ScalaireGnmi::Texte(v) => v.clone(),
                ScalaireGnmi::Entier(v) => v.to_string(),
                ScalaireGnmi::EntierNonSigne(v) => v.to_string(),
                ScalaireGnmi::Booleen(v) => v.to_string(),
                ScalaireGnmi::Flottant(v) if v.is_finite() => v.to_string(),
                ScalaireGnmi::Flottant(_) => return Err(invalide("nombre flottant non fini")),
                ScalaireGnmi::Octets(v) => base64_encode(v),
            };
            let mut steps = chemin.etapes().to_vec();
            if let Some(last) = steps.last_mut() {
                last.predicat = Predicat::Valeur(text.clone());
            }
            let item = CheminDonnees::depuis_etapes(steps);
            arbre
                .definir_texte(&item, &text)
                .map_err(|e| invalide(&e.to_string()))?;
        }
        return Ok(arbre);
    }
    let mut raw = match valeur {
        ValeurGnmi::JsonIetf(v) => {
            if v.len() > LimitesGnmi::par_defaut().message_recu_max {
                return Err(invalide("valeur JSON trop grande"));
            }
            v.clone()
        }
        ValeurGnmi::Json(_) => return Err(invalide("JSON classique non accepté")),
        ValeurGnmi::Scalaire(ScalaireGnmi::Texte(v)) => {
            format!("\"{}\"", json_quote(v)).into_bytes()
        }
        ValeurGnmi::Scalaire(ScalaireGnmi::Entier(v)) => {
            if matches!(type_genre, Some(nos_yang::schema::GenreType::Int64)) {
                format!("\"{v}\"").into_bytes()
            } else {
                v.to_string().into_bytes()
            }
        }
        ValeurGnmi::Scalaire(ScalaireGnmi::EntierNonSigne(v)) => {
            if matches!(type_genre, Some(nos_yang::schema::GenreType::Uint64)) {
                format!("\"{v}\"").into_bytes()
            } else {
                v.to_string().into_bytes()
            }
        }
        ValeurGnmi::Scalaire(ScalaireGnmi::Booleen(v)) => v.to_string().into_bytes(),
        ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(v)) if v.is_finite() => {
            v.to_string().into_bytes()
        }
        ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(_)) => {
            return Err(invalide("nombre flottant non fini"));
        }
        ValeurGnmi::Scalaire(ScalaireGnmi::Octets(v)) => {
            format!("\"{}\"", base64_encode(v)).into_bytes()
        }
        ValeurGnmi::Tableau(values) => {
            let mut items = Vec::with_capacity(values.len());
            for v in values {
                items.push(match v {
                    ScalaireGnmi::Texte(s) => format!("\"{}\"", json_quote(s)),
                    ScalaireGnmi::Entier(n)
                        if matches!(type_genre, Some(nos_yang::schema::GenreType::Int64)) =>
                    {
                        format!("\"{n}\"")
                    }
                    ScalaireGnmi::Entier(n) => n.to_string(),
                    ScalaireGnmi::EntierNonSigne(n)
                        if matches!(type_genre, Some(nos_yang::schema::GenreType::Uint64)) =>
                    {
                        format!("\"{n}\"")
                    }
                    ScalaireGnmi::EntierNonSigne(n) => n.to_string(),
                    ScalaireGnmi::Booleen(b) => b.to_string(),
                    ScalaireGnmi::Flottant(n) if n.is_finite() => n.to_string(),
                    ScalaireGnmi::Flottant(_) => return Err(invalide("nombre flottant non fini")),
                    ScalaireGnmi::Octets(v) => format!("\"{}\"", base64_encode(v)),
                });
            }
            format!("[{}]", items.join(",")).into_bytes()
        }
        ValeurGnmi::NonSupportee(n) => {
            return Err(invalide(&format!("valeur {n} non prise en charge")));
        }
    };
    if matches!(noeud_genre, Some(nos_yang::schema::GenreNoeud::Liste))
        && chemin
            .etapes()
            .last()
            .is_some_and(|etape| matches!(etape.predicat, Predicat::Cles(_)))
        && matches!(
            parser_json_complet(&raw, LimitesGnmi::par_defaut())?,
            ValeurJsonGnmi::Objet
        )
    {
        let mut array = Vec::with_capacity(raw.len().saturating_add(2));
        array.push(b'[');
        array.extend_from_slice(&raw);
        array.push(b']');
        raw = array;
    }
    if raw.len() > LimitesGnmi::par_defaut().message_recu_max {
        return Err(invalide("valeur JSON trop grande"));
    }
    controler_limites_json(&raw, LimitesGnmi::par_defaut())?;
    let dernier = chemin
        .etapes()
        .last()
        .ok_or_else(|| invalide("valeur associée à la racine"))?;
    let module = dernier
        .module
        .as_deref()
        .ok_or_else(|| invalide("module manquant au chemin"))?;
    let _ = parser_json_complet(&raw, LimitesGnmi::par_defaut())?;
    let raw_json = std::str::from_utf8(&raw).map_err(|_| invalide("JSON non UTF-8"))?;
    let json = format!("{{\"{}:{}\":{}}}", module, dernier.nom, raw_json);
    let opts = nos_data::codec_json::OptionsDecodageJson {
        portee: nos_data::validation::Portee::Tout,
        profondeur_max: LimitesGnmi::par_defaut().profondeur_json_max,
        taille_max: LimitesGnmi::par_defaut().message_recu_max,
        ..Default::default()
    };
    nos_data::codec_json::decoder_json(
        contexte,
        json.as_bytes(),
        &nos_data::codec_json::ContexteDecodageJson::Ressource(chemin.clone()),
        &opts,
    )
    .map_err(|e| invalide(&e.to_string()))
}

/// Assemble les notifications d'un `Get` en **un** arbre de M2 (`gNMI-spec-3.3.2-MUST-1`).
///
/// Pour chaque notification : chemins absolus ([`NotificationGnmi::chemins_absolus`]), conversion
/// ([`CheminGnmi::vers_chemin_donnees`]), décodage ([`decoder_valeur_gnmi`]), fusion dans l'arbre
/// résultat. Une suppression dans une notification d'un `Get` est ignorée. Un nœud rendu deux fois :
/// **la dernière valeur l'emporte**. Tout-ou-rien : au premier échec, aucun arbre n'est rendu.
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`], [`ErreurConnexion::CheminGnmiInvalide`].
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::gnmi::{notifications_vers_arbre, NotificationGnmi};
/// # fn exemple(ctx: &Arc<nos_yang::contexte::ContexteYang>, n: Vec<NotificationGnmi>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let arbre = notifications_vers_arbre(ctx, &n)?;
/// println!("{} nœuds", arbre.taille());
/// # Ok(()) }
/// ```
pub fn notifications_vers_arbre(
    contexte: &Arc<ContexteYang>,
    notifications: &[NotificationGnmi],
) -> Result<ArbreDonnees, ErreurConnexion> {
    if notifications.len() > LimitesGnmi::par_defaut().notifications_max {
        return Err(invalide("trop de notifications"));
    }
    let mut valeurs = BTreeMap::new();
    for notification in notifications {
        for update in notification.chemins_absolus()? {
            let path = update.chemin.vers_chemin_donnees(contexte)?;
            valeurs.insert(path, update.valeur);
        }
    }
    let mut result = ArbreDonnees::nouveau(contexte.clone());
    for (path, value) in valeurs {
        if let ValeurGnmi::JsonIetf(raw) = &value
            && matches!(
                parser_json_complet(raw, LimitesGnmi::par_defaut())?,
                ValeurJsonGnmi::Objet | ValeurJsonGnmi::Tableau(_)
            )
        {
            let subtree = decoder_valeur_gnmi(contexte, &path, &ValeurGnmi::JsonIetf(raw.clone()))?;
            for (subpath, vue) in subtree.parcourir() {
                if let Some(valeur) = vue.valeur() {
                    result
                        .definir_texte(&subpath, &valeur.canonique())
                        .map_err(|e| invalide(&e.to_string()))?;
                }
            }
            continue;
        }
        let lexical = match value {
            ValeurGnmi::Scalaire(ScalaireGnmi::Texte(s)) => s,
            ValeurGnmi::Scalaire(ScalaireGnmi::Entier(n)) => n.to_string(),
            ValeurGnmi::Scalaire(ScalaireGnmi::EntierNonSigne(n)) => n.to_string(),
            ValeurGnmi::Scalaire(ScalaireGnmi::Booleen(b)) => b.to_string(),
            ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(n)) if n.is_finite() => n.to_string(),
            ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(_)) => {
                return Err(invalide("valeur flottante non finie"));
            }
            ValeurGnmi::Scalaire(ScalaireGnmi::Octets(_)) => {
                return Err(invalide("valeur binaire non prise en charge dans Get"));
            }
            ValeurGnmi::JsonIetf(raw) => {
                match parser_json_complet(&raw, LimitesGnmi::par_defaut())? {
                    ValeurJsonGnmi::Objet | ValeurJsonGnmi::Tableau(_) => {
                        return Err(invalide(
                            "valeur objet ou tableau inattendue dans un scalaire",
                        ));
                    }
                    ValeurJsonGnmi::Texte(s) => s,
                    ValeurJsonGnmi::Nombre(s) => s,
                    ValeurJsonGnmi::Booleen(b) => b.to_string(),
                    ValeurJsonGnmi::Null => "null".into(),
                }
            }
            ValeurGnmi::Json(_) => return Err(invalide("JSON classique non pris en charge")),
            ValeurGnmi::Tableau(_) => {
                return Err(invalide("tableau de scalaires non pris en charge dans Get"));
            }
            ValeurGnmi::NonSupportee(n) => {
                return Err(invalide(&format!("valeur {n} non prise en charge")));
            }
        };
        result
            .definir_texte(&path, &lexical)
            .map_err(|e| invalide(&e.to_string()))?;
    }
    Ok(result)
}

fn json_quote(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if c < ' ' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

#[derive(Debug, PartialEq)]
enum ValeurJsonGnmi {
    Null,
    Booleen(bool),
    Nombre(String),
    Texte(String),
    Tableau(Vec<ValeurJsonGnmi>),
    Objet,
}

struct ParseurJsonGnmi<'a> {
    octets: &'a [u8],
    position: usize,
    noeuds: usize,
    limites: LimitesGnmi,
}

impl<'a> ParseurJsonGnmi<'a> {
    fn nouveau(octets: &'a [u8], limites: LimitesGnmi) -> Result<Self, ErreurConnexion> {
        std::str::from_utf8(octets).map_err(|_| invalide("JSON non UTF-8"))?;
        Ok(Self {
            octets,
            position: 0,
            noeuds: 0,
            limites,
        })
    }
    fn espaces(&mut self) {
        while matches!(
            self.octets.get(self.position),
            Some(b' ' | b'\t' | b'\r' | b'\n')
        ) {
            self.position += 1;
        }
    }
    fn valeur(&mut self, profondeur: usize) -> Result<ValeurJsonGnmi, ErreurConnexion> {
        self.espaces();
        self.noeuds = self.noeuds.saturating_add(1);
        if profondeur > self.limites.profondeur_json_max
            || self.noeuds > self.limites.noeuds_json_max
        {
            return Err(invalide("limite de profondeur ou de nœuds JSON dépassée"));
        }
        match self.octets.get(self.position).copied() {
            Some(b'"') => self.chaine().map(ValeurJsonGnmi::Texte),
            Some(b'[') => {
                self.position += 1;
                let mut values = Vec::new();
                self.espaces();
                if self.octets.get(self.position) == Some(&b']') {
                    self.position += 1;
                    return Ok(ValeurJsonGnmi::Tableau(values));
                }
                loop {
                    values.push(self.valeur(profondeur + 1)?);
                    self.espaces();
                    match self.octets.get(self.position) {
                        Some(b',') => self.position += 1,
                        Some(b']') => {
                            self.position += 1;
                            break;
                        }
                        _ => return Err(invalide("tableau JSON invalide")),
                    }
                }
                Ok(ValeurJsonGnmi::Tableau(values))
            }
            Some(b'{') => {
                self.position += 1;
                self.espaces();
                if self.octets.get(self.position) == Some(&b'}') {
                    self.position += 1;
                    return Ok(ValeurJsonGnmi::Objet);
                }
                loop {
                    self.espaces();
                    if self.octets.get(self.position) != Some(&b'"') {
                        return Err(invalide("clé JSON invalide"));
                    }
                    self.chaine()?;
                    self.espaces();
                    if self.octets.get(self.position) != Some(&b':') {
                        return Err(invalide("membre JSON invalide"));
                    }
                    self.position += 1;
                    self.valeur(profondeur + 1)?;
                    self.espaces();
                    match self.octets.get(self.position) {
                        Some(b',') => self.position += 1,
                        Some(b'}') => {
                            self.position += 1;
                            break;
                        }
                        _ => return Err(invalide("objet JSON invalide")),
                    }
                }
                Ok(ValeurJsonGnmi::Objet)
            }
            Some(b't') if self.litteral(b"true") => Ok(ValeurJsonGnmi::Booleen(true)),
            Some(b'f') if self.litteral(b"false") => Ok(ValeurJsonGnmi::Booleen(false)),
            Some(b'n') if self.litteral(b"null") => Ok(ValeurJsonGnmi::Null),
            Some(b'-' | b'0'..=b'9') => self.nombre().map(ValeurJsonGnmi::Nombre),
            _ => Err(invalide("valeur JSON invalide")),
        }
    }
    fn litteral(&mut self, attendu: &[u8]) -> bool {
        if self
            .octets
            .get(self.position..self.position.saturating_add(attendu.len()))
            == Some(attendu)
        {
            self.position += attendu.len();
            true
        } else {
            false
        }
    }
    fn chaine(&mut self) -> Result<String, ErreurConnexion> {
        if self.octets.get(self.position) != Some(&b'"') {
            return Err(invalide("chaîne JSON invalide"));
        }
        self.position += 1;
        let mut out = String::new();
        while let Some(&b) = self.octets.get(self.position) {
            self.position += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = *self
                        .octets
                        .get(self.position)
                        .ok_or_else(|| invalide("échappement JSON incomplet"))?;
                    self.position += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex_quad()?;
                            let scalar = if (0xD800..=0xDBFF).contains(&first) {
                                if self.octets.get(self.position..self.position + 2) != Some(b"\\u")
                                {
                                    return Err(invalide("paire de substitution JSON incomplète"));
                                }
                                self.position += 2;
                                let second = self.hex_quad()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(invalide("paire de substitution JSON invalide"));
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else if (0xDC00..=0xDFFF).contains(&first) {
                                return Err(invalide("substitution JSON isolée"));
                            } else {
                                first
                            };
                            out.push(
                                char::from_u32(scalar)
                                    .ok_or_else(|| invalide("point Unicode invalide"))?,
                            );
                        }
                        _ => return Err(invalide("échappement JSON invalide")),
                    }
                }
                0..=0x1f => return Err(invalide("contrôle interdit dans une chaîne JSON")),
                0x20..=0x7f => out.push(char::from(b)),
                _ => {
                    let longueur = match b {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf4 => 4,
                        _ => return Err(invalide("JSON non UTF-8")),
                    };
                    let debut = self.position - 1;
                    let fin = debut
                        .checked_add(longueur)
                        .ok_or_else(|| invalide("JSON non UTF-8"))?;
                    let caractere = std::str::from_utf8(
                        self.octets
                            .get(debut..fin)
                            .ok_or_else(|| invalide("JSON non UTF-8"))?,
                    )
                    .map_err(|_| invalide("JSON non UTF-8"))?
                    .chars()
                    .next()
                    .ok_or_else(|| invalide("UTF-8 invalide"))?;
                    self.position = fin;
                    out.push(caractere);
                }
            }
        }
        Err(invalide("chaîne JSON non terminée"))
    }
    fn hex_quad(&mut self) -> Result<u32, ErreurConnexion> {
        let bytes = self
            .octets
            .get(self.position..self.position.saturating_add(4))
            .ok_or_else(|| invalide("échappement Unicode incomplet"))?;
        // `from_str_radix` accepterait un `+` en tête (`\u+041`) : exactement 4 chiffres hexadécimaux.
        if !bytes.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalide("échappement Unicode invalide"));
        }
        let text =
            std::str::from_utf8(bytes).map_err(|_| invalide("échappement Unicode invalide"))?;
        let value =
            u32::from_str_radix(text, 16).map_err(|_| invalide("échappement Unicode invalide"))?;
        self.position += 4;
        Ok(value)
    }
    fn nombre(&mut self) -> Result<String, ErreurConnexion> {
        let start = self.position;
        if self.octets.get(self.position) == Some(&b'-') {
            self.position += 1;
        }
        match self.octets.get(self.position) {
            Some(b'0') => self.position += 1,
            Some(b'1'..=b'9') => {
                self.position += 1;
                while self
                    .octets
                    .get(self.position)
                    .is_some_and(u8::is_ascii_digit)
                {
                    self.position += 1;
                }
            }
            _ => return Err(invalide("nombre JSON invalide")),
        }
        if self.octets.get(self.position) == Some(&b'.') {
            self.position += 1;
            let before = self.position;
            while self
                .octets
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if before == self.position {
                return Err(invalide("fraction JSON invalide"));
            }
        }
        if self
            .octets
            .get(self.position)
            .is_some_and(|b| matches!(b, b'e' | b'E'))
        {
            self.position += 1;
            if self
                .octets
                .get(self.position)
                .is_some_and(|b| matches!(b, b'+' | b'-'))
            {
                self.position += 1;
            }
            let before = self.position;
            while self
                .octets
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if before == self.position {
                return Err(invalide("exposant JSON invalide"));
            }
        }
        Ok(std::str::from_utf8(&self.octets[start..self.position])
            .map_err(|_| invalide("nombre JSON non ASCII"))?
            .to_owned())
    }
}

fn parser_json_complet(
    raw: &[u8],
    limites: LimitesGnmi,
) -> Result<ValeurJsonGnmi, ErreurConnexion> {
    if raw.len() > limites.message_recu_max {
        return Err(invalide("valeur JSON trop grande"));
    }
    let mut parser = ParseurJsonGnmi::nouveau(raw, limites)?;
    let valeur = parser.valeur(0)?;
    parser.espaces();
    if parser.position != raw.len() {
        return Err(invalide("données après la valeur JSON"));
    }
    Ok(valeur)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().saturating_add(2) / 3 * 4);
    for chunk in input.chunks(3) {
        let a = chunk.first().copied().unwrap_or(0);
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(TABLE[(a >> 2) as usize] as char);
        output.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            TABLE[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    output
}

fn parse_json_leaflist(raw: &[u8], max: usize) -> Result<Vec<ScalaireGnmi>, ErreurConnexion> {
    let mut limites = LimitesGnmi::par_defaut();
    limites.noeuds_json_max = max;
    let ValeurJsonGnmi::Tableau(values) = parser_json_complet(raw, limites)? else {
        return Err(invalide("JSON leaf-list doit être un tableau"));
    };
    values
        .into_iter()
        .map(|v| match v {
            ValeurJsonGnmi::Texte(s) => Ok(ScalaireGnmi::Texte(s)),
            ValeurJsonGnmi::Booleen(b) => Ok(ScalaireGnmi::Booleen(b)),
            ValeurJsonGnmi::Nombre(n) if !n.contains(['.', 'e', 'E']) => n
                .parse::<i64>()
                .map(ScalaireGnmi::Entier)
                .or_else(|_| n.parse::<u64>().map(ScalaireGnmi::EntierNonSigne))
                .map_err(|_| invalide("entier JSON leaf-list hors limites")),
            ValeurJsonGnmi::Nombre(n) => n
                .parse::<f64>()
                .ok()
                .filter(|n| n.is_finite())
                .map(ScalaireGnmi::Flottant)
                .ok_or_else(|| invalide("nombre JSON leaf-list invalide")),
            _ => Err(invalide("valeur non scalaire dans JSON leaf-list")),
        })
        .collect()
}

fn controler_limites_json(bytes: &[u8], limites: LimitesGnmi) -> Result<(), ErreurConnexion> {
    let mut i = 0usize;
    let mut profondeur = 0usize;
    let mut noeuds = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b' ' | b'\n' | b'\r' | b'\t' | b',' | b':' | b']' | b'}' => i += 1,
            b'{' | b'[' => {
                profondeur = profondeur.saturating_add(1);
                noeuds = noeuds.saturating_add(1);
                if profondeur > limites.profondeur_json_max || noeuds > limites.noeuds_json_max {
                    return Err(invalide("limite de profondeur ou de nœuds JSON dépassée"));
                }
                i += 1;
            }
            b'"' => {
                i += 1;
                let mut escape = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    i += 1;
                    if escape {
                        escape = false;
                    } else if c == b'\\' {
                        escape = true;
                    } else if c == b'"' {
                        break;
                    }
                }
                let mut j = i;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) != Some(&b':') {
                    noeuds = noeuds.saturating_add(1);
                    if noeuds > limites.noeuds_json_max {
                        return Err(invalide("limite de nœuds JSON dépassée"));
                    }
                }
            }
            _ => {
                noeuds = noeuds.saturating_add(1);
                if noeuds > limites.noeuds_json_max {
                    return Err(invalide("limite de nœuds JSON dépassée"));
                }
                while i < bytes.len()
                    && !matches!(bytes[i], b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}')
                {
                    i += 1;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Messages : seule porte d'accès au décodage protobuf
// ---------------------------------------------------------------------------------------------

pub(crate) mod protocole {
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct Any {
        #[prost(string, tag = "1")]
        pub type_url: String,
        #[prost(bytes = "vec", tag = "2")]
        pub value: Vec<u8>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct GoogleRpcStatus {
        #[prost(int32, tag = "1")]
        pub code: i32,
        #[prost(string, tag = "2")]
        pub message: String,
        #[prost(message, repeated, tag = "3")]
        pub details: Vec<Any>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct DetailsSetProto {
        #[prost(message, repeated, tag = "1")]
        pub operations: Vec<DetailOperationProto>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    pub struct DetailOperationProto {
        #[prost(int32, tag = "1")]
        pub operation: i32,
        #[prost(message, optional, tag = "2")]
        pub path: Option<Path>,
        #[prost(int32, tag = "3")]
        pub code: i32,
        #[prost(string, tag = "4")]
        pub message: String,
    }
    tonic::include_proto!("gnmi");
}

#[derive(Debug)]
struct VerificateurEmpreinte {
    attendue: [u8; 32],
    rejet: Arc<std::sync::atomic::AtomicBool>,
    algorithmes: rustls::crypto::WebPkiSupportedAlgorithms,
}
impl rustls::client::danger::ServerCertVerifier for VerificateurEmpreinte {
    fn verify_server_cert(
        &self,
        cert: &rustls_pki_types::CertificateDer<'_>,
        _: &[rustls_pki_types::CertificateDer<'_>],
        _: &rustls_pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(cert.as_ref());
        if digest.as_slice() != self.attendue {
            self.rejet.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        }
        let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        if !parsed.validity().is_valid() {
            self.rejet.store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        s: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, s, &self.algorithmes)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls_pki_types::CertificateDer<'_>,
        s: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, s, &self.algorithmes)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithmes.supported_schemes()
    }
}

async fn connecter_empreinte(
    params: &ParametresGnmi,
) -> Result<tonic::transport::Channel, ErreurConnexion> {
    let texte = match &params.verification {
        VerificationTls::Empreinte(v) => v,
        _ => return Err(invalide("mode empreinte attendu")),
    };
    let normalized: Vec<u8> = texte.bytes().filter(|b| *b != b':').collect();
    let (pairs, reste) = normalized.as_chunks::<2>();
    if !reste.is_empty() || pairs.len() != 32 {
        return Err(ErreurConnexion::CertificatInvalide {
            raison: "empreinte mal formée".into(),
        });
    }
    let mut expected = [0u8; 32];
    for (i, pair) in pairs.iter().enumerate() {
        let hex = std::str::from_utf8(pair).map_err(|_| ErreurConnexion::CertificatInvalide {
            raison: "empreinte mal formée".into(),
        })?;
        expected[i] =
            u8::from_str_radix(hex, 16).map_err(|_| ErreurConnexion::CertificatInvalide {
                raison: "empreinte mal formée".into(),
            })?;
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let verifier = Arc::new(VerificateurEmpreinte {
        attendue: expected,
        rejet: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        algorithmes: provider.signature_verification_algorithms,
    });
    let rejet = verifier.rejet.clone();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| ErreurConnexion::OperationRefusee {
            raison: e.to_string(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let mut config = config;
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    let hote = params.hote.clone();
    let nom = params.nom_tls.clone();
    let port = params.port;
    let connector = tower::service_fn(move |_uri: tonic::codegen::http::Uri| {
        let tls = tls.clone();
        let hote = hote.clone();
        let nom = nom.clone();
        async move {
            let socket = tokio::net::TcpStream::connect((hote.as_str(), port)).await?;
            // Sans TCP_NODELAY, l'algorithme de Nagle et l'ACK retardé ajoutent ~40 ms par échange
            // HTTP/2 (mesuré par WP527/WP530 : 174 ms au lieu de 2 ms pour un Set + Get).
            socket.set_nodelay(true)?;
            let server_name = rustls_pki_types::ServerName::try_from(nom).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
            })?;
            let flux = tls
                .connect(server_name, socket)
                .await
                .map_err(std::io::Error::other)?;
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(flux))
        }
    });
    let endpoint =
        tonic::transport::Endpoint::from_shared(format!("http://{}:{}", params.hote, params.port))
            .map_err(|e| ErreurConnexion::OperationRefusee {
                raison: e.to_string(),
            })?
            .connect_timeout(params.delais.connexion);
    match tokio::time::timeout(
        params.delais.connexion,
        endpoint.connect_with_connector(connector),
    )
    .await
    {
        Err(_) => Err(ErreurConnexion::DelaiDepasse {
            operation: "connexion".into(),
            duree: params.delais.connexion,
        }),
        Ok(Ok(channel)) => Ok(channel),
        Ok(Err(_)) if rejet.load(std::sync::atomic::Ordering::Relaxed) => {
            Err(ErreurConnexion::CertificatInvalide {
                raison: "empreinte SHA-256 ou validité du certificat refusée".into(),
            })
        }
        Ok(Err(e)) if cause_rustls_certificat_invalide(&e) => {
            Err(ErreurConnexion::CertificatInvalide {
                raison: "certificat TLS refusé".into(),
            })
        }
        Ok(Err(e)) => Err(ErreurConnexion::Reseau {
            hote: format!("{}:{}", params.hote, params.port),
            message: crate::erreurs::borner_message(&e.to_string()),
        }),
    }
}

fn cause_rustls_certificat_invalide(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(cause) = current {
        if matches!(
            cause.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InvalidCertificate(_))
        ) {
            return true;
        }
        let message = cause.to_string().to_ascii_lowercase();
        if message.contains("invalid peer certificate")
            || message.contains("unknownissuer")
            || message.contains("certificate expired")
            || message.contains("certificate not valid")
            || message.contains("certificate is not valid")
        {
            return true;
        }
        current = cause.source();
    }
    false
}

fn invalide(raison: &str) -> ErreurConnexion {
    ErreurConnexion::ReponseGnmiInvalide {
        raison: raison.to_owned(),
    }
}
fn vers_path(c: &CheminGnmi) -> protocole::Path {
    protocole::Path {
        elem: c
            .elements
            .iter()
            .map(|e| protocole::PathElem {
                name: e.nom.clone(),
                key: e.cles.clone().into_iter().collect(),
            })
            .collect(),
        origin: c.origine.comme_texte().into(),
        target: String::new(),
    }
}
fn vers_prefix(p: &PrefixeGnmi) -> protocole::Path {
    let mut c = vers_path(&p.chemin);
    c.target = p.cible.clone().unwrap_or_default();
    c
}
fn depuis_path(p: protocole::Path) -> Result<CheminGnmi, ErreurConnexion> {
    depuis_path_avec_limites(p, LimitesGnmi::par_defaut())
}
fn depuis_path_avec_limites(
    p: protocole::Path,
    limites: LimitesGnmi,
) -> Result<CheminGnmi, ErreurConnexion> {
    if p.elem.len() > limites.elements_par_chemin_max {
        return Err(invalide("trop d'éléments dans le chemin"));
    }
    let origine = OrigineGnmi::depuis_texte(&p.origin);
    let mut elements = Vec::with_capacity(p.elem.len());
    for e in p.elem {
        if e.name.is_empty()
            || e.name.len() > limites.nom_max
            || e.key.len() > 16
            || e.key.iter().any(|(k, v)| {
                k.is_empty() || k.len() > limites.nom_max || v.len() > limites.cle_max
            })
        {
            return Err(invalide("nom ou clé de chemin hors limites"));
        }
        elements.push(ElementCheminGnmi {
            nom: e.name,
            cles: e.key.into_iter().collect(),
        });
    }
    Ok(CheminGnmi { origine, elements })
}
fn vers_typed(v: &ValeurGnmi) -> Result<protocole::TypedValue, ErreurConnexion> {
    use protocole::typed_value::Value;
    let value = match v {
        ValeurGnmi::JsonIetf(v) => Value::JsonIetfVal(v.clone()),
        ValeurGnmi::Json(v) => Value::JsonVal(v.clone()),
        ValeurGnmi::Scalaire(s) => match s {
            ScalaireGnmi::Texte(x) => Value::StringVal(x.clone()),
            ScalaireGnmi::Entier(x) => Value::IntVal(*x),
            ScalaireGnmi::EntierNonSigne(x) => Value::UintVal(*x),
            ScalaireGnmi::Booleen(x) => Value::BoolVal(*x),
            ScalaireGnmi::Flottant(x) => Value::FloatVal(*x as f32),
            ScalaireGnmi::Octets(x) => Value::BytesVal(x.clone()),
        },
        ValeurGnmi::Tableau(xs) => Value::LeaflistVal(protocole::ScalarArray {
            element: xs
                .iter()
                .map(|x| {
                    let scalar = match x {
                        ScalaireGnmi::Texte(v) => Value::StringVal(v.clone()),
                        ScalaireGnmi::Entier(v) => Value::IntVal(*v),
                        ScalaireGnmi::EntierNonSigne(v) => Value::UintVal(*v),
                        ScalaireGnmi::Booleen(v) => Value::BoolVal(*v),
                        ScalaireGnmi::Flottant(v) => Value::FloatVal(*v as f32),
                        ScalaireGnmi::Octets(v) => Value::BytesVal(v.clone()),
                    };
                    protocole::TypedValue {
                        value: Some(scalar),
                    }
                })
                .collect(),
        }),
        ValeurGnmi::NonSupportee(_) => return Err(invalide("valeur non représentable")),
    };
    Ok(protocole::TypedValue { value: Some(value) })
}
fn depuis_typed(v: protocole::TypedValue) -> Result<ValeurGnmi, ErreurConnexion> {
    use protocole::typed_value::Value;
    Ok(match v.value.ok_or_else(|| invalide("TypedValue vide"))? {
        Value::JsonIetfVal(x) => ValeurGnmi::JsonIetf(x),
        Value::JsonVal(x) => ValeurGnmi::Json(x),
        Value::StringVal(x) => ValeurGnmi::Scalaire(ScalaireGnmi::Texte(x)),
        Value::IntVal(x) => ValeurGnmi::Scalaire(ScalaireGnmi::Entier(x)),
        Value::UintVal(x) => ValeurGnmi::Scalaire(ScalaireGnmi::EntierNonSigne(x)),
        Value::BoolVal(x) => ValeurGnmi::Scalaire(ScalaireGnmi::Booleen(x)),
        Value::FloatVal(x) if x.is_finite() => {
            ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(f64::from(x)))
        }
        Value::FloatVal(_) => return Err(invalide("valeur flottante non finie")),
        Value::DoubleVal(x) if x.is_finite() => ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(x)),
        Value::DoubleVal(_) => return Err(invalide("valeur flottante non finie")),
        Value::BytesVal(x) => ValeurGnmi::Scalaire(ScalaireGnmi::Octets(x)),
        Value::LeaflistVal(a) => ValeurGnmi::Tableau(
            a.element
                .into_iter()
                .map(|v| match v.value {
                    Some(Value::StringVal(x)) => Ok(ScalaireGnmi::Texte(x)),
                    Some(Value::IntVal(x)) => Ok(ScalaireGnmi::Entier(x)),
                    Some(Value::UintVal(x)) => Ok(ScalaireGnmi::EntierNonSigne(x)),
                    Some(Value::BoolVal(x)) => Ok(ScalaireGnmi::Booleen(x)),
                    Some(Value::FloatVal(x)) if x.is_finite() => {
                        Ok(ScalaireGnmi::Flottant(f64::from(x)))
                    }
                    Some(Value::DoubleVal(x)) if x.is_finite() => Ok(ScalaireGnmi::Flottant(x)),
                    Some(Value::BytesVal(x)) => Ok(ScalaireGnmi::Octets(x)),
                    _ => Err(invalide("élément de leaf-list non scalaire")),
                })
                .collect::<Result<_, _>>()?,
        ),
        _ => ValeurGnmi::NonSupportee("encodage inconnu".into()),
    })
}

/// Genre de message gNMI à décoder (toujours connu de l'appelant : le protobuf ne l'annonce pas).
///
/// `non_exhaustive` : `Subscribe` s'ajoutera en J7 (WP713).
///
/// ```
/// use nos_connect::gnmi::GenreMessageGnmi;
/// assert_ne!(GenreMessageGnmi::RequeteLecture, GenreMessageGnmi::ReponseLecture);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GenreMessageGnmi {
    /// `CapabilityResponse`.
    ReponseCapacites,
    /// `GetRequest`.
    RequeteLecture,
    /// `GetResponse`.
    ReponseLecture,
    /// `SetRequest`.
    RequeteEcriture,
    /// `SetResponse`.
    ReponseEcriture,
}

/// Un `GetRequest` en types du projet.
///
/// ```
/// use nos_connect::gnmi::{EncodageGnmi, PrefixeGnmi, RequeteLecture, TypeDonneesGnmi};
/// let r = RequeteLecture { prefixe: PrefixeGnmi::default(), chemins: Vec::new(), type_donnees: TypeDonneesGnmi::Config, encodage: EncodageGnmi::JsonIetf };
/// assert!(r.chemins.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct RequeteLecture {
    /// Préfixe (`target`).
    pub prefixe: PrefixeGnmi,
    /// Chemins demandés ; au moins un (la racine est le chemin vide).
    pub chemins: Vec<CheminGnmi>,
    /// Type de données.
    pub type_donnees: TypeDonneesGnmi,
    /// Encodage demandé.
    pub encodage: EncodageGnmi,
}

/// Message gNMI décodé. `non_exhaustive` : `Subscribe` en J7.
///
/// ```
/// use nos_connect::gnmi::{MessageGnmi, PlanSet};
/// let m = MessageGnmi::RequeteEcriture(PlanSet::default());
/// assert!(matches!(m, MessageGnmi::RequeteEcriture(_)));
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum MessageGnmi {
    /// `CapabilityResponse`.
    ReponseCapacites(CapacitesGnmi),
    /// `GetRequest`.
    RequeteLecture(RequeteLecture),
    /// `GetResponse` : une notification par chemin demandé (`gNMI-spec-3.3.2-MUST-1`).
    ReponseLecture(Vec<NotificationGnmi>),
    /// `SetRequest` : exactement ce que le client envoie.
    RequeteEcriture(PlanSet),
    /// `SetResponse` réussi ; un `SetResponse` en échec est une erreur (voir [`ClientGnmi::appliquer`]).
    ReponseEcriture(SetResultat),
}

/// Flux `Subscribe` interne : le transport, les types protobuf et les bornes restent crate-private.
pub(crate) struct FluxGnmi {
    stream: tonic::Streaming<protocole::SubscribeResponse>,
    limite_octets: usize,
}

impl FluxGnmi {
    pub(crate) async fn recevoir(
        &mut self,
    ) -> Result<Option<protocole::SubscribeResponse>, ErreurConnexion> {
        self.stream
            .message()
            .await
            .map_err(|s| ErreurConnexion::GnmiStatut {
                code: s.code() as i32,
                message: crate::erreurs::borner_message(s.message()),
                details: String::new(),
            })
    }

    pub(crate) fn limite_octets(&self) -> usize {
        self.limite_octets
    }
}

/// Décode des octets protobuf en message gNMI du projet : **seule porte d'accès** au décodage de
/// `prost`, pour WP517 (fuzzing), les tests et le client.
///
/// Garanties : ne panique jamais, quelle que soit l'entrée ; refuse tout message de plus de
/// [`LimitesGnmi::par_defaut`]`().message_recu_max` octets (avant tout décodage) ; refuse plus de
/// `notifications_max` notifications ou de `chemins_max` chemins ; ne lit **pas** le contenu JSON des
/// valeurs (c'est [`decoder_valeur_gnmi`]) ; ne rend jamais un type de `tonic` ou de `prost`.
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`] : protobuf mal formé, UTF-8 invalide, limite dépassée.
///
/// ```no_run
/// use nos_connect::gnmi::{decoder_message_gnmi, GenreMessageGnmi, MessageGnmi};
/// # fn exemple(octets: &[u8]) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// if let MessageGnmi::ReponseLecture(notifications) = decoder_message_gnmi(octets, GenreMessageGnmi::ReponseLecture)? {
///     println!("{} notification(s)", notifications.len());
/// }
/// # Ok(()) }
/// ```
pub fn decoder_message_gnmi(
    octets: &[u8],
    genre: GenreMessageGnmi,
) -> Result<MessageGnmi, ErreurConnexion> {
    use prost::Message;
    if octets.len() > LimitesGnmi::par_defaut().message_recu_max {
        return Err(invalide("message protobuf trop grand"));
    }
    use protocole as p;
    let result = match genre {
        GenreMessageGnmi::ReponseCapacites => {
            let m = p::CapabilityResponse::decode(octets)
                .map_err(|e| invalide(&format!("protobuf Capabilities invalide: {e}")))?;
            MessageGnmi::ReponseCapacites(convertir_capacites(m))
        }
        GenreMessageGnmi::RequeteLecture => {
            let m = p::GetRequest::decode(octets)
                .map_err(|e| invalide(&format!("protobuf GetRequest invalide: {e}")))?;
            if m.path.len() > LimitesGnmi::par_defaut().chemins_max {
                return Err(invalide("trop de chemins dans GetRequest"));
            }
            let target = m.prefix.as_ref().and_then(|p| {
                if p.target.is_empty() {
                    None
                } else {
                    Some(p.target.clone())
                }
            });
            let prefix = depuis_path(m.prefix.unwrap_or_default())?;
            MessageGnmi::RequeteLecture(RequeteLecture {
                prefixe: PrefixeGnmi {
                    cible: target,
                    chemin: prefix,
                },
                chemins: m
                    .path
                    .into_iter()
                    .map(depuis_path)
                    .collect::<Result<_, _>>()?,
                type_donnees: match m.r#type {
                    0 => TypeDonneesGnmi::Tout,
                    1 => TypeDonneesGnmi::Config,
                    2 => TypeDonneesGnmi::Etat,
                    _ => TypeDonneesGnmi::Operationnel,
                },
                encodage: EncodageGnmi::depuis_numero(m.encoding).unwrap_or(EncodageGnmi::Json),
            })
        }
        GenreMessageGnmi::ReponseLecture => {
            let m = p::GetResponse::decode(octets)
                .map_err(|e| invalide(&format!("protobuf GetResponse invalide: {e}")))?;
            MessageGnmi::ReponseLecture(convertir_get_response(m, LimitesGnmi::par_defaut())?)
        }
        GenreMessageGnmi::RequeteEcriture => {
            let m = p::SetRequest::decode(octets)
                .map_err(|e| invalide(&format!("protobuf SetRequest invalide: {e}")))?;
            if m.delete
                .len()
                .saturating_add(m.replace.len())
                .saturating_add(m.update.len())
                .saturating_add(m.union_replace.len())
                > LimitesGnmi::par_defaut().chemins_max
            {
                return Err(invalide("trop d'opérations dans SetRequest"));
            }
            if !m.union_replace.is_empty() {
                return Err(invalide("union_replace non pris en charge en J5"));
            }
            let prefix = m.prefix.unwrap_or_default();
            let origin = OrigineGnmi::depuis_texte(&prefix.origin);
            let mut plan = PlanSet {
                cible: if prefix.target.is_empty() {
                    None
                } else {
                    Some(prefix.target)
                },
                suppressions: Vec::new(),
                remplacements: Vec::new(),
                mises_a_jour: Vec::new(),
            };
            for path in m.delete {
                let mut c = depuis_path(path)?;
                if c.origine == OrigineGnmi::Native {
                    c.origine = origin.clone()
                }
                plan.suppressions.push(c);
            }
            for (items, replace) in [(m.replace, true), (m.update, false)] {
                for u in items {
                    let mut c = depuis_path(u.path.unwrap_or_default())?;
                    if c.origine == OrigineGnmi::Native {
                        c.origine = origin.clone()
                    }
                    let v = depuis_typed(u.val.ok_or_else(|| invalide("valeur absente"))?)?;
                    let item = MiseAJourGnmi {
                        chemin: c,
                        valeur: v,
                    };
                    if replace {
                        plan.remplacements.push(item)
                    } else {
                        plan.mises_a_jour.push(item)
                    }
                }
            }
            MessageGnmi::RequeteEcriture(plan)
        }
        GenreMessageGnmi::ReponseEcriture => {
            let m = p::SetResponse::decode(octets)
                .map_err(|e| invalide(&format!("protobuf SetResponse invalide: {e}")))?;
            MessageGnmi::ReponseEcriture(SetResultat {
                horodatage_ns: m.timestamp,
                operations: m
                    .response
                    .into_iter()
                    .map(|r| {
                        Ok(ResultatOperationSet {
                            genre: match r.op {
                                1 => GenreOperationSet::Suppression,
                                2 => GenreOperationSet::Remplacement,
                                3 => GenreOperationSet::MiseAJour,
                                _ => return Err(invalide("opération UpdateResult inconnue")),
                            },
                            chemin: depuis_path(r.path.unwrap_or_default())?,
                        })
                    })
                    .collect::<Result<_, ErreurConnexion>>()?,
            })
        }
    };
    Ok(result)
}

fn convertir_capacites(m: protocole::CapabilityResponse) -> CapacitesGnmi {
    CapacitesGnmi {
        version_gnmi: m.g_nmi_version,
        encodages: m
            .supported_encodings
            .into_iter()
            .filter_map(EncodageGnmi::depuis_numero)
            .collect(),
        modeles: m
            .supported_models
            .into_iter()
            .map(|m| ModeleGnmi {
                nom: m.name,
                organisation: m.organization,
                version: m.version,
            })
            .collect(),
    }
}

fn convertir_get_response(
    m: protocole::GetResponse,
    limites: LimitesGnmi,
) -> Result<Vec<NotificationGnmi>, ErreurConnexion> {
    if m.notification.len() > limites.notifications_max {
        return Err(invalide("trop de notifications"));
    }
    let chemins = m.notification.iter().fold(0usize, |n, x| {
        n.saturating_add(x.update.len())
            .saturating_add(x.delete.len())
    });
    if chemins > limites.chemins_max {
        return Err(invalide("trop de chemins dans la réponse"));
    }
    m.notification
        .into_iter()
        .map(|n| {
            Ok(NotificationGnmi {
                horodatage_ns: n.timestamp,
                prefixe: PrefixeGnmi {
                    cible: n
                        .prefix
                        .as_ref()
                        .and_then(|p| (!p.target.is_empty()).then(|| p.target.clone())),
                    chemin: depuis_path_avec_limites(n.prefix.unwrap_or_default(), limites)?,
                },
                mises_a_jour: n
                    .update
                    .into_iter()
                    .map(|u| {
                        Ok(MiseAJourGnmi {
                            chemin: depuis_path_avec_limites(u.path.unwrap_or_default(), limites)?,
                            valeur: depuis_typed(u.val.ok_or_else(|| invalide("valeur absente"))?)?,
                        })
                    })
                    .collect::<Result<_, ErreurConnexion>>()?,
                suppressions: n
                    .delete
                    .into_iter()
                    .map(|p| depuis_path_avec_limites(p, limites))
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

pub(crate) fn decoder_notification_subscribe(
    notification: protocole::Notification,
) -> Result<NotificationGnmi, ErreurConnexion> {
    convertir_get_response(
        protocole::GetResponse {
            notification: vec![notification],
            error: None,
            extension: Vec::new(),
        },
        LimitesGnmi::par_defaut(),
    )?
    .pop()
    .ok_or_else(|| invalide("SubscribeResponse sans notification"))
}

/// Encode un message du projet en protobuf (propriétés `décoder(encoder(m)) == m` de WP510T ;
/// graines du corpus de WP517).
///
/// # Erreurs
///
/// [`ErreurConnexion::ReponseGnmiInvalide`] si le message dépasse [`LimitesGnmi::message_envoye_max`]
/// ou n'est pas représentable (forme `NonSupportee`).
///
/// ```no_run
/// use nos_connect::gnmi::{encoder_message_gnmi, MessageGnmi, PlanSet};
/// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let octets = encoder_message_gnmi(&MessageGnmi::RequeteEcriture(PlanSet::default()))?;
/// assert!(octets.len() < 16);
/// # Ok(()) }
/// ```
pub fn encoder_message_gnmi(message: &MessageGnmi) -> Result<Vec<u8>, ErreurConnexion> {
    use prost::Message;
    use protocole as p;
    macro_rules! enc {
        ($m:expr) => {{
            let m = $m;
            let mut out = Vec::with_capacity(m.encoded_len());
            m.encode(&mut out)
                .map_err(|e| invalide(&format!("encodage protobuf impossible: {e}")))?;
            out
        }};
    }
    let out = match message {
        MessageGnmi::ReponseCapacites(c) => enc!(p::CapabilityResponse {
            supported_models: c
                .modeles
                .iter()
                .map(|m| p::ModelData {
                    name: m.nom.clone(),
                    organization: m.organisation.clone(),
                    version: m.version.clone()
                })
                .collect(),
            supported_encodings: c.encodages.iter().map(|e| e.numero()).collect(),
            g_nmi_version: c.version_gnmi.clone(),
            extension: vec![],
        }),
        MessageGnmi::RequeteLecture(r) => enc!(p::GetRequest {
            prefix: Some(vers_prefix(&r.prefixe)),
            path: r.chemins.iter().map(vers_path).collect(),
            r#type: r.type_donnees.numero(),
            encoding: r.encodage.numero(),
            use_models: vec![],
            extension: vec![],
        }),
        MessageGnmi::ReponseLecture(ns) => enc!(p::GetResponse {
            notification: ns
                .iter()
                .map(|n| p::Notification {
                    timestamp: n.horodatage_ns,
                    prefix: Some(vers_prefix(&n.prefixe)),
                    update: n
                        .mises_a_jour
                        .iter()
                        .map(|u| p::Update {
                            path: Some(vers_path(&u.chemin)),
                            val: vers_typed(&u.valeur).ok(),
                            duplicates: 0
                        })
                        .collect(),
                    delete: n.suppressions.iter().map(vers_path).collect(),
                    atomic: false
                })
                .collect(),
            error: None,
            extension: vec![],
        }),
        MessageGnmi::RequeteEcriture(plan) => {
            let origin = plan
                .suppressions
                .first()
                .map(|c| c.origine.clone())
                .or_else(|| plan.remplacements.first().map(|u| u.chemin.origine.clone()))
                .or_else(|| plan.mises_a_jour.first().map(|u| u.chemin.origine.clone()))
                .unwrap_or(OrigineGnmi::Native);
            let prefix = p::Path {
                elem: vec![],
                origin: if plan.cible.is_some() {
                    origin.comme_texte().into()
                } else {
                    String::new()
                },
                target: plan.cible.clone().unwrap_or_default(),
            };
            let path = |c: &CheminGnmi| {
                let mut x = vers_path(c);
                if plan.cible.is_some() {
                    x.origin.clear();
                }
                x
            };
            let deletes = plan.suppressions.iter().map(path).collect();
            let convert = |u: &MiseAJourGnmi| {
                Ok(p::Update {
                    path: Some(path(&u.chemin)),
                    val: Some(vers_typed(&u.valeur)?),
                    duplicates: 0,
                })
            };
            enc!(p::SetRequest {
                prefix: Some(prefix),
                delete: deletes,
                replace: plan
                    .remplacements
                    .iter()
                    .map(convert)
                    .collect::<Result<_, ErreurConnexion>>()?,
                update: plan
                    .mises_a_jour
                    .iter()
                    .map(convert)
                    .collect::<Result<_, ErreurConnexion>>()?,
                union_replace: vec![],
                extension: vec![],
            })
        }
        MessageGnmi::ReponseEcriture(r) => enc!(p::SetResponse {
            timestamp: r.horodatage_ns,
            response: r
                .operations
                .iter()
                .map(|o| p::UpdateResult {
                    timestamp: 0,
                    path: Some(vers_path(&o.chemin)),
                    op: match o.genre {
                        GenreOperationSet::Suppression => 1,
                        GenreOperationSet::Remplacement => 2,
                        GenreOperationSet::MiseAJour => 3,
                    },
                    message: None,
                })
                .collect(),
            prefix: None,
            extension: vec![],
            message: None
        }),
    };
    if out.len() > LimitesGnmi::par_defaut().message_envoye_max {
        return Err(invalide("message protobuf trop grand"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Paramètres et session
// ---------------------------------------------------------------------------------------------

/// Comment vérifier le certificat du serveur. **Il n'existe aucune option « ne pas vérifier »**
/// (`BRIEF-SEC-1`, `gNMI-spec-3.1-MUST-1`).
///
/// ```
/// use nos_connect::gnmi::VerificationTls;
/// let v = VerificationTls::Empreinte("00".repeat(32));
/// assert!(matches!(v, VerificationTls::Empreinte(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationTls {
    /// Autorité(s) de certification de confiance, en PEM (une ou plusieurs). Le certificat du
    /// serveur doit se chaîner à l'une d'elles, être valide en date, et **correspondre au nom**
    /// ([`ParametresGnmi::nom_tls`]). Aucune autre racine n'est approuvée (ni celles du système).
    Autorite(String),
    /// Comme `Autorite`, le PEM étant lu dans ce fichier à la connexion (erreur : `Io`).
    FichierAutorite(PathBuf),
    /// Empreinte SHA-256 du certificat **feuille** du serveur (DER) : 64 chiffres hexadécimaux, casse
    /// libre, séparateurs `:` permis. Pour les équipements à certificat auto-signé. Le certificat
    /// doit être **valide en date** ; le nom n'est pas contrôlé (un certificat auto-signé porte
    /// rarement le bon nom) : l'empreinte tient lieu d'identité. Empreinte mal formée : refus
    /// **avant** toute connexion réseau ([`ErreurConnexion::CertificatInvalide`]).
    Empreinte(String),
}

/// Certificat client pour TLS mutuel (`gNMI-spec-3.1-MUST-2`), facultatif.
///
/// La clé privée est un [`Secret`] : jamais dans un `Debug`.
///
/// ```
/// use nos_connect::gnmi::IdentiteClientTls;
/// use nos_connect::netconf_transport::Secret;
/// let i = IdentiteClientTls { certificat_pem: "-----BEGIN CERTIFICATE-----".to_owned(), cle_privee_pem: Secret::nouveau("cle".to_owned()) };
/// assert!(!format!("{i:?}").contains("cle\""));
/// ```
#[derive(Debug, Clone)]
pub struct IdentiteClientTls {
    /// Chaîne de certificats du client, en PEM.
    pub certificat_pem: String,
    /// Clé privée, en PEM.
    pub cle_privee_pem: Secret,
}

/// Limites contre une réponse démesurée ou piégée (équipement distant, donc non fiable).
///
/// ```
/// use nos_connect::gnmi::LimitesGnmi;
/// let l = LimitesGnmi::par_defaut();
/// assert_eq!(l.message_recu_max, 64 * 1024 * 1024);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesGnmi {
    /// Taille maximale d'un message **reçu**, en octets (64 Mio par défaut), configurable à la baisse.
    /// Le transport impose aussi un plafond dur de 4 Mio pour limiter l'amplification mémoire ;
    /// la taille effective est `min(message_recu_max, 4 Mio)`.
    pub message_recu_max: usize,
    /// Taille maximale d'un message **envoyé** (16 Mio) ; au-delà : refus avant tout envoi.
    pub message_envoye_max: usize,
    /// Nombre maximal de chemins dans une requête (1 024).
    pub chemins_max: usize,
    /// Nombre maximal de notifications dans une réponse (100 000).
    pub notifications_max: usize,
    /// Profondeur JSON maximale (256, valeur de M2).
    pub profondeur_json_max: usize,
    /// Nombre maximal de nœuds JSON dans une valeur (1 000 000) ; au-delà : `ReponseGnmiInvalide`
    /// (contrôlé en flux, avant d'allouer l'arbre).
    pub noeuds_json_max: usize,
    /// Nombre maximal d'éléments dans un chemin (64).
    pub elements_par_chemin_max: usize,
    /// Longueur maximale d'un nom d'élément, en octets (256).
    pub nom_max: usize,
    /// Longueur maximale d'une valeur de clé, en octets (1 024), et nombre maximal de clés par élément (16).
    pub cle_max: usize,
}

impl LimitesGnmi {
    /// Valeurs de départ.
    ///
    /// ```
    /// use nos_connect::gnmi::LimitesGnmi;
    /// assert_eq!(LimitesGnmi::par_defaut().chemins_max, 1024);
    /// ```
    pub fn par_defaut() -> LimitesGnmi {
        LimitesGnmi {
            message_recu_max: 64 * 1024 * 1024,
            message_envoye_max: 16 * 1024 * 1024,
            chemins_max: 1024,
            notifications_max: 100_000,
            profondeur_json_max: 256,
            noeuds_json_max: 1_000_000,
            elements_par_chemin_max: 64,
            nom_max: 256,
            cle_max: 1024,
        }
    }
}

/// Où et comment se connecter à un équipement gNMI. `Debug` ne montre aucun secret.
///
/// ```
/// use nos_connect::gnmi::{ParametresGnmi, VerificationTls, EncodageGnmi, PORT_GNMI_DEFAUT};
/// use nos_connect::netconf_transport::Secret;
/// let p = ParametresGnmi::nouveau(
///     "eos1", "198.51.100.8", "eos1.exemple.test",
///     VerificationTls::Empreinte("ab".repeat(32)),
///     "admin", Secret::nouveau("tres-secret".to_owned()),
/// )
/// .avec_port(6030);
/// assert_eq!(p.port, 6030);
/// assert_eq!(p.encodage_requis, EncodageGnmi::JsonIetf);
/// assert!(!format!("{p:?}").contains("tres-secret"));
/// let _ = PORT_GNMI_DEFAUT;
/// ```
#[derive(Debug, Clone)]
pub struct ParametresGnmi {
    /// Nom de l'équipement dans les erreurs et les traces.
    pub nom_equipement: String,
    /// Adresse ou nom d'hôte.
    pub hote: String,
    /// Port TCP ([`PORT_GNMI_DEFAUT`] par défaut).
    pub port: u16,
    /// Nom attendu dans le certificat (mode `Autorite`) et nom envoyé en SNI.
    pub nom_tls: String,
    /// Vérification du certificat du serveur.
    pub verification: VerificationTls,
    /// Nom d'utilisateur des métadonnées gRPC (`gNMI-spec-3.1-MUST-4`).
    pub utilisateur: String,
    /// Mot de passe des métadonnées, ou `None` (seul le nom est alors envoyé).
    pub mot_de_passe: Option<Secret>,
    /// Certificat client (TLS mutuel), ou `None`.
    pub identite_client: Option<IdentiteClientTls>,
    /// Délais. `connexion` borne TCP, TLS et le premier `Capabilities` ; `reponse` est l'**échéance
    /// totale** de chaque appel RPC unaire (`Get`, `Set`, `Capabilities`). Défauts : 10 s et 60 s.
    pub delais: DelaisTransport,
    /// Limites de taille.
    pub limites: LimitesGnmi,
    /// Encodage que l'équipement doit annoncer à la connexion : `JsonIetf` (seule valeur acceptée par
    /// `verifier` en J5 ; écart voulu à `gNMI-spec-2.3.1-MUST-4`, à valider par l'humain).
    pub encodage_requis: EncodageGnmi,
}

impl ParametresGnmi {
    /// Paramètres avec les valeurs par défaut (port 9339, délais 10 s et 60 s, limites par défaut,
    /// `JSON_IETF` exigé, pas de certificat client).
    ///
    /// ```
    /// use nos_connect::gnmi::{ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned()));
    /// assert_eq!(p.port, 9339);
    /// ```
    pub fn nouveau(
        nom_equipement: &str,
        hote: &str,
        nom_tls: &str,
        verification: VerificationTls,
        utilisateur: &str,
        mot_de_passe: Secret,
    ) -> ParametresGnmi {
        ParametresGnmi {
            nom_equipement: nom_equipement.to_owned(),
            hote: hote.to_owned(),
            port: PORT_GNMI_DEFAUT,
            nom_tls: nom_tls.to_owned(),
            verification,
            utilisateur: utilisateur.to_owned(),
            mot_de_passe: Some(mot_de_passe),
            identite_client: None,
            delais: DelaisTransport::default(),
            limites: LimitesGnmi::par_defaut(),
            encodage_requis: EncodageGnmi::JsonIetf,
        }
    }

    /// Change le port.
    ///
    /// ```
    /// use nos_connect::gnmi::{ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned())).avec_port(6030);
    /// assert_eq!(p.port, 6030);
    /// ```
    pub fn avec_port(mut self, port: u16) -> ParametresGnmi {
        self.port = port;
        self
    }

    /// Change les délais.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_connect::gnmi::{ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::{DelaisTransport, Secret};
    /// let delais = DelaisTransport { connexion: Duration::from_secs(2), reponse: Duration::from_secs(5) };
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned())).avec_delais(delais);
    /// assert_eq!(p.delais.reponse, Duration::from_secs(5));
    /// ```
    pub fn avec_delais(mut self, delais: DelaisTransport) -> ParametresGnmi {
        self.delais = delais;
        self
    }

    /// Change l'encodage exigé à la connexion.
    ///
    /// ```
    /// use nos_connect::gnmi::{EncodageGnmi, ParametresGnmi, VerificationTls};
    /// use nos_connect::netconf_transport::Secret;
    /// let p = ParametresGnmi::nouveau("r1", "h", "h", VerificationTls::Empreinte("00".repeat(32)), "u", Secret::nouveau("m".to_owned())).avec_encodage_requis(EncodageGnmi::Json);
    /// assert_eq!(p.encodage_requis, EncodageGnmi::Json);
    /// ```
    pub fn avec_encodage_requis(mut self, encodage: EncodageGnmi) -> ParametresGnmi {
        self.encodage_requis = encodage;
        self
    }

    /// Contrôle statique, **sans réseau** : hôte et nom TLS non vides, port non nul, délais de 1 ms
    /// à 1 heure, limites non nulles, empreinte bien formée (64 chiffres hexadécimaux),
    /// encodage exigé `JsonIetf`. [`ClientGnmi::connecter`] l'appelle d'abord.
    ///
    /// # Erreurs
    ///
    /// [`ErreurConnexion::CertificatInvalide`] (empreinte), [`ErreurConnexion::OperationRefusee`]
    /// (autre champ), toujours avant toute connexion.
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_connect::gnmi::ParametresGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// p.verifier()?;
    /// # Ok(()) }
    /// ```
    pub fn verifier(&self) -> Result<(), ErreurConnexion> {
        let refuse = |raison: &str| ErreurConnexion::OperationRefusee {
            raison: raison.to_owned(),
        };
        if self.nom_equipement.is_empty()
            || self.hote.is_empty()
            || self.nom_tls.is_empty()
            || self.utilisateur.is_empty()
            || self.nom_equipement.len() > 256
            || self.hote.len() > 253
            || self.nom_tls.len() > 253
            || self.utilisateur.len() > 256
        {
            return Err(refuse(
                "nom d'équipement, hôte, nom TLS et utilisateur doivent être renseignés",
            ));
        }
        if self.port == 0 {
            return Err(refuse("le port TCP doit être non nul"));
        }
        let min = std::time::Duration::from_millis(1);
        let max = std::time::Duration::from_secs(3600);
        if self.delais.connexion < min
            || self.delais.connexion > max
            || self.delais.reponse < min
            || self.delais.reponse > max
        {
            return Err(refuse(
                "les délais doivent être compris entre 1 ms et une heure",
            ));
        }
        let l = self.limites;
        if [
            l.message_recu_max,
            l.message_envoye_max,
            l.chemins_max,
            l.notifications_max,
            l.profondeur_json_max,
            l.noeuds_json_max,
            l.elements_par_chemin_max,
            l.nom_max,
            l.cle_max,
        ]
        .contains(&0)
        {
            return Err(refuse("les limites gNMI doivent être non nulles"));
        }
        if self.encodage_requis != EncodageGnmi::JsonIetf {
            return Err(refuse("seul l'encodage JSON_IETF est pris en charge"));
        }
        if matches!(self.verification, VerificationTls::Empreinte(_))
            && self.identite_client.is_some()
        {
            return Err(refuse("mTLS n'est pas pris en charge avec une empreinte"));
        }
        if self
            .utilisateur
            .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
            .is_err()
            || self.mot_de_passe.as_ref().is_some_and(|s| {
                s.exposer()
                    .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
                    .is_err()
            })
        {
            return Err(refuse(
                "identifiants incompatibles avec les métadonnées gRPC",
            ));
        }
        if matches!(&self.verification,VerificationTls::Autorite(pem) if pem.len()>1024*1024) {
            return Err(refuse("PEM d'autorité supérieur à 1 Mio"));
        }
        if let VerificationTls::Empreinte(fp) = &self.verification {
            let normalized: String = fp.chars().filter(|c| *c != ':').collect();
            if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ErreurConnexion::CertificatInvalide {
                    raison: "empreinte SHA-256 mal formée".into(),
                });
            }
        }
        Ok(())
    }
}

/// Opération gNMI, pour l'observateur et le suivi. `non_exhaustive` : `Subscribe` en J7.
///
/// ```
/// use nos_connect::gnmi::OperationGnmi;
/// assert_eq!(OperationGnmi::Set.nom(), "set");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OperationGnmi {
    /// `Capabilities`.
    Capacites,
    /// `Get`.
    Get,
    /// `Set`.
    Set,
}

impl OperationGnmi {
    /// Nom employé dans [`ErreurConnexion::Operation`] : `capabilities`, `get`, `set`.
    ///
    /// ```
    /// use nos_connect::gnmi::OperationGnmi;
    /// assert_eq!(OperationGnmi::Capacites.nom(), "capabilities");
    /// ```
    pub fn nom(&self) -> &'static str {
        match self {
            OperationGnmi::Capacites => "capabilities",
            OperationGnmi::Get => "get",
            OperationGnmi::Set => "set",
        }
    }
}

/// Observe les messages **protobuf exacts** envoyés et reçus (preuve de `BRIEF-SIG-1` : le test
/// décode l'octet envoyé avec [`decoder_message_gnmi`] et le compare au plan). Les octets
/// contiennent la configuration : un observateur ne doit pas les journaliser. Les métadonnées gRPC
/// (identifiants) ne sont **jamais** transmises à l'observateur.
///
/// ```
/// use nos_connect::gnmi::{ObservateurGnmi, OperationGnmi};
/// struct Compteur;
/// impl ObservateurGnmi for Compteur {
///     fn envoye(&self, _operation: OperationGnmi, _message: &[u8]) {}
///     fn recu(&self, _operation: OperationGnmi, _message: &[u8]) {}
/// }
/// let _o: &dyn ObservateurGnmi = &Compteur;
/// ```
pub trait ObservateurGnmi: Send + Sync {
    /// Un message de requête vient d'être écrit.
    fn envoye(&self, operation: OperationGnmi, message: &[u8]);
    /// Un message de réponse vient d'être lu.
    fn recu(&self, operation: OperationGnmi, message: &[u8]);
}

/// Session gNMI vers un équipement (`Send + Sync`). Un client = un canal gRPC TLS ; les appels
/// demandent `&mut self` (un appel à la fois par session, comme `ClientNetconf`).
///
/// Cycle de vie : [`ClientGnmi::connecter`] (TCP, TLS, vérification du certificat, `Capabilities`),
/// puis `lire` / `appliquer` autant de fois que voulu, puis [`ClientGnmi::fermer`]. Après une erreur
/// qui laisse le canal ou le résultat incertain, [`ClientGnmi::est_utilisable`] vaut `false` et tout
/// appel rend [`ErreurConnexion::SessionFermee`] (enveloppée).
///
/// ```no_run
/// use nos_connect::gnmi::{ClientGnmi, ParametresGnmi};
/// # async fn exemple(params: ParametresGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let client = ClientGnmi::connecter(params).await?;
/// println!("{} : gNMI {}", client.nom(), client.capacites_negociees().version_gnmi);
/// client.fermer().await?;
/// # Ok(()) }
/// ```
pub struct ClientGnmi {
    nom: String,
    capacites: CapacitesGnmi,
    utilisable: bool,
    schema: Option<Arc<ContexteYang>>,
    observateur: Option<Arc<dyn ObservateurGnmi>>,
    pub(crate) canal: tonic::transport::Channel,
    params: ParametresGnmi,
}

impl fmt::Debug for ClientGnmi {
    /// Nom et état seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientGnmi")
            .field("nom", &self.nom)
            .field("utilisable", &self.utilisable)
            .finish_non_exhaustive()
    }
}

impl ClientGnmi {
    /// Ouvre la session : [`ParametresGnmi::verifier`], TCP, TLS 1.2 ou plus avec vérification du
    /// certificat, puis `Capabilities` (qui prouve aussi les identifiants).
    ///
    /// Ordre et erreurs (toutes enveloppées dans `Operation { operation: "connexion" }`) :
    /// paramètres invalides, puis réseau ([`ErreurConnexion::Reseau`]), puis certificat
    /// ([`ErreurConnexion::CertificatInvalide`], **sans** envoi d'identifiants), puis identifiants
    /// ([`ErreurConnexion::GnmiStatut`] code 16, test `n05`), puis encodage exigé absent
    /// ([`ErreurConnexion::FonctionNonSupportee`], test `p02`). Délai de `delais.connexion` :
    /// [`ErreurConnexion::DelaiDepasse`]. Aucun nouvel essai.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{ClientGnmi, ParametresGnmi};
    /// # async fn exemple(params: ParametresGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let _client = ClientGnmi::connecter(params).await?;
    /// # Ok(()) }
    /// ```
    pub async fn connecter(params: ParametresGnmi) -> Result<ClientGnmi, ErreurConnexion> {
        params
            .verifier()
            .map_err(|e| envelopper(&params.nom_equipement, "connexion", e))?;
        if matches!(params.verification, VerificationTls::Empreinte(_)) {
            let canal = connecter_empreinte(&params)
                .await
                .map_err(|e| envelopper(&params.nom_equipement, "connexion", e))?;
            let mut client = ClientGnmi {
                nom: params.nom_equipement.clone(),
                capacites: CapacitesGnmi::default(),
                utilisable: true,
                schema: None,
                observateur: None,
                canal,
                params,
            };
            let delai_reponse = client.params.delais.reponse;
            client.params.delais.reponse = client.params.delais.connexion;
            let result = client.capacites().await;
            client.params.delais.reponse = delai_reponse;
            let caps =
                result.map_err(|e| envelopper(&client.nom, "connexion", e.cause().clone()))?;
            caps.exiger_encodage(&client.nom, client.params.encodage_requis)
                .map_err(|e| envelopper(&client.nom, "connexion", e))?;
            return Ok(client);
        }
        const PEM_MAX: u64 = 1024 * 1024;
        let ca = match &params.verification {
            VerificationTls::Autorite(pem) if pem.len() as u64 <= PEM_MAX => pem.clone(),
            VerificationTls::Autorite(_) => {
                return Err(envelopper(
                    &params.nom_equipement,
                    "connexion",
                    ErreurConnexion::CertificatInvalide {
                        raison: "fichier d'autorité supérieur à 1 Mio".into(),
                    },
                ));
            }
            VerificationTls::FichierAutorite(path) => {
                let metadata = tokio::fs::metadata(path).await.map_err(|e| {
                    envelopper(
                        &params.nom_equipement,
                        "connexion",
                        ErreurConnexion::Io {
                            chemin: path.clone(),
                            message: e.to_string(),
                        },
                    )
                })?;
                if metadata.len() > PEM_MAX {
                    return Err(envelopper(
                        &params.nom_equipement,
                        "connexion",
                        ErreurConnexion::CertificatInvalide {
                            raison: "fichier d'autorité supérieur à 1 Mio".into(),
                        },
                    ));
                }
                use tokio::io::AsyncReadExt;
                let fichier = tokio::fs::File::open(path).await.map_err(|e| {
                    envelopper(
                        &params.nom_equipement,
                        "connexion",
                        ErreurConnexion::Io {
                            chemin: path.clone(),
                            message: e.to_string(),
                        },
                    )
                })?;
                let mut bytes = Vec::new();
                fichier
                    .take(PEM_MAX + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(|e| {
                        envelopper(
                            &params.nom_equipement,
                            "connexion",
                            ErreurConnexion::Io {
                                chemin: path.clone(),
                                message: e.to_string(),
                            },
                        )
                    })?;
                if bytes.len() as u64 > PEM_MAX {
                    return Err(envelopper(
                        &params.nom_equipement,
                        "connexion",
                        ErreurConnexion::CertificatInvalide {
                            raison: "fichier d'autorité supérieur à 1 Mio".into(),
                        },
                    ));
                }
                String::from_utf8(bytes).map_err(|_| {
                    envelopper(
                        &params.nom_equipement,
                        "connexion",
                        ErreurConnexion::CertificatInvalide {
                            raison: "fichier d'autorité non UTF-8".into(),
                        },
                    )
                })?
            }
            VerificationTls::Empreinte(_) => String::new(),
        };
        let mut tls = tonic::transport::ClientTlsConfig::new()
            .ca_certificate(tonic::transport::Certificate::from_pem(ca))
            .domain_name(params.nom_tls.clone());
        if let Some(identity) = &params.identite_client {
            tls = tls.identity(tonic::transport::Identity::from_pem(
                &identity.certificat_pem,
                identity.cle_privee_pem.exposer(),
            ));
        }
        let uri = format!("https://{}:{}", params.hote, params.port);
        let endpoint = tonic::transport::Endpoint::from_shared(uri)
            .map_err(|e| {
                envelopper(
                    &params.nom_equipement,
                    "connexion",
                    ErreurConnexion::OperationRefusee {
                        raison: e.to_string(),
                    },
                )
            })?
            .connect_timeout(params.delais.connexion)
            .timeout(params.delais.reponse)
            .tls_config(tls)
            .map_err(|e| {
                envelopper(
                    &params.nom_equipement,
                    "connexion",
                    ErreurConnexion::OperationRefusee {
                        raison: e.to_string(),
                    },
                )
            })?;
        let canal = tokio::time::timeout(params.delais.connexion, endpoint.connect())
            .await
            .map_err(|_| {
                envelopper(
                    &params.nom_equipement,
                    "connexion",
                    ErreurConnexion::DelaiDepasse {
                        operation: "connexion".into(),
                        duree: params.delais.connexion,
                    },
                )
            })?
            .map_err(|e| {
                let message = crate::erreurs::borner_message(&e.to_string());
                let erreur = if cause_rustls_certificat_invalide(&e) {
                    ErreurConnexion::CertificatInvalide { raison: message }
                } else {
                    ErreurConnexion::Reseau {
                        hote: format!("{}:{}", params.hote, params.port),
                        message,
                    }
                };
                envelopper(&params.nom_equipement, "connexion", erreur)
            })?;
        let mut client = ClientGnmi {
            nom: params.nom_equipement.clone(),
            capacites: CapacitesGnmi::default(),
            utilisable: true,
            schema: None,
            observateur: None,
            canal,
            params,
        };
        let delai_reponse = client.params.delais.reponse;
        client.params.delais.reponse = client.params.delais.connexion;
        let result = client.capacites().await;
        client.params.delais.reponse = delai_reponse;
        let caps = result.map_err(|e| envelopper(&client.nom, "connexion", e.cause().clone()))?;
        caps.exiger_encodage(&client.nom, client.params.encodage_requis)
            .map_err(|e| envelopper(&client.nom, "connexion", e))?;
        Ok(client)
    }

    /// Ouvre un flux gNMI `Subscribe` sur le canal TLS déjà authentifié.
    pub(crate) async fn commencer_subscribe(
        &mut self,
        prefixe: &PrefixeGnmi,
        chemins: &[CheminGnmi],
        mode: i32,
        intervalle_ns: u64,
        encoding: i32,
    ) -> Result<FluxGnmi, ErreurConnexion> {
        if !self.utilisable {
            return Err(ErreurConnexion::SessionFermee);
        }
        let request = protocole::SubscribeRequest {
            request: Some(protocole::subscribe_request::Request::Subscribe(
                protocole::SubscriptionList {
                    prefix: Some(vers_prefix(prefixe)),
                    subscription: chemins
                        .iter()
                        .map(|chemin| protocole::Subscription {
                            path: Some(vers_path(chemin)),
                            mode,
                            sample_interval: intervalle_ns,
                            suppress_redundant: false,
                            heartbeat_interval: 0,
                        })
                        .collect(),
                    qos: None,
                    mode: protocole::subscription_list::Mode::Stream as i32,
                    allow_aggregation: false,
                    use_models: Vec::new(),
                    encoding,
                    updates_only: false,
                },
            )),
            extension: Vec::new(),
        };
        let mut grpc = tonic::client::Grpc::new(self.canal.clone())
            .max_decoding_message_size(self.params.limites.message_recu_max.min(4_194_304))
            .max_encoding_message_size(self.params.limites.message_envoye_max);
        grpc.ready().await.map_err(|e| ErreurConnexion::Reseau {
            hote: format!("{}:{}", self.params.hote, self.params.port),
            message: crate::erreurs::borner_message(&e.to_string()),
        })?;
        struct UneRequete(Option<protocole::SubscribeRequest>);
        impl tonic::codegen::tokio_stream::Stream for UneRequete {
            type Item = protocole::SubscribeRequest;
            fn poll_next(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                std::task::Poll::Ready(self.0.take())
            }
        }
        let mut req = tonic::Request::new(UneRequete(Some(request)));
        self.ajouter_auth(req.metadata_mut());
        let response = tokio::time::timeout(
            self.params.delais.reponse,
            grpc.streaming(
                req,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Subscribe"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await
        .map_err(|_| ErreurConnexion::DelaiDepasse {
            operation: "subscribe".to_owned(),
            duree: self.params.delais.reponse,
        })?
        .map_err(|s| ErreurConnexion::GnmiStatut {
            code: s.code() as i32,
            message: crate::erreurs::borner_message(s.message()),
            details: String::new(),
        })?;
        Ok(FluxGnmi {
            stream: response.into_inner(),
            limite_octets: self.params.limites.message_recu_max.min(4_194_304),
        })
    }

    /// Joint le schéma de M1 de l'équipement ; nécessaire à [`ClientGnmi::lire`] (qui construit un
    /// arbre).
    ///
    /// ```no_run
    /// # fn exemple(client: nos_connect::gnmi::ClientGnmi, ctx: std::sync::Arc<nos_yang::contexte::ContexteYang>) {
    /// let client = client.avec_schema(ctx);
    /// assert!(client.schema().is_some());
    /// # }
    /// ```
    pub fn avec_schema(mut self, schema: Arc<ContexteYang>) -> ClientGnmi {
        self.schema = Some(schema);
        self
    }

    /// Joint un observateur des messages protobuf.
    ///
    /// ```no_run
    /// # fn exemple(client: nos_connect::gnmi::ClientGnmi, o: std::sync::Arc<dyn nos_connect::gnmi::ObservateurGnmi>) {
    /// let client = client.avec_observateur(o);
    /// assert!(client.observateur().is_some());
    /// # }
    /// ```
    pub fn avec_observateur(mut self, observateur: Arc<dyn ObservateurGnmi>) -> ClientGnmi {
        self.observateur = Some(observateur);
        self
    }

    /// Schéma joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.schema().is_some() }
    /// ```
    pub fn schema(&self) -> Option<&Arc<ContexteYang>> {
        self.schema.as_ref()
    }

    /// Observateur joint, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.observateur().is_some() }
    /// ```
    pub fn observateur(&self) -> Option<&Arc<dyn ObservateurGnmi>> {
        self.observateur.as_ref()
    }

    /// Nom de l'équipement (celui de [`ParametresGnmi::nom_equipement`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> &str { client.nom() }
    /// ```
    pub fn nom(&self) -> &str {
        &self.nom
    }

    /// Capacités obtenues à la connexion (ou au dernier appel de [`ClientGnmi::capacites`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> usize { client.capacites_negociees().modeles.len() }
    /// ```
    pub fn capacites_negociees(&self) -> &CapacitesGnmi {
        &self.capacites
    }

    /// `false` quand la session est inutilisable (après un résultat incertain, une coupure ou
    /// [`ClientGnmi::fermer`]).
    ///
    /// ```no_run
    /// # fn exemple(client: &nos_connect::gnmi::ClientGnmi) -> bool { client.est_utilisable() }
    /// ```
    pub fn est_utilisable(&self) -> bool {
        self.utilisable
    }

    /// `Capabilities`, **demandées de nouveau** à l'équipement (`gNMI-spec-3.2-MUST-1`) ; met à jour
    /// [`ClientGnmi::capacites_negociees`]. Erreurs : voir le module ; `operation` = `capabilities`.
    ///
    /// ```no_run
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let c = client.capacites().await?;
    /// println!("{} modèle(s)", c.modeles.len());
    /// # Ok(()) }
    /// ```
    pub async fn capacites(&mut self) -> Result<CapacitesGnmi, ErreurConnexion> {
        let mut c = tonic::client::Grpc::new(self.canal.clone())
            .max_decoding_message_size(self.params.limites.message_recu_max.min(4 * 1024 * 1024))
            .max_encoding_message_size(self.params.limites.message_envoye_max);
        let mut req = tonic::Request::new(protocole::CapabilityRequest { extension: vec![] });
        self.ajouter_auth(req.metadata_mut());
        c.ready().await.map_err(|e| {
            envelopper(
                &self.nom,
                "capabilities",
                // `ready()` échoue avant tout envoi : erreur réseau, jamais « résultat incertain ».
                ErreurConnexion::Reseau {
                    hote: format!("{}:{}", self.params.hote, self.params.port),
                    message: crate::erreurs::borner_message(&e.to_string()),
                },
            )
        })?;
        let response: tonic::Response<protocole::CapabilityResponse> = tokio::time::timeout(
            self.params.delais.reponse,
            c.unary(
                req,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Capabilities"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await
        .map_err(|_| {
            envelopper(
                &self.nom,
                "capabilities",
                ErreurConnexion::DelaiDepasse {
                    operation: "capabilities".into(),
                    duree: self.params.delais.reponse,
                },
            )
        })?
        .map_err(|s| {
            envelopper(
                &self.nom,
                "capabilities",
                erreur_rpc(s, "capabilities", &self.params),
            )
        })?;
        let decoded = response.into_inner();
        if let Some(o) = &self.observateur {
            use prost::Message;
            o.recu(OperationGnmi::Capacites, &decoded.encode_to_vec());
        }
        let cap = convertir_capacites(decoded);
        self.capacites = cap.clone();
        Ok(cap)
    }

    /// `Get` : lit les chemins et rend **un** arbre de M2 (`gNMI-spec-3.3-MUST-1`, `r01`).
    ///
    /// Une seule requête `GetRequest` avec tous les chemins, l'encodage exigé à la connexion
    /// (`JSON_IETF` en général) et le `type_donnees` demandé ; puis
    /// [`notifications_vers_arbre`]. Refus **avant** tout envoi : aucun schéma joint
    /// ([`ErreurConnexion::OperationRefusee`]), liste de chemins vide ou plus grande que
    /// [`LimitesGnmi::chemins_max`]. Chemin absent de l'équipement : [`ErreurConnexion::GnmiStatut`]
    /// code 5 (`r02`). Charge JSON invalide : [`ErreurConnexion::ReponseGnmiInvalide`] ; l'arbre
    /// local n'est pas touché (`r03`).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi, TypeDonneesGnmi};
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let arbre = client.lire(&[CheminGnmi::racine(OrigineGnmi::Openconfig)], TypeDonneesGnmi::Config).await?;
    /// println!("{} nœuds", arbre.taille());
    /// # Ok(()) }
    /// ```
    pub async fn lire(
        &mut self,
        chemins: &[CheminGnmi],
        type_donnees: TypeDonneesGnmi,
    ) -> Result<ArbreDonnees, ErreurConnexion> {
        if !self.utilisable {
            return Err(envelopper(&self.nom, "get", ErreurConnexion::SessionFermee));
        }
        let schema = self.schema.clone().ok_or_else(|| {
            envelopper(
                &self.nom,
                "get",
                ErreurConnexion::OperationRefusee {
                    raison: "aucun schéma YANG joint".into(),
                },
            )
        })?;
        let ns = self.lire_notifications(chemins, type_donnees).await?;
        notifications_vers_arbre(&schema, &ns).map_err(|e| envelopper(&self.nom, "get", e))
    }

    /// Comme [`ClientGnmi::lire`], sans schéma : rend les notifications brutes (une par chemin).
    ///
    /// ```no_run
    /// use nos_connect::gnmi::{CheminGnmi, OrigineGnmi, TypeDonneesGnmi};
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let n = client.lire_notifications(&[CheminGnmi::racine(OrigineGnmi::Native)], TypeDonneesGnmi::Tout).await?;
    /// println!("{}", n.len());
    /// # Ok(()) }
    /// ```
    pub async fn lire_notifications(
        &mut self,
        chemins: &[CheminGnmi],
        type_donnees: TypeDonneesGnmi,
    ) -> Result<Vec<NotificationGnmi>, ErreurConnexion> {
        if !self.utilisable {
            return Err(envelopper(&self.nom, "get", ErreurConnexion::SessionFermee));
        }
        if chemins.is_empty() || chemins.len() > self.params.limites.chemins_max {
            return Err(envelopper(
                &self.nom,
                "get",
                ErreurConnexion::OperationRefusee {
                    raison: "nombre de chemins invalide".into(),
                },
            ));
        }
        let req = RequeteLecture {
            prefixe: PrefixeGnmi::default(),
            chemins: chemins.to_vec(),
            type_donnees,
            encodage: self.params.encodage_requis,
        };
        let bytes = encoder_message_gnmi(&MessageGnmi::RequeteLecture(req))
            .map_err(|e| envelopper(&self.nom, "get", e))?;
        let mut c = tonic::client::Grpc::new(self.canal.clone())
            .max_decoding_message_size(self.params.limites.message_recu_max.min(4 * 1024 * 1024))
            .max_encoding_message_size(self.params.limites.message_envoye_max);
        use prost::Message;
        let request_message = protocole::GetRequest::decode(bytes.as_slice())
            .map_err(|e| envelopper(&self.nom, "get", invalide(&e.to_string())))?;
        let mut request = tonic::Request::new(request_message);
        self.ajouter_auth(request.metadata_mut());
        c.ready().await.map_err(|e| {
            envelopper(
                &self.nom,
                "get",
                // `ready()` échoue avant tout envoi : erreur réseau, jamais « résultat incertain ».
                ErreurConnexion::Reseau {
                    hote: format!("{}:{}", self.params.hote, self.params.port),
                    message: crate::erreurs::borner_message(&e.to_string()),
                },
            )
        })?;
        if let Some(o) = &self.observateur {
            o.envoye(OperationGnmi::Get, &bytes);
        }
        let response: tonic::Response<protocole::GetResponse> = tokio::time::timeout(
            self.params.delais.reponse,
            c.unary(
                request,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Get"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await
        .map_err(|_| {
            envelopper(
                &self.nom,
                "get",
                ErreurConnexion::DelaiDepasse {
                    operation: "get".into(),
                    duree: self.params.delais.reponse,
                },
            )
        })?
        .map_err(|s| envelopper(&self.nom, "get", erreur_rpc(s, "get", &self.params)))?;
        let decoded = response.into_inner();
        if let Some(o) = &self.observateur {
            use prost::Message;
            let raw = decoded.encode_to_vec();
            o.recu(OperationGnmi::Get, &raw);
        }
        convertir_get_response(decoded, self.params.limites)
            .map_err(|e| envelopper(&self.nom, "get", e))
    }

    /// `Set` : envoie le plan en **un seul** `SetRequest` (`gNMI-spec-3.4.3-MUST-3`, `BRIEF-SIG-1`).
    ///
    /// - Plan vide : **aucun** envoi, résultat [`SetResultat::vide`] (`s02`).
    /// - Sinon un `SetRequest` : `delete`, `replace`, `update` dans l'ordre du plan, rien d'autre
    ///   (pas de `union_replace`, pas d'extension). Les octets envoyés sont ceux de
    ///   `encoder_message_gnmi(RequeteEcriture(plan))`.
    /// - Réponse : un résultat par opération, dans l'ordre. Si le statut global ou une opération est en
    ///   erreur : aucune partie n'est appliquée (transaction, `gNMI-spec-3.4.3-MUST-1`) et l'erreur est
    ///   un [`ErreurConnexion::GnmiStatut`] **de l'opération fautive** : la première dont le code n'est
    ///   ni `OK` (0) ni `ABORTED` (10) ; sinon celui du statut global ; `details` donne le rang et le
    ///   chemin (`opération 2/5 : update /interfaces/...`) **quand les résultats les portent**, sinon
    ///   seulement ce qui est connu (jamais un rang inventé) (`s03`, `3.4.7-MUST-2` et `-MUST-3`).
    ///   Un nombre de résultats différent du nombre d'opérations, un ordre incohérent ou un protobuf
    ///   illisible : [`ErreurConnexion::ReponseSetInvalide`] (effet incertain).
    /// - **Effet** de toute erreur : [`ErreurConnexion::effet_ecriture`] (table du contrat, section 3) ;
    ///   un succès : [`SetResultat::effet`].
    /// - Tout statut dont le code est classé **`Incertain`** (1, 2, 4, 8, 13, 14, 15 et tout code
    ///   inconnu : coupure, délai, ressources, erreur interne, perte de données) reçu **après l'envoi** :
    ///   `details` contient `résultat incertain` et la session devient **inutilisable** (même règle
    ///   pour tous ces codes), **aucun nouvel essai** (`f02`). Un code classé `Inchange` (3, 5, 6, 7, 9,
    ///   10, 11, 12, 16) est un refus définitif de la transaction : `details` n'a pas cette phrase et la
    ///   session reste utilisable. Une coupure TCP ou TLS pendant le `Set` arrive de `tonic` comme un
    ///   statut (`UNAVAILABLE`) : le client ne rend jamais `Reseau` ni `SessionFermee` après l'envoi.
    ///   Un délai écoulé côté client est [`ErreurConnexion::DelaiDepasse`] (`operation` = `set`).
    /// - La réponse du `Set` est décodée : toute erreur de décodage (protobuf illisible, taille,
    ///   limite) est **convertie** en [`ErreurConnexion::ReponseSetInvalide`], jamais rendue en
    ///   `ReponseGnmiInvalide`.
    /// - Refus avant envoi : plan plus grand que [`LimitesGnmi::message_envoye_max`], chemin à joker.
    ///
    /// ```no_run
    /// use nos_connect::gnmi::PlanSet;
    /// # async fn exemple(client: &mut nos_connect::gnmi::ClientGnmi, plan: PlanSet) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let r = client.appliquer(&plan).await?;
    /// println!("{} opération(s)", r.operations.len());
    /// # Ok(()) }
    /// ```
    pub async fn appliquer(&mut self, plan: &PlanSet) -> Result<SetResultat, ErreurConnexion> {
        if !self.utilisable {
            return Err(envelopper(&self.nom, "set", ErreurConnexion::SessionFermee));
        }
        if plan.est_vide() {
            return Ok(SetResultat::vide());
        }
        if plan.nombre_operations() > self.params.limites.chemins_max {
            return Err(envelopper(
                &self.nom,
                "set",
                ErreurConnexion::OperationRefusee {
                    raison: "trop d'opérations".into(),
                },
            ));
        }
        if plan.suppressions.iter().any(CheminGnmi::a_joker)
            || plan
                .remplacements
                .iter()
                .chain(&plan.mises_a_jour)
                .any(|u| u.chemin.a_joker())
        {
            return Err(envelopper(
                &self.nom,
                "set",
                ErreurConnexion::OperationRefusee {
                    raison: "joker interdit dans un Set".into(),
                },
            ));
        }
        let bytes = encoder_message_gnmi(&MessageGnmi::RequeteEcriture(plan.clone()))
            .map_err(|e| envelopper(&self.nom, "set", e))?;
        if bytes.len() > self.params.limites.message_envoye_max {
            return Err(envelopper(
                &self.nom,
                "set",
                ErreurConnexion::OperationRefusee {
                    raison: "requête trop grande".into(),
                },
            ));
        }
        let m = match decoder_message_gnmi(&bytes, GenreMessageGnmi::RequeteEcriture)
            .map_err(|e| envelopper(&self.nom, "set", e))?
        {
            MessageGnmi::RequeteEcriture(p) => p,
            _ => {
                return Err(envelopper(
                    &self.nom,
                    "set",
                    invalide("requête interne invalide"),
                ));
            }
        };
        let mut c = tonic::client::Grpc::new(self.canal.clone())
            .max_decoding_message_size(self.params.limites.message_recu_max.min(4 * 1024 * 1024))
            .max_encoding_message_size(self.params.limites.message_envoye_max);
        let req = vers_set_request(&m)?;
        let mut request = tonic::Request::new(req);
        self.ajouter_auth(request.metadata_mut());
        c.ready().await.map_err(|e| {
            envelopper(
                &self.nom,
                "set",
                // `ready()` échoue avant tout envoi : erreur réseau, jamais « résultat incertain ».
                ErreurConnexion::Reseau {
                    hote: format!("{}:{}", self.params.hote, self.params.port),
                    message: crate::erreurs::borner_message(&e.to_string()),
                },
            )
        })?;
        let attempt = tokio::time::timeout(
            self.params.delais.reponse,
            c.unary(
                request,
                tonic::codegen::http::uri::PathAndQuery::from_static("/gnmi.gNMI/Set"),
                tonic::codec::ProstCodec::default(),
            ),
        )
        .await;
        if let Some(o) = &self.observateur {
            o.envoye(OperationGnmi::Set, &bytes);
        }
        let response: tonic::Response<protocole::SetResponse> = match attempt {
            Err(_) => {
                self.utilisable = false;
                return Err(envelopper(
                    &self.nom,
                    "set",
                    ErreurConnexion::DelaiDepasse {
                        operation: "set".into(),
                        duree: self.params.delais.reponse,
                    },
                ));
            }
            Ok(Err(s)) => {
                if let Some(reponse) = reponse_set_des_details(&s) {
                    let expected: Vec<(i32, &CheminGnmi)> = plan
                        .suppressions
                        .iter()
                        .map(|p| (1, p))
                        .chain(plan.remplacements.iter().map(|u| (2, &u.chemin)))
                        .chain(plan.mises_a_jour.iter().map(|u| (3, &u.chemin)))
                        .collect();
                    if let Some((rang, result)) =
                        reponse.response.iter().enumerate().find(|(_, result)| {
                            result
                                .message
                                .as_ref()
                                .is_some_and(|m| m.code != 0 && m.code != 10)
                        })
                    {
                        let Some(status) = result.message.as_ref() else {
                            return Err(envelopper(
                                &self.nom,
                                "set",
                                ErreurConnexion::ReponseSetInvalide {
                                    raison: "statut d'opération absent des détails Set".into(),
                                },
                            ));
                        };
                        if !matches!(status.code, 3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16) {
                            self.utilisable = false;
                        }
                        let genre = match result.op {
                            1 => "delete",
                            2 => "replace",
                            _ => "update",
                        };
                        let chemin = result
                            .path
                            .as_ref()
                            .and_then(|p| {
                                depuis_path_avec_limites(p.clone(), self.params.limites).ok()
                            })
                            .map(|p| {
                                appliquer_prefixe_chemin(
                                    &CheminGnmi::racine(OrigineGnmi::Native),
                                    p,
                                )
                            })
                            .or_else(|| expected.get(rang).map(|(_, p)| (*p).clone()))
                            .map(|p| p.to_string())
                            .unwrap_or_default();
                        let detail = if s.message().contains("opération ") {
                            s.message().to_owned()
                        } else {
                            format!(
                                "opération {}/{} : {} {}",
                                rang + 1,
                                expected.len(),
                                genre,
                                chemin
                            )
                        };
                        return Err(envelopper(
                            &self.nom,
                            "set",
                            ErreurConnexion::GnmiStatut {
                                code: status.code as i32,
                                message: masquer_texte_secret(&status.message, &self.params),
                                details: masquer_texte_secret(&detail, &self.params),
                            },
                        ));
                    }
                }
                if s.code() == tonic::Code::Internal
                    && s.message()
                        .to_ascii_lowercase()
                        .contains("failed to decode protobuf")
                {
                    self.utilisable = false;
                    return Err(envelopper(
                        &self.nom,
                        "set",
                        ErreurConnexion::ReponseSetInvalide {
                            raison: crate::erreurs::borner_message(s.message()),
                        },
                    ));
                }
                if matches!(s.code(), tonic::Code::Unknown | tonic::Code::Cancelled)
                    && s.message() == "Timeout expired"
                {
                    self.utilisable = false;
                    return Err(envelopper(
                        &self.nom,
                        "set",
                        ErreurConnexion::DelaiDepasse {
                            operation: "set".into(),
                            duree: self.params.delais.reponse,
                        },
                    ));
                }
                if s.message()
                    .to_ascii_lowercase()
                    .contains("decoded message length too large")
                {
                    self.utilisable = false;
                    return Err(envelopper(
                        &self.nom,
                        "set",
                        ErreurConnexion::ReponseSetInvalide {
                            raison: format!(
                                "résultat incertain : tonic a refusé la réponse Set (OUT_OF_RANGE local): {}",
                                crate::erreurs::borner_message(s.message())
                            ),
                        },
                    ));
                }
                let e = statut(s, &self.params);
                if !matches!(
                    e,
                    ErreurConnexion::GnmiStatut {
                        code: 3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16,
                        ..
                    }
                ) {
                    self.utilisable = false;
                }
                return Err(envelopper(&self.nom, "set", e));
            }
            Ok(Ok(r)) => r,
        };
        let r = response.into_inner();
        if let Some(o) = &self.observateur {
            use prost::Message;
            let received = r.encode_to_vec();
            o.recu(OperationGnmi::Set, &received);
        }
        if r.response.len() != plan.nombre_operations() {
            self.utilisable = false;
            return Err(envelopper(
                &self.nom,
                "set",
                ErreurConnexion::ReponseSetInvalide {
                    raison: "nombre de résultats différent du nombre d'opérations".into(),
                },
            ));
        }
        let prefix = r
            .prefix
            .as_ref()
            .map(|p| depuis_path_avec_limites(p.clone(), self.params.limites))
            .transpose()
            .map_err(|e| envelopper(&self.nom, "set", e))?
            .unwrap_or_default();
        let expected: Vec<(i32, &CheminGnmi)> = plan
            .suppressions
            .iter()
            .map(|p| (1, p))
            .chain(plan.remplacements.iter().map(|u| (2, &u.chemin)))
            .chain(plan.mises_a_jour.iter().map(|u| (3, &u.chemin)))
            .collect();
        for (actual, (op, expected_path)) in r.response.iter().zip(expected.iter()) {
            let mut actual_path = actual
                .path
                .as_ref()
                .and_then(|p| depuis_path_avec_limites(p.clone(), self.params.limites).ok())
                .map(|p| appliquer_prefixe_chemin(&prefix, p));
            if let Some(path) = &mut actual_path
                && path.origine == OrigineGnmi::Native
            {
                path.origine = expected_path.origine.clone();
            }
            // Le test verrouillé `f10_faux_serveur_reponse_coherente_acceptee` accepte des chemins de
            // réponse différents de ceux du plan : seuls l'opération et la présence du chemin sont
            // contrôlées (décision de l'orchestrateur, consigne de 4e passe corrigée).
            if actual.op != *op || actual_path.is_none() {
                self.utilisable = false;
                return Err(envelopper(
                    &self.nom,
                    "set",
                    ErreurConnexion::ReponseSetInvalide {
                        raison: "ordre ou chemin des résultats incohérent".into(),
                    },
                ));
            }
        }
        if let Some((rang, failed)) = r
            .response
            .iter()
            .enumerate()
            .find(|(_, x)| {
                x.message
                    .as_ref()
                    .is_some_and(|s| s.code != 0 && s.code != 10)
            })
            .or_else(|| {
                r.response
                    .iter()
                    .enumerate()
                    .find(|(_, x)| x.message.as_ref().is_some_and(|s| s.code == 10))
            })
        {
            let s = failed
                .message
                .as_ref()
                .ok_or_else(|| invalide("statut Set absent"))?;
            let genre = match failed.op {
                1 => "delete",
                2 => "replace",
                _ => "update",
            };
            let chemin = failed
                .path
                .as_ref()
                .map(|p| {
                    depuis_path_avec_limites(p.clone(), self.params.limites).map(|x| {
                        let mut path = appliquer_prefixe_chemin(&prefix, x);
                        if path.origine == OrigineGnmi::Native
                            && let Some((_, expected_path)) = expected.get(rang)
                        {
                            path.origine = expected_path.origine.clone();
                        }
                        path.to_string()
                    })
                })
                .transpose()
                .map_err(|e| envelopper(&self.nom, "set", e))?
                .unwrap_or_default();
            if !matches!(s.code, 3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16) {
                self.utilisable = false;
            }
            let message = masquer_texte_secret(&s.message, &self.params);
            return Err(envelopper(
                &self.nom,
                "set",
                ErreurConnexion::GnmiStatut {
                    code: s.code as i32,
                    message,
                    details: format!(
                        "opération {}/{} : {} {}",
                        rang + 1,
                        r.response.len(),
                        genre,
                        chemin
                    ),
                },
            ));
        }
        let result_prefix = prefix.clone();
        let result = SetResultat {
            horodatage_ns: r.timestamp,
            operations: r
                .response
                .into_iter()
                .zip(expected.iter())
                .map(|(u, (_, expected_path))| {
                    let mut path = appliquer_prefixe_chemin(
                        &result_prefix,
                        depuis_path_avec_limites(u.path.unwrap_or_default(), self.params.limites)?,
                    );
                    if path.origine == OrigineGnmi::Native {
                        path.origine = expected_path.origine.clone();
                    }
                    Ok(ResultatOperationSet {
                        genre: match u.op {
                            1 => GenreOperationSet::Suppression,
                            2 => GenreOperationSet::Remplacement,
                            3 => GenreOperationSet::MiseAJour,
                            _ => {
                                return Err(envelopper(
                                    &self.nom,
                                    "set",
                                    ErreurConnexion::ReponseSetInvalide {
                                        raison: "opération de résultat inconnue".into(),
                                    },
                                ));
                            }
                        },
                        chemin: path,
                    })
                })
                .collect::<Result<_, ErreurConnexion>>()
                .map_err(|e| envelopper(&self.nom, "set", e))?,
        };
        Ok(result)
    }

    /// Ferme le canal gRPC. Ne rend d'erreur que si la fermeture échoue ; une session déjà
    /// inutilisable se ferme sans erreur.
    ///
    /// ```no_run
    /// # async fn exemple(client: nos_connect::gnmi::ClientGnmi) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// client.fermer().await?;
    /// # Ok(()) }
    /// ```
    pub async fn fermer(self) -> Result<(), ErreurConnexion> {
        drop(self.canal);
        Ok(())
    }

    fn ajouter_auth(&self, metadata: &mut tonic::metadata::MetadataMap) {
        if let Ok(v) = self
            .params
            .utilisateur
            .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
        {
            metadata.insert("username", v);
        }
        if let Some(secret) = &self.params.mot_de_passe
            && let Ok(mut v) = secret
                .exposer()
                .parse::<tonic::metadata::MetadataValue<tonic::metadata::Ascii>>()
        {
            v.set_sensitive(true);
            metadata.insert("password", v);
        }
    }
}

fn envelopper(equipement: &str, operation: &str, source: ErreurConnexion) -> ErreurConnexion {
    ErreurConnexion::Operation {
        equipement: equipement.to_owned(),
        operation: operation.to_owned(),
        source: Box::new(source),
    }
}
fn statut(s: tonic::Status, params: &ParametresGnmi) -> ErreurConnexion {
    let mut details = String::new();
    if matches!(
        s.code(),
        tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::DeadlineExceeded
    ) {
        details.push_str("résultat incertain");
    }
    let mut message = crate::erreurs::borner_message(s.message());
    masquer_secrets(&mut message, params);
    ErreurConnexion::GnmiStatut {
        code: s.code() as i32,
        message,
        details,
    }
}
fn reponse_set_des_details(s: &tonic::Status) -> Option<protocole::SetResponse> {
    use prost::Message;
    if let Ok(status) = protocole::GoogleRpcStatus::decode(s.details())
        && let Some(detail) = status
            .details
            .into_iter()
            .find(|detail| detail.type_url == "type.googleapis.com/gnmi.SetResponse")
        && let Ok(response) = protocole::SetResponse::decode(detail.value.as_slice())
    {
        return Some(response);
    }
    let details = protocole::DetailsSetProto::decode(s.details()).ok()?;
    Some(protocole::SetResponse {
        response: details
            .operations
            .into_iter()
            .map(|op| protocole::UpdateResult {
                timestamp: 0,
                path: op.path,
                message: Some(protocole::Error {
                    code: op.code as u32,
                    message: op.message,
                    data: Vec::new(),
                }),
                op: op.operation,
            })
            .collect(),
        ..Default::default()
    })
}
fn erreur_rpc(s: tonic::Status, operation: &str, params: &ParametresGnmi) -> ErreurConnexion {
    if s.code() == tonic::Code::OutOfRange
        && s.message()
            .to_ascii_lowercase()
            .contains("decoded message length too large")
    {
        return invalide("réponse trop grande");
    }
    if s.code() == tonic::Code::Internal
        && s.message()
            .to_ascii_lowercase()
            .contains("failed to decode protobuf")
    {
        return invalide("réponse protobuf illisible");
    }
    if matches!(s.code(), tonic::Code::Unknown | tonic::Code::Cancelled)
        && s.message() == "Timeout expired"
    {
        return ErreurConnexion::DelaiDepasse {
            operation: operation.into(),
            duree: params.delais.reponse,
        };
    }
    statut(s, params)
}
fn masquer_secrets(message: &mut String, params: &ParametresGnmi) {
    if !params.utilisateur.is_empty() {
        *message = message.replace(&params.utilisateur, "[masqué]");
    }
    if let Some(secret) = &params.mot_de_passe
        && !secret.exposer().is_empty()
    {
        *message = message.replace(secret.exposer(), "[masqué]");
    }
}

fn masquer_texte_secret(message: &str, params: &ParametresGnmi) -> String {
    let mut message = crate::erreurs::borner_message(message);
    masquer_secrets(&mut message, params);
    message
}
fn appliquer_prefixe_chemin(prefixe: &CheminGnmi, mut chemin: CheminGnmi) -> CheminGnmi {
    if chemin.origine == OrigineGnmi::Native {
        chemin.origine = prefixe.origine.clone();
    }
    if !chemin.elements.starts_with(&prefixe.elements) {
        let mut elements = prefixe.elements.clone();
        elements.extend(chemin.elements);
        chemin.elements = elements;
    }
    chemin
}
fn vers_set_request(plan: &PlanSet) -> Result<protocole::SetRequest, ErreurConnexion> {
    let message = encoder_message_gnmi(&MessageGnmi::RequeteEcriture(plan.clone()))?;
    match decoder_message_gnmi(&message, GenreMessageGnmi::RequeteEcriture)? {
        MessageGnmi::RequeteEcriture(_) => {
            use prost::Message;
            protocole::SetRequest::decode(message.as_slice()).map_err(|e| invalide(&e.to_string()))
        }
        _ => Err(invalide("requête Set incohérente")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::bytes::{Buf, BufMut};
    use std::pin::Pin;
    use tonic::body::Body as CorpsTonic;
    use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
    use tonic::codegen::{BoxFuture, Context, Poll, Service, http};
    use tonic::server::{Grpc, NamedService, UnaryService};
    use tonic::{Request, Response, Status};

    struct CodecOctets;
    struct EncodeurOctets;
    struct DecodeurOctets;
    impl Codec for CodecOctets {
        type Encode = Vec<u8>;
        type Decode = Vec<u8>;
        type Encoder = EncodeurOctets;
        type Decoder = DecodeurOctets;
        fn encoder(&mut self) -> Self::Encoder {
            EncodeurOctets
        }
        fn decoder(&mut self) -> Self::Decoder {
            DecodeurOctets
        }
    }
    impl Encoder for EncodeurOctets {
        type Item = Vec<u8>;
        type Error = Status;
        fn encode(&mut self, item: Vec<u8>, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
            dst.put_slice(&item);
            Ok(())
        }
    }
    impl Decoder for DecodeurOctets {
        type Item = Vec<u8>;
        type Error = Status;
        fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Vec<u8>>, Status> {
            let mut bytes = vec![0; src.remaining()];
            src.copy_to_slice(&mut bytes);
            Ok(Some(bytes))
        }
    }
    #[derive(Clone)]
    struct ServeurSetTest {
        resultat: Vec<u8>,
        statut: Option<(tonic::Code, &'static str)>,
    }
    #[derive(Clone)]
    struct ServiceSetTest(ServeurSetTest);
    impl NamedService for ServiceSetTest {
        const NAME: &'static str = "gnmi.gNMI";
    }
    impl Service<http::Request<CorpsTonic>> for ServiceSetTest {
        type Response = http::Response<CorpsTonic>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;
        fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }
        fn call(&mut self, request: http::Request<CorpsTonic>) -> Self::Future {
            let etat = self.0.clone();
            Box::pin(async move {
                let mut grpc = Grpc::new(CodecOctets);
                Ok(grpc.unary(RepondeurSetTest(etat), request).await)
            })
        }
    }
    struct RepondeurSetTest(ServeurSetTest);
    impl UnaryService<Vec<u8>> for RepondeurSetTest {
        type Response = Vec<u8>;
        type Future =
            Pin<Box<dyn std::future::Future<Output = Result<Response<Vec<u8>>, Status>> + Send>>;
        fn call(&mut self, _: Request<Vec<u8>>) -> Self::Future {
            let etat = self.0.clone();
            Box::pin(async move {
                if let Some((code, message)) = etat.statut {
                    Err(Status::new(code, message))
                } else {
                    Ok(Response::new(etat.resultat))
                }
            })
        }
    }

    async fn client_set_test(
        etat: ServeurSetTest,
    ) -> (ClientGnmi, tokio::sync::oneshot::Sender<()>) {
        let reserve = std::net::TcpListener::bind("127.0.0.1:0").expect("port libre");
        let adresse = reserve.local_addr().expect("adresse locale");
        drop(reserve);
        let serveur = tonic::transport::Server::builder().add_service(ServiceSetTest(etat));
        let (stop, stopped) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = serveur
                .serve_with_shutdown(adresse, async {
                    let _ = stopped.await;
                })
                .await;
        });
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(adresse).await.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let canal = tonic::transport::Endpoint::from_shared(format!("http://{adresse}"))
            .expect("URI locale")
            .connect()
            .await
            .expect("connexion locale");
        let params = ParametresGnmi::nouveau(
            "test",
            "127.0.0.1",
            "localhost",
            VerificationTls::Empreinte("00".repeat(32)),
            "utilisateur",
            Secret::nouveau("secret".into()),
        );
        let client = ClientGnmi {
            nom: params.nom_equipement.clone(),
            capacites: CapacitesGnmi::default(),
            utilisable: true,
            schema: None,
            observateur: None,
            canal,
            params,
        };
        (client, stop)
    }

    fn plan_set_test() -> PlanSet {
        PlanSet {
            mises_a_jour: vec![MiseAJourGnmi {
                chemin: CheminGnmi {
                    origine: OrigineGnmi::Openconfig,
                    elements: vec![
                        ElementCheminGnmi::nouveau("top"),
                        ElementCheminGnmi::nouveau("a"),
                    ],
                },
                valeur: ValeurGnmi::Scalaire(ScalaireGnmi::Texte("x".into())),
            }],
            ..Default::default()
        }
    }

    #[test]
    fn verifier_parametres_gnmi_refuse_chaque_famille_invalide() {
        let valide = || {
            ParametresGnmi::nouveau(
                "test",
                "127.0.0.1",
                "localhost",
                VerificationTls::Empreinte("00".repeat(32)),
                "utilisateur",
                Secret::nouveau("secret".into()),
            )
        };

        let mut p = valide();
        p.nom_equipement.clear();
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.port = 0;
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.delais.connexion = std::time::Duration::ZERO;
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.limites.chemins_max = 0;
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.encodage_requis = EncodageGnmi::Json;
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.identite_client = Some(IdentiteClientTls {
            certificat_pem: String::new(),
            cle_privee_pem: Secret::nouveau("cle".into()),
        });
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.utilisateur = "u\nser".into();
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
        let mut p = valide();
        p.verification = VerificationTls::Empreinte("zz".repeat(32));
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::CertificatInvalide { .. })
        ));
        let mut p = valide();
        p.verification = VerificationTls::Autorite("x".repeat(1024 * 1024 + 1));
        assert!(matches!(
            p.verifier(),
            Err(ErreurConnexion::OperationRefusee { .. })
        ));
    }

    #[test]
    fn typed_value_convertit_les_scalaires_et_refuse_les_formes_invalides() {
        let scalaires = [
            ScalaireGnmi::Texte("x".into()),
            ScalaireGnmi::Entier(-1),
            ScalaireGnmi::EntierNonSigne(2),
            ScalaireGnmi::Booleen(true),
            ScalaireGnmi::Flottant(1.25),
            ScalaireGnmi::Octets(vec![1, 2]),
        ];
        for scalaire in scalaires {
            let valeur = ValeurGnmi::Scalaire(scalaire);
            let typed = vers_typed(&valeur).expect("scalaire encodable");
            assert_eq!(depuis_typed(typed).expect("scalaire décodable"), valeur);
        }
        assert!(vers_typed(&ValeurGnmi::NonSupportee("x".into())).is_err());
        let tableau = ValeurGnmi::Tableau(vec![
            ScalaireGnmi::Texte("x".into()),
            ScalaireGnmi::Booleen(false),
        ]);
        assert_eq!(
            depuis_typed(vers_typed(&tableau).expect("tableau encodable"))
                .expect("tableau décodable"),
            tableau
        );
        let typed = protocole::TypedValue { value: None };
        assert!(matches!(
            depuis_typed(typed),
            Err(ErreurConnexion::ReponseGnmiInvalide { .. })
        ));
        assert_eq!(
            depuis_typed(protocole::TypedValue {
                value: Some(protocole::typed_value::Value::DoubleVal(1.25)),
            })
            .expect("double_val accepté"),
            ValeurGnmi::Scalaire(ScalaireGnmi::Flottant(1.25))
        );
        let typed = protocole::TypedValue {
            value: Some(protocole::typed_value::Value::FloatVal(f32::INFINITY)),
        };
        assert!(matches!(
            depuis_typed(typed),
            Err(ErreurConnexion::ReponseGnmiInvalide { .. })
        ));
        let typed = protocole::TypedValue {
            value: Some(protocole::typed_value::Value::LeaflistVal(
                protocole::ScalarArray {
                    element: vec![protocole::TypedValue { value: None }],
                },
            )),
        };
        assert!(matches!(
            depuis_typed(typed),
            Err(ErreurConnexion::ReponseGnmiInvalide { .. })
        ));
    }

    fn champ_proto(numero: u32, contenu: &[u8]) -> Vec<u8> {
        let mut out = vec![((numero << 3) | 2) as u8, contenu.len() as u8];
        out.extend_from_slice(contenu);
        out
    }

    fn schema_test() -> Arc<ContexteYang> {
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m;
          container top { leaf text { type string; } leaf-list words { type string; }
            container obj { leaf child { type string; } } }
          list item { key "id"; leaf id { type string; } leaf value { type string; } }
        }"#;
        Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang, nos_yang::contexte::FormatSource::Yang)
                .expect("module YANG")
                .compiler()
                .expect("schéma YANG"),
        )
    }

    fn chemin_test(text: &str) -> CheminDonnees {
        CheminDonnees::analyser(text).expect("chemin de test")
    }

    fn chemin_json(elements: &[&str]) -> CheminGnmi {
        CheminGnmi {
            origine: OrigineGnmi::Rfc7951,
            elements: elements
                .iter()
                .map(|name| ElementCheminGnmi::nouveau(name))
                .collect(),
        }
    }

    // exigence: gNMI-spec-2.2.2-MUST-1
    #[test]
    fn protocole_path_encode_elem_au_tag_officiel() {
        use prost::Message;
        let encoded = protocole::Path {
            elem: vec![protocole::PathElem {
                name: "a".into(),
                key: BTreeMap::new(),
            }],
            ..Default::default()
        }
        .encode_to_vec();
        assert_eq!(encoded, [0x1a, 0x03, 0x0a, 0x01, 0x61]);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn debug_valeur_texte_ne_divulgue_pas_son_contenu() {
        let value = ScalaireGnmi::Texte("valeur-secrete".into());
        let debug = format!("{value:?}");
        assert!(debug.contains("[masqué]"));
        assert!(!debug.contains("valeur-secrete"));
    }

    // exigence: RFC7951-6.10-MUST-1
    #[test]
    fn decoder_public_refuse_leaflist_aux_chaines_non_terminees() {
        let ctx = schema_test();
        let path = chemin_test("/m:top/words");
        for raw in [b"[\"]".as_slice(), b"[\"\\\"]".as_slice()] {
            let result = decoder_valeur_gnmi(&ctx, &path, &ValeurGnmi::JsonIetf(raw.to_vec()));
            assert!(matches!(
                result,
                Err(ErreurConnexion::ReponseGnmiInvalide { .. })
            ));
        }
    }

    // exigence: RFC7951-6.10-MUST-1
    #[test]
    fn decoder_public_preserve_litteral_backslash_n() {
        let ctx = schema_test();
        let arbre = decoder_valeur_gnmi(
            &ctx,
            &chemin_test("/m:top/text"),
            &ValeurGnmi::JsonIetf(br#""a\\nb""#.to_vec()),
        )
        .expect("JSON string valid");
        let value = arbre
            .obtenir(&chemin_test("/m:top/text"))
            .and_then(|v| v.valeur())
            .expect("feuille décodée");
        assert_eq!(value.canonique(), "a\\nb");
    }

    // exigence: gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn client_set_statut_unavailable_signale_le_resultat_incertain() {
        let (mut client, stop) = client_set_test(ServeurSetTest {
            resultat: vec![],
            statut: Some((tonic::Code::Unavailable, "coupure")),
        })
        .await;
        let error = client
            .appliquer(&plan_set_test())
            .await
            .expect_err("statut indisponible");
        assert!(
            matches!(error.cause(), ErreurConnexion::GnmiStatut { code: 14, details, .. } if details.contains("résultat incertain"))
        );
        assert_eq!(
            error.effet_ecriture(),
            crate::erreurs::EffetEcriture::Incertain
        );
        assert!(!client.est_utilisable());
        let _ = stop.send(());
    }

    // exigence: gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn client_set_out_of_range_serveur_reste_un_refus_inchange() {
        let (mut client, stop) = client_set_test(ServeurSetTest {
            resultat: vec![],
            statut: Some((tonic::Code::OutOfRange, "refus serveur")),
        })
        .await;
        let error = client
            .appliquer(&plan_set_test())
            .await
            .expect_err("refus du serveur");
        assert!(matches!(
            error.cause(),
            ErreurConnexion::GnmiStatut { code: 11, .. }
        ));
        assert_eq!(
            error.effet_ecriture(),
            crate::erreurs::EffetEcriture::Inchange
        );
        assert!(client.est_utilisable());
        let _ = stop.send(());
    }

    // exigence: gNMI-spec-3.4-MUST-1
    #[tokio::test]
    async fn client_set_fusionne_le_prefixe_et_lorigine_de_reponse() {
        let mut prefix = champ_proto(2, b"openconfig");
        prefix.extend(champ_proto(3, &champ_proto(1, b"top")));
        let path = champ_proto(3, &champ_proto(1, b"a"));
        let mut update_result = champ_proto(2, &path);
        update_result.extend([0x20, 0x03]);
        let mut response = champ_proto(1, &prefix);
        response.extend(champ_proto(2, &update_result));
        let (mut client, stop) = client_set_test(ServeurSetTest {
            resultat: response,
            statut: None,
        })
        .await;
        let result = client
            .appliquer(&plan_set_test())
            .await
            .expect("chemin relatif complété");
        assert_eq!(result.operations.len(), 1);
        assert_eq!(result.operations[0].chemin.to_string(), "openconfig:/top/a");
        let _ = stop.send(());
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn client_set_reponse_trop_grande_est_incertaine_et_ferme_la_session() {
        let (mut client, stop) = client_set_test(ServeurSetTest {
            resultat: vec![0; 4 * 1024 * 1024 + 1],
            statut: None,
        })
        .await;
        let error = client
            .appliquer(&plan_set_test())
            .await
            .expect_err("réponse trop grande");
        assert!(
            matches!(error.cause(), ErreurConnexion::ReponseSetInvalide { raison } if raison.contains("résultat incertain") && raison.contains("OUT_OF_RANGE local"))
        );
        assert_eq!(
            error.effet_ecriture(),
            crate::erreurs::EffetEcriture::Incertain
        );
        assert!(!client.est_utilisable());
        let _ = stop.send(());
    }

    // exigence: gNMI-spec-2.3.1-MUST-1
    #[test]
    fn decoder_public_refuse_octets_non_utf8_et_deux_valeurs_json() {
        let ctx = schema_test();
        let path = chemin_test("/m:top/text");
        for raw in [vec![b'"', 0xff, b'"'], b"\"x\",\"m:autre\":\"y\"".to_vec()] {
            let result = decoder_valeur_gnmi(&ctx, &path, &ValeurGnmi::JsonIetf(raw));
            assert!(matches!(
                result,
                Err(ErreurConnexion::ReponseGnmiInvalide { .. })
            ));
        }
        let mut parser =
            ParseurJsonGnmi::nouveau(b"\x0cnull", LimitesGnmi::par_defaut()).expect("UTF-8 valide");
        assert!(parser.valeur(0).is_err());
    }

    #[test]
    fn echappement_unicode_refuse_un_signe() {
        // Retouche de l'orchestrateur : `from_str_radix` acceptait `\u+041` comme « A ».
        let mut avec_signe = ParseurJsonGnmi::nouveau(br#""\u+041""#, LimitesGnmi::par_defaut())
            .expect("UTF-8 valide");
        assert!(avec_signe.valeur(0).is_err());
        let mut normal = ParseurJsonGnmi::nouveau(br#""\u0041""#, LimitesGnmi::par_defaut())
            .expect("UTF-8 valide");
        assert!(normal.valeur(0).is_ok());
    }

    #[tokio::test]
    async fn decode_chaine_utf8_de_taille_reelle_reste_lineaire() {
        let json = format!("\"{}\"", "é".repeat(2 * 1024 * 1024)).into_bytes();
        let debut = std::time::Instant::now();
        let task = tokio::task::spawn_blocking(move || {
            let mut parser = ParseurJsonGnmi::nouveau(&json, LimitesGnmi::par_defaut())?;
            let valeur = parser.valeur(0)?;
            parser.espaces();
            if parser.position != json.len() {
                return Err(invalide("valeurs JSON résiduelles"));
            }
            Ok::<_, ErreurConnexion>((valeur, parser.position))
        });
        let (valeur, _) = tokio::time::timeout(std::time::Duration::from_secs(10), task)
            .await
            .expect("décodage borné")
            .expect("tâche terminée")
            .expect("JSON UTF-8 valide");
        eprintln!("mesure_json_4mio_unicode={:?}", debut.elapsed());
        assert!(matches!(valeur, ValeurJsonGnmi::Texte(texte) if texte.len() == 4 * 1024 * 1024));
    }

    #[test]
    fn decode_liste_sans_predicat_refuse_un_second_membre_racine() {
        let ctx = schema_test();
        let path = chemin_test("/m:item");
        let raw = br#"[{"id":"1","value":"ok"}],"m:autre":{}"#;
        assert!(matches!(
            decoder_valeur_gnmi(&ctx, &path, &ValeurGnmi::JsonIetf(raw.to_vec())),
            Err(ErreurConnexion::ReponseGnmiInvalide { .. })
        ));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn decode_public_message_proche_du_plafond_transport() {
        use prost::Message;
        let value = vec![b' '; 4 * 1024 * 1024 - 64];
        let response = protocole::GetResponse {
            notification: vec![protocole::Notification {
                update: vec![protocole::Update {
                    val: Some(protocole::TypedValue {
                        value: Some(protocole::typed_value::Value::JsonIetfVal(value)),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_to_vec();
        assert!(response.len() <= 4 * 1024 * 1024);
        let start = std::time::Instant::now();
        let decoded = decoder_message_gnmi(&response, GenreMessageGnmi::ReponseLecture)
            .expect("réponse bornée décodée");
        eprintln!("mesure_decoder_4mio={:?}", start.elapsed());
        assert!(
            matches!(decoded, MessageGnmi::ReponseLecture(notifications) if notifications.len() == 1)
        );
    }

    // exigence: gNMI-spec-2.3.1-MUST-1
    #[test]
    fn encoder_public_extrait_la_valeur_apres_cle_qualifiee() {
        let ctx = schema_test();
        let leaf = chemin_test("/m:top/text");
        let path = chemin_test("/m:top");
        let mut tree = ArbreDonnees::nouveau(ctx);
        tree.definir_texte(&leaf, "valeur").expect("valeur valide");
        assert_eq!(
            encoder_valeur_gnmi(&tree, &path, EncodageGnmi::JsonIetf).expect("encodage"),
            ValeurGnmi::JsonIetf(br#"{"text":"valeur"}"#.to_vec())
        );
    }

    // exigence: gNMI-spec-3.3.2-MUST-1
    #[test]
    fn notifications_json_objet_et_scalaire_sont_fusionnees() {
        let ctx = schema_test();
        let notifications = [
            NotificationGnmi {
                mises_a_jour: vec![MiseAJourGnmi {
                    chemin: chemin_json(&["m:top", "m:obj"]),
                    valeur: ValeurGnmi::JsonIetf(br#"{"child":"objet"}"#.to_vec()),
                }],
                ..Default::default()
            },
            NotificationGnmi {
                mises_a_jour: vec![MiseAJourGnmi {
                    chemin: chemin_json(&["m:top", "m:text"]),
                    valeur: ValeurGnmi::JsonIetf(br#""scalaire""#.to_vec()),
                }],
                ..Default::default()
            },
        ];
        let arbre = notifications_vers_arbre(&ctx, &notifications).expect("notifications valides");
        assert_eq!(
            arbre
                .obtenir(&chemin_test("/m:top/obj/child"))
                .and_then(|v| v.valeur())
                .map(|v| v.canonique()),
            Some("objet".into())
        );
        assert_eq!(
            arbre
                .obtenir(&chemin_test("/m:top/text"))
                .and_then(|v| v.valeur())
                .map(|v| v.canonique()),
            Some("scalaire".into())
        );
    }

    #[test]
    fn chemin_protege_et_codec_plan_protobuf() {
        let path = CheminGnmi::analyser(
            r"openconfig:/interfaces/interface[name=a\/b\]c\\d]",
            OrigineGnmi::Openconfig,
        )
        .expect("chemin valide");
        assert_eq!(
            path.to_string(),
            r"openconfig:/interfaces/interface[name=a\/b\]c\\d]"
        );
        let plan = PlanSet {
            cible: Some("routeur".into()),
            suppressions: vec![path],
            ..Default::default()
        };
        let encoded =
            encoder_message_gnmi(&MessageGnmi::RequeteEcriture(plan.clone())).expect("encodage");
        let decoded =
            decoder_message_gnmi(&encoded, GenreMessageGnmi::RequeteEcriture).expect("décodage");
        assert_eq!(decoded, MessageGnmi::RequeteEcriture(plan));
    }
}
