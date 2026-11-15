//! Journal d'audit des changements (J7 ; contrat WP701 §2, corps WP711).
//!
//! Le journal garde, pour chaque opération, **qui** (utilisateur, porte d'entrée, adresse source,
//! session), **quand** (horodatage UTC en millisecondes, fourni par l'appelant), **quoi** (genre,
//! chemins touchés, résultat), et l'identifiant de transaction et de trace (`BRIEF-SIG-3`,
//! `BRIEF-SIG-4`, `NSO-OPS-AUDIT-02`, `NSO-OPS-AUDIT-07`).
//!
//! # Rangement
//!
//! Les entrées sont des **annexes** du [`Magasin`] (préfixe `audit/`) : c'est ce qui permet
//! d'écrire un commit de config et ses entrées d'audit dans **une seule** transaction `redb`
//! ([`JournalAudit::valider_commit_audite`]). Clés publiques : [`cle_annexe_entree`],
//! [`CLE_ANNEXE_TETE`], [`CLE_ANNEXE_ANCRE`]. Les index secondaires (sous `audit/index/`) sont
//! libres pour WP711 et toujours dérivés des entrées.
//!
//! # Chaînage
//!
//! `empreinte(N) = SHA-256("nos-audit-v1" | empreinte(N-1) | octets de l'entrée N sans ses deux
//! champs d'empreinte)`, avec `empreinte(0) =` [`Empreinte::ZERO`]. L'encodage d'une entrée est
//! déterministe ([`EntreeAudit::empreinte_attendue`]).
//!
//! # Masquage
//!
//! Fait **avant** l'encodage et le chaînage : aucun secret n'est jamais écrit
//! ([`ReglesMasquage`], [`masquer_texte`] ; `NSO-OPS-AUDIT-06` pour les traces NED brutes).
//! Les rendus `Debug` expurgent identités, chemins, valeurs, causes et textes libres ; les erreurs
//! d'audit n'incluent pas les chaînes brutes reçues.
//!
//! # Échec fermé
//!
//! Si l'audit ne peut pas être écrit, l'opération auditée est refusée.
//!
//! ```
//! use nos_store::audit::{cle_annexe_entree, CLE_ANNEXE_TETE};
//!
//! assert_eq!(cle_annexe_entree(42), "audit/entree/00000000000000000042");
//! assert_eq!(CLE_ANNEXE_TETE, "audit/tete");
//! ```

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use crate::erreurs::ErreurAudit;
use crate::moteur::{Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit};

/// Clé d'annexe de la tête de chaîne (dernier index, empreinte de tête, octets utilisés).
pub const CLE_ANNEXE_TETE: &str = "audit/tete";

/// Clé d'annexe de l'ancre laissée par la dernière purge.
pub const CLE_ANNEXE_ANCRE: &str = "audit/ancre";

/// Préfixe de toutes les annexes d'audit.
pub const PREFIXE_ANNEXE_AUDIT: &str = "audit/";

/// Étiquette de domaine du hachage d'une entrée.
pub const ETIQUETTE_CHAINE: &str = "nos-audit-v1";

/// Taille maximale par défaut d'un événement encodé (1 Mio).
pub const TAILLE_EVENEMENT_MAX: usize = 1024 * 1024;

/// Nombre maximal d'entrées par page de [`JournalAudit::lister`] (défaut de [`ConfigAudit`]).
pub const PAGE_MAX: usize = 1000;

/// Plafond absolu configurable des entrées d'une page d'audit.
pub const PAGE_ABSOLU_MAX: usize = 1000;

/// Nombre maximal d'événements dans un lot.
pub const LOT_MAX: usize = 10_000;
/// Taille maximale totale, en octets encodés, d'un lot d'audit.
pub const LOT_AUDIT_MAX_OCTETS: usize = 16 * 1024 * 1024;

/// Nombre maximal de chemins touchés par événement, vérifié avant copie ou encodage.
pub const CHEMINS_EVENEMENT_MAX: usize = 10_000;

/// Nombre maximal de détails par événement, vérifié avant copie ou encodage.
pub const DETAILS_EVENEMENT_MAX: usize = 256;

/// Taille maximale d'un champ texte d'événement, en octets UTF-8.
pub const TEXTE_EVENEMENT_MAX: usize = 16 * 1024;

/// Clé d'annexe de l'entrée `index` : `audit/entree/` suivi de l'index sur 20 chiffres (l'ordre des
/// clés est donc l'ordre des index).
///
/// ```
/// assert_eq!(nos_store::audit::cle_annexe_entree(1), "audit/entree/00000000000000000001");
/// ```
pub fn cle_annexe_entree(index: u64) -> String {
    format!("audit/entree/{index:020}")
}

/// Porte d'entrée par laquelle l'acteur est arrivé.
///
/// ```
/// use nos_store::audit::PorteEntree;
/// assert_eq!(PorteEntree::Restconf.to_string(), "restconf");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PorteEntree {
    /// Serveur NETCONF.
    Netconf,
    /// RESTCONF.
    Restconf,
    /// CLI interactive ou commande.
    Cli,
    /// JSON-RPC.
    JsonRpc,
    /// API Python (processus séparé).
    Python,
    /// Le serveur lui-même (reprise, retour automatique, purge planifiée).
    Interne,
}

impl fmt::Display for PorteEntree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PorteEntree::Netconf => "netconf",
            PorteEntree::Restconf => "restconf",
            PorteEntree::Cli => "cli",
            PorteEntree::JsonRpc => "json-rpc",
            PorteEntree::Python => "python",
            PorteEntree::Interne => "interne",
        })
    }
}

/// Qui agit. **Aucun secret** : ni jeton, ni mot de passe.
///
/// `utilisateur` : 1 à 256 octets UTF-8 sans caractère de contrôle ; `session` : au plus 128 octets
/// sans caractère de contrôle (contrôlés par [`IdentiteActeur::nouvelle`] et
/// [`IdentiteActeur::avec_session`]).
///
/// ```no_run
/// use nos_store::audit::{IdentiteActeur, PorteEntree};
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurAudit> {
/// let alice = IdentiteActeur::nouvelle("alice", PorteEntree::Cli)?;
/// assert_eq!(alice.utilisateur, "alice");
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdentiteActeur {
    /// Nom de l'utilisateur authentifié.
    pub utilisateur: String,
    /// Porte d'entrée.
    pub porte: PorteEntree,
    /// Adresse IP source, si connue (`NSO-OPS-AUDIT-07`).
    pub adresse_source: Option<IpAddr>,
    /// Identifiant de session, si connu.
    pub session: Option<String>,
}

impl fmt::Debug for IdentiteActeur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentiteActeur")
            .field("utilisateur", &"[EXPURGE]")
            .field("porte", &self.porte)
            .field("adresse_source", &"[EXPURGEE]")
            .field("session_presente", &self.session.is_some())
            .finish()
    }
}

impl IdentiteActeur {
    /// Valide et construit une identité sans adresse ni session.
    ///
    /// # Erreurs
    ///
    /// [`ErreurAudit::FormatInvalide`] : utilisateur vide, de plus de 256 octets, ou avec un
    /// caractère de contrôle.
    ///
    /// ```no_run
    /// use nos_store::audit::{IdentiteActeur, PorteEntree};
    /// assert!(IdentiteActeur::nouvelle("", PorteEntree::Cli).is_err());
    /// ```
    pub fn nouvelle(
        _utilisateur: &str,
        _porte: PorteEntree,
    ) -> Result<IdentiteActeur, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Ajoute l'adresse source.
    ///
    /// ```no_run
    /// # use nos_store::audit::IdentiteActeur;
    /// # fn exemple(a: IdentiteActeur) {
    /// let a = a.avec_adresse("192.0.2.1".parse().ok());
    /// # }
    /// ```
    pub fn avec_adresse(mut self, adresse: Option<IpAddr>) -> IdentiteActeur {
        self.adresse_source = adresse;
        self
    }

    /// Ajoute l'identifiant de session.
    ///
    /// # Erreurs
    ///
    /// [`ErreurAudit::FormatInvalide`] : plus de 128 octets ou caractère de contrôle.
    ///
    /// ```no_run
    /// # use nos_store::audit::IdentiteActeur;
    /// # fn exemple(a: IdentiteActeur) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let _a = a.avec_session("s-42")?;
    /// # Ok(()) }
    /// ```
    pub fn avec_session(self, _session: &str) -> Result<IdentiteActeur, ErreurAudit> {
        unimplemented!("WP711")
    }
}

/// Genre d'un événement d'audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreEvenement {
    /// Commit de configuration.
    Commit,
    /// Connexion réussie.
    Connexion,
    /// Déconnexion.
    Deconnexion,
    /// Échec d'authentification.
    EchecAuthentification,
    /// Action (RPC, commande sans écriture de config).
    Action,
    /// Dérogation à une règle de sécurité.
    Derogation,
    /// Étape d'une proposition (création, commentaire, avis, déploiement, péremption).
    Proposition,
    /// Étape d'un déploiement par vagues.
    Vague,
    /// Retour en arrière.
    RetourArriere,
    /// Purge de l'audit.
    Purge,
}

/// Opération sur un chemin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationChemin {
    /// Création.
    Creer,
    /// Modification d'une valeur ou d'un déplacement.
    Modifier,
    /// Suppression.
    Supprimer,
    /// Action YANG.
    Action,
}

/// Un chemin touché par l'opération auditée.
#[derive(Clone, PartialEq, Eq)]
pub struct CheminTouche {
    /// Équipement, ou `None` pour une donnée de service.
    pub equipement: Option<IdEquipement>,
    /// Forme texte du chemin (`CheminDonnees`).
    pub chemin: String,
    /// Opération.
    pub operation: OperationChemin,
    /// Nouvelle valeur d'une feuille, **masquée** si sensible ; `None` si
    /// `ConfigAudit::consigner_valeurs` est faux ou s'il n'y a pas de valeur.
    pub valeur: Option<String>,
}

impl fmt::Debug for CheminTouche {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheminTouche")
            .field("equipement_present", &self.equipement.is_some())
            .field("chemin_octets", &self.chemin.len())
            .field("operation", &self.operation)
            .field("valeur_presente", &self.valeur.is_some())
            .finish()
    }
}

/// Résultat de l'opération auditée.
#[derive(Clone, PartialEq, Eq)]
pub enum Resultat {
    /// Réussite.
    Succes,
    /// Échec ; `cause` est masquée et bornée à 1 024 octets à l'écriture.
    Echec {
        /// Cause avant masquage ; elle n'est jamais rendue par `Debug` ou `Display`.
        cause: String,
    },
}

impl fmt::Debug for Resultat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Resultat::Succes => f.write_str("Succes"),
            Resultat::Echec { .. } => f.write_str("Echec { cause: [EXPURGEE] }"),
        }
    }
}

/// Ce que l'appelant demande d'auditer.
#[derive(Clone, PartialEq, Eq)]
pub struct EvenementAudit {
    /// Heure UTC, millisecondes (fournie par l'appelant ; le journal ne lit pas l'horloge).
    pub horodatage: Horodatage,
    /// Qui.
    pub acteur: IdentiteActeur,
    /// Genre.
    pub genre: GenreEvenement,
    /// Identifiant de transaction (texte de `IdTransaction`), si l'opération en a un.
    pub transaction: Option<String>,
    /// Identifiant de trace OpenTelemetry (32 chiffres hexadécimaux), si connu.
    pub trace: Option<String>,
    /// Commit du magasin lié ; remplacé par le numéro du commit dans
    /// [`JournalAudit::valider_commit_audite`].
    pub commit: Option<NumeroCommit>,
    /// Chemins touchés, dans l'ordre du plan.
    pub chemins: Vec<CheminTouche>,
    /// Résultat.
    pub resultat: Resultat,
    /// Textes libres (messages, trace NED) ; au plus 256 éléments de 1 Kio, masqués avant écriture.
    pub details: Vec<String>,
}

impl fmt::Debug for EvenementAudit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EvenementAudit")
            .field("horodatage", &self.horodatage)
            .field("genre", &self.genre)
            .field("acteur", &"[EXPURGE]")
            .field("transaction_presente", &self.transaction.is_some())
            .field("trace_presente", &self.trace.is_some())
            .field("commit_present", &self.commit.is_some())
            .field("nombre_chemins", &self.chemins.len())
            .field("resultat", &self.resultat)
            .field("nombre_details", &self.details.len())
            .finish()
    }
}

impl EvenementAudit {
    /// Événement minimal : aucun chemin, aucun détail, succès.
    ///
    /// ```no_run
    /// # use nos_store::audit::*;
    /// # use nos_store::moteur::Horodatage;
    /// # fn exemple(a: IdentiteActeur) {
    /// let e = EvenementAudit::nouveau(Horodatage(1), a, GenreEvenement::Connexion);
    /// assert!(e.chemins.is_empty());
    /// # }
    /// ```
    pub fn nouveau(
        horodatage: Horodatage,
        acteur: IdentiteActeur,
        genre: GenreEvenement,
    ) -> EvenementAudit {
        EvenementAudit {
            horodatage,
            acteur,
            genre,
            transaction: None,
            trace: None,
            commit: None,
            chemins: Vec::new(),
            resultat: Resultat::Succes,
            details: Vec::new(),
        }
    }
}

/// Empreinte SHA-256 d'une entrée (32 octets). `Display` : 64 chiffres hexadécimaux minuscules.
///
/// ```
/// use nos_store::audit::Empreinte;
/// assert_eq!(Empreinte::ZERO.to_string(), "0".repeat(64));
/// assert_eq!(Empreinte::depuis_octets([0xab; 32]).octets()[0], 0xab);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Empreinte([u8; 32]);

impl Empreinte {
    /// Empreinte « précédente » de la toute première entrée.
    pub const ZERO: Empreinte = Empreinte([0; 32]);

    /// Construit depuis 32 octets.
    pub fn depuis_octets(octets: [u8; 32]) -> Empreinte {
        Empreinte(octets)
    }

    /// Les 32 octets.
    pub fn octets(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Empreinte {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for o in &self.0 {
            write!(f, "{o:02x}")?;
        }
        Ok(())
    }
}

/// Une entrée relue : l'événement **masqué**, son index et ses empreintes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntreeAudit {
    /// Index (1, 2, 3… sans trou dans l'ordre d'écriture).
    pub index: u64,
    /// Événement tel qu'écrit (masqué, `commit` rempli pour une écriture atomique).
    pub evenement: EvenementAudit,
    /// Empreinte de l'entrée précédente (ou de l'ancre, ou [`Empreinte::ZERO`]).
    pub empreinte_precedente: Empreinte,
    /// Empreinte de cette entrée.
    pub empreinte: Empreinte,
}

impl EntreeAudit {
    /// Recalcule l'empreinte que cette entrée doit avoir derrière `precedente` (fonction pure,
    /// formule du module).
    ///
    /// # Erreurs
    ///
    /// [`ErreurAudit::Encodage`] : un champ dépasse la taille encodable.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::audit::EntreeAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// assert_eq!(e.empreinte_attendue(&e.empreinte_precedente)?, e.empreinte);
    /// # Ok(()) }
    /// ```
    pub fn empreinte_attendue(&self, _precedente: &Empreinte) -> Result<Empreinte, ErreurAudit> {
        unimplemented!("WP711")
    }
}

/// Ce qui reste d'un segment purgé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AncreIntegrite {
    /// Dernier index purgé.
    pub index_purge: u64,
    /// Horodatage de cette entrée.
    pub horodatage: Horodatage,
    /// Empreinte de cette entrée : l'entrée suivante doit la porter comme précédente.
    pub empreinte_derniere_purgee: Empreinte,
}

/// Preuve d'un segment de chaîne (une entrée écrite, ou un segment vérifié).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreuveIntegrite {
    /// Premier index du segment.
    pub premier_index: u64,
    /// Dernier index du segment.
    pub dernier_index: u64,
    /// Nombre d'entrées du segment.
    pub nombre: u64,
    /// Empreinte de la dernière entrée du segment.
    pub empreinte_tete: Empreinte,
    /// Ancre de départ, si le journal a été purgé.
    pub ancre: Option<AncreIntegrite>,
}

/// Critères de recherche, combinés par **ET** ; sortie en ordre chronologique (index croissant).
///
/// ```
/// use nos_store::audit::FiltreAudit;
/// let f = FiltreAudit::page(100);
/// assert_eq!(f.limite, 100);
/// assert!(f.utilisateur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FiltreAudit {
    /// Horodatage minimal (inclus).
    pub depuis: Option<Horodatage>,
    /// Horodatage maximal (inclus).
    pub jusqu_a: Option<Horodatage>,
    /// Utilisateur exact.
    pub utilisateur: Option<String>,
    /// Équipement touché.
    pub equipement: Option<IdEquipement>,
    /// Préfixe de chemin (texte) d'au moins un chemin touché.
    pub prefixe_chemin: Option<String>,
    /// Porte d'entrée.
    pub porte: Option<PorteEntree>,
    /// Genre.
    pub genre: Option<GenreEvenement>,
    /// `Some(true)` : succès seulement ; `Some(false)` : échecs seulement.
    pub resultat_succes: Option<bool>,
    /// Identifiant de transaction exact.
    pub transaction: Option<String>,
    /// Curseur : entrées d'index **strictement** supérieur.
    pub apres_index: Option<u64>,
    /// Nombre maximal d'entrées rendues (1 à `ConfigAudit::page_max`).
    pub limite: usize,
}

impl FiltreAudit {
    /// Filtre sans critère, limité à `limite` entrées.
    pub fn page(limite: usize) -> FiltreAudit {
        FiltreAudit {
            depuis: None,
            jusqu_a: None,
            utilisateur: None,
            equipement: None,
            prefixe_chemin: None,
            porte: None,
            genre: None,
            resultat_succes: None,
            transaction: None,
            apres_index: None,
            limite,
        }
    }
}

/// Règles de masquage des valeurs sensibles.
///
/// Une valeur est remplacée par `***` si le nom local d'une étape de son chemin contient un mot-clé
/// (casse ignorée), ou si son chemin correspond à un motif (`*` : une étape, `**` : zéro ou
/// plusieurs étapes).
///
/// ```
/// use nos_store::audit::ReglesMasquage;
/// let r = ReglesMasquage::par_defaut();
/// assert!(r.mots_cles.iter().any(|m| m == "password"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglesMasquage {
    /// Mots-clés (minuscules).
    pub mots_cles: Vec<String>,
    /// Motifs de chemins supplémentaires.
    pub motifs_chemins: Vec<String>,
}

impl ReglesMasquage {
    /// Mots-clés `password`, `passwd`, `secret`, `key`, `community`, `token`, `psk`, `private`,
    /// `credential`, `mot-de-passe` ; aucun motif.
    pub fn par_defaut() -> ReglesMasquage {
        ReglesMasquage {
            mots_cles: [
                "password",
                "passwd",
                "secret",
                "key",
                "community",
                "token",
                "psk",
                "private",
                "credential",
                "mot-de-passe",
            ]
            .iter()
            .map(|m| (*m).to_owned())
            .collect(),
            motifs_chemins: Vec::new(),
        }
    }

    /// `true` si la valeur au chemin `chemin` (forme texte) doit être masquée.
    ///
    /// ```no_run
    /// use nos_store::audit::ReglesMasquage;
    /// let r = ReglesMasquage::par_defaut();
    /// assert!(r.est_sensible("/sys:system/user[name='a']/password"));
    /// assert!(!r.est_sensible("/if:interfaces/interface[name='e1']/mtu"));
    /// ```
    pub fn est_sensible(&self, _chemin: &str) -> bool {
        unimplemented!("WP711")
    }
}

/// Masque un texte libre : sur chaque ligne, tout ce qui suit un mot-clé (casse ignorée) jusqu'à la
/// fin de la ligne devient ` ***`. Pure et déterministe.
///
/// ```no_run
/// use nos_store::audit::{masquer_texte, ReglesMasquage};
/// let t = masquer_texte("user admin password s3cr3t\nmtu 1500", &ReglesMasquage::par_defaut());
/// assert_eq!(t, "user admin password ***\nmtu 1500");
/// ```
pub fn masquer_texte(_texte: &str, _regles: &ReglesMasquage) -> String {
    unimplemented!("WP711")
}

/// Réglages du journal.
///
/// ```
/// use nos_store::audit::ConfigAudit;
/// let c = ConfigAudit::default();
/// assert!(c.quota_octets.is_none() && c.consigner_valeurs);
/// assert_eq!(c.page_max, 1000);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigAudit {
    /// Règles de masquage.
    pub masquage: ReglesMasquage,
    /// Volume maximal des annexes d'audit, en octets ; dépassé : `DisquePlein` sans écriture.
    pub quota_octets: Option<u64>,
    /// Garder les valeurs (masquées) des chemins touchés (`NSO-OPS-AUDIT-04`).
    pub consigner_valeurs: bool,
    /// Limite maximale d'une page de `lister` (1 à [`PAGE_ABSOLU_MAX`]).
    pub page_max: usize,
    /// Taille maximale d'un événement encodé.
    pub taille_evenement_max: usize,
}

impl Default for ConfigAudit {
    fn default() -> ConfigAudit {
        ConfigAudit {
            masquage: ReglesMasquage::par_defaut(),
            quota_octets: None,
            consigner_valeurs: true,
            page_max: PAGE_MAX,
            taille_evenement_max: TAILLE_EVENEMENT_MAX,
        }
    }
}

/// Le journal d'audit. `Send + Sync` ; toutes les méthodes prennent `&self`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_store::audit::*;
/// use nos_store::moteur::{Horodatage, Magasin};
/// # fn exemple() -> Result<(), Box<dyn std::error::Error>> {
/// let magasin = Arc::new(Magasin::en_memoire()?);
/// let journal = JournalAudit::ouvrir(magasin, ConfigAudit::default())?;
/// let alice = IdentiteActeur::nouvelle("alice", PorteEntree::Cli)?;
/// let preuve = journal.enregistrer(&EvenementAudit::nouveau(Horodatage(1), alice, GenreEvenement::Connexion))?;
/// assert_eq!(preuve.dernier_index, 1);
/// journal.verifier_chaine(None)?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct JournalAudit {
    _magasin: Arc<Magasin>,
    _config: ConfigAudit,
}

const _: fn() = || {
    fn exige_send_sync<T: Send + Sync>() {}
    exige_send_sync::<JournalAudit>();
};

impl JournalAudit {
    /// Ouvre le journal rangé dans `magasin` (tête absente : journal vide). Ne modifie rien.
    /// Refuse `config.page_max` hors de `[1, PAGE_ABSOLU_MAX]` par `FiltreInvalide` avant toute
    /// allocation dépendant de la configuration.
    ///
    /// # Erreurs
    ///
    /// `Ouverture` (lecture refusée), `FormatInvalide` (tête illisible).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::audit::*;
    /// # fn exemple(m: Arc<nos_store::moteur::Magasin>) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let _j = JournalAudit::ouvrir(m, ConfigAudit::default())?;
    /// # Ok(()) }
    /// ```
    pub fn ouvrir(
        _magasin: Arc<Magasin>,
        _config: ConfigAudit,
    ) -> Result<JournalAudit, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Les réglages.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) {
    /// let _ = j.config().page_max;
    /// # }
    /// ```
    pub fn config(&self) -> &ConfigAudit {
        &self._config
    }

    /// Masque, chaîne et écrit un événement dans **un** commit du magasin (annexes seules).
    ///
    /// # Erreurs
    ///
    /// `Ecriture`, `DisquePlein` (disque ou quota), `Verrouille`, `FormatInvalide`, `Encodage`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, e: &nos_store::audit::EvenementAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let preuve = j.enregistrer(e)?;
    /// println!("entrée {} : {}", preuve.dernier_index, preuve.empreinte_tete);
    /// # Ok(()) }
    /// ```
    pub fn enregistrer(&self, _evenement: &EvenementAudit) -> Result<PreuveIntegrite, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Comme [`JournalAudit::enregistrer`], un seul commit pour tout le lot (chaîné dans l'ordre) ;
    /// lot vide : aucun commit ; plus de [`LOT_MAX`] événements ou de [`LOT_AUDIT_MAX_OCTETS`]
    /// octets encodés : `LimiteDepassee`. Le total est vérifié avant copie, sérialisation et écriture.
    ///
    /// # Erreurs
    ///
    /// Celles d'`enregistrer`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, e: Vec<nos_store::audit::EvenementAudit>) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let preuves = j.enregistrer_lot(&e)?;
    /// assert_eq!(preuves.len(), e.len());
    /// # Ok(()) }
    /// ```
    pub fn enregistrer_lot(
        &self,
        _evenements: &[EvenementAudit],
    ) -> Result<Vec<PreuveIntegrite>, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Écrit `commit` **et** les entrées d'audit dans une seule transaction du magasin : tout ou
    /// rien. Le champ `commit` de chaque entrée reçoit le numéro du commit.
    ///
    /// # Erreurs
    ///
    /// `LotVide` si aucun événement n'est fourni ; `Stockage` (un changement du commit est refusé :
    /// rien n'est écrit), puis celles d'`enregistrer` (le commit n'est pas écrit). Le total du lot
    /// est vérifié avant toute copie/sérialisation ou ouverture d'écriture.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, c: nos_store::moteur::NouveauCommit, e: &[nos_store::audit::EvenementAudit]) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let (numero, _preuves) = j.valider_commit_audite(c, e)?;
    /// println!("commit {numero}");
    /// # Ok(()) }
    /// ```
    pub fn valider_commit_audite(
        &self,
        _commit: NouveauCommit,
        _evenements: &[EvenementAudit],
    ) -> Result<(NumeroCommit, Vec<PreuveIntegrite>), ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Une page d'entrées en ordre chronologique ; `filtre.limite` doit être dans
    /// `[1, min(config.page_max, PAGE_ABSOLU_MAX)]`. Le contrôle précède toute réservation/allocation.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `FiltreInvalide`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let mut filtre = nos_store::audit::FiltreAudit::page(100);
    /// filtre.utilisateur = Some("alice".to_owned());
    /// for e in j.lister(&filtre)? {
    ///     println!("{} {}", e.index, e.evenement.acteur.utilisateur);
    /// }
    /// # Ok(()) }
    /// ```
    pub fn lister(&self, _filtre: &FiltreAudit) -> Result<Vec<EntreeAudit>, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Vérifie la chaîne depuis `depuis` (sinon depuis l'ancre ou la première entrée) jusqu'à la
    /// tête, par pages bornées.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `ChaineAlteree { index }` (première entrée compromise), `EntreeAbsente`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let preuve = j.verifier_chaine(None)?;
    /// println!("{} entrées intègres", preuve.nombre);
    /// # Ok(()) }
    /// ```
    pub fn verifier_chaine(&self, _depuis: Option<u64>) -> Result<PreuveIntegrite, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Vérifie une entrée contre sa précédente.
    ///
    /// # Erreurs
    ///
    /// `Lecture`, `ChaineAlteree`, `EntreeAbsente`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// j.verifier_entree(&3)?;
    /// # Ok(()) }
    /// ```
    pub fn verifier_entree(&self, _index: &u64) -> Result<PreuveIntegrite, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Retire les entrées plus anciennes que `instant` (préfixe continu), écrit l'ancre, puis une
    /// entrée `Purge`. Rend le nombre d'entrées retirées. Les octets restent dans le journal du
    /// magasin (en ajout seul) ; seul l'état consultable est purgé.
    ///
    /// # Erreurs
    ///
    /// `Ecriture`, `DisquePlein`, `Verrouille`, `Lecture`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit, a: nos_store::audit::IdentiteActeur) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let n = j.purger_avant(nos_store::moteur::Horodatage(1_700_000_000_000), &a)?;
    /// println!("{n} entrées purgées");
    /// # Ok(()) }
    /// ```
    pub fn purger_avant(
        &self,
        _instant: Horodatage,
        _acteur: &IdentiteActeur,
    ) -> Result<u64, ErreurAudit> {
        unimplemented!("WP711")
    }

    /// Page d'utilisateurs présents dans le journal, triés lexicalement.
    /// `apres` est un curseur exclusif ; `limite` doit être comprise entre 1 et
    /// [`PAGE_ABSOLU_MAX`]. Le plafond est vérifié avant toute réservation ou construction du résultat.
    ///
    /// # Erreurs
    ///
    /// `Lecture`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_store::audit::JournalAudit) -> Result<(), nos_store::erreurs::ErreurAudit> {
    /// let _u = j.utilisateurs(None, 100)?;
    /// # Ok(()) }
    /// ```
    pub fn utilisateurs(
        &self,
        _apres: Option<&str>,
        _limite: usize,
    ) -> Result<Vec<String>, ErreurAudit> {
        unimplemented!("WP711")
    }
}
