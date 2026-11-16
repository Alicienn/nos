//! Session de la CLI interactive (contrat de WP402, J4) : modes, édition de ligne, `commit`, `show`.
//!
//! [`SessionCli`] est une **machine à états sans réseau** : elle reçoit les octets tapés au terminal et
//! rend les octets à écrire. Le serveur SSH (`netconf_serveur::session`, port 2024) la crée par
//! `FabriqueSessionCli` après l'authentification, sans la connaître autrement que par
//! [`SessionOctets`].
//!
//! # Cycle de vie
//!
//! 1. **Ouverture** : l'utilisateur est déjà authentifié (SSH) et enregistré dans le
//!    `RegistreSessions` (`InfoSession`, numéro de session unique partagé avec NETCONF et JSON-RPC).
//!    La session reçoit le type et la taille du terminal (`pty-req`, `window-change` par
//!    `redimensionner`), écrit la bannière et l'invite `nos# ` (mode opérationnel).
//! 2. **Saisie** : édition de ligne (retour arrière, flèches gauche et droite, historique des lignes
//!    avec haut et bas, `Ctrl-C` efface la ligne, `Ctrl-D` à ligne vide quitte, tabulation et `?`
//!    complètent par [`super::analyse::completer`]) ; la ligne validée par Entrée est
//!    analysée par [`super::analyse::analyser_ligne`].
//! 3. **Commandes** : chaque commande appelle le [`Coeur`](crate::tls::Coeur) avec l'identité de
//!    l'utilisateur. `configure` entre en mode configuration sur `candidate` ; `commit` publie
//!    (une transaction M4, message `cli commit`, commentaire et étiquette repris) ; `abort` rend
//!    `candidate` identique à `running`.
//! 4. **Fermeture** (`exit` au mode opérationnel, `Ctrl-D`, coupure, inactivité si réglée) : les
//!    `Coeur::session_terminee` libère les verrous pris et annule un commit confirmé sans `persist`,
//!    puis la session sort du registre ; des changements non commités de `candidate` restent à l'état de
//!    `candidate` (partagé) et la sortie de session les signale par un message.
//!
//! Corps : WP419.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_north::cli_interactive::session::SessionCli;
//! use nos_north::netconf_serveur::session::ParametresTerminal;
//! use nos_north::tls::{ContextePortes, InfoSession};
//!
//! # async fn exemple(contexte: Arc<ContextePortes>, info: InfoSession) {
//! let mut session = SessionCli::nouvelle(contexte, info, ParametresTerminal::par_defaut());
//! let sortie = session.recevoir_octets(b"show running-config\r").await;
//! println!("{}", sortie.octets.len());
//! # }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::analyse::{
    CommandeCli, ContexteCli, FiltreSortie, ModeCli, SourceShow, analyser_ligne, completer,
    equipement_vise,
};
use super::equipements::{self, Attente, LigneEquipement};
use crate::netconf_serveur::session::{
    FabriqueSessionCli, ParametresTerminal, SessionOctets, SortieSession,
};
use crate::tls::{
    ContextePortes, Datastore, InfoSession, ModificationNord, OptionsCommitNord, VersionLue,
};
use nos_data::codec_json::{OptionsEncodageJson, encoder_json};
use nos_data::codec_xml::{OptionsEncodage, encoder_xml};
use nos_data::fusion::{Edition, GenreOperation};
use nos_txn::plan::CibleModification;
use nos_yang::schema::GenreNoeud;

const HISTORIQUE_MAX: usize = 100;
const ESCAPE_MAX: usize = 16;
const HISTORIQUE_LIGNE_MAX: usize = 4096;
const COLLAGE_DUREE_MAX: std::time::Duration = std::time::Duration::from_secs(5);
const COLLAGE_OCTETS_MAX: usize = 1_048_576;

fn rendu_erreur(e: &crate::erreurs::ErreurNord) -> String {
    match e {
        crate::erreurs::ErreurNord::Protocole {
            chemin: Some(chemin),
            ..
        } => {
            format!("{e} ({chemin})")
        }
        _ => e.to_string(),
    }
}

fn ligne_contient_secret(ligne: &str) -> bool {
    let lower = ligne.to_ascii_lowercase();
    let mots = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .collect::<Vec<_>>();
    ["password", "passwd", "secret", "token"]
        .iter()
        .any(|mot| mots.contains(mot))
        || mots
            .windows(2)
            .any(|paire| matches!(paire, ["private", "key"] | ["api", "key"]))
}

fn commande_reservee_configuration(lower: &str) -> bool {
    lower == "abort"
        || lower == "revert"
        || lower.starts_with("revert ")
        || lower.starts_with("delete ")
        || lower.starts_with("copy ")
        || lower.starts_with("rename ")
        || lower.starts_with("insert ")
        || lower.starts_with("move ")
        || lower == "top"
        || lower == "validate"
        || lower == "commit check"
        || lower.starts_with("commit and-quit")
}

fn rendu_cli(arbre: &nos_data::arbre::ArbreDonnees) -> String {
    fn rendre(
        vue: nos_data::arbre::VueNoeud<'_>,
        profondeur: usize,
        prefixe: &[String],
        sortie: &mut Vec<String>,
    ) {
        let mut chemin = prefixe.to_vec();
        chemin.push(vue.nom().to_owned());
        if vue.schema().genre() == GenreNoeud::Liste {
            let texte_chemin = vue.chemin().to_string();
            if let Some(debut) = texte_chemin.rfind("='")
                && let Some(fin) = texte_chemin[debut + 2..].find('\'')
            {
                chemin.push(texte_chemin[debut + 2..debut + 2 + fin].to_owned());
            }
        }
        let mut ligne = format!(
            "{}{}",
            " ".repeat(profondeur.saturating_mul(2)),
            chemin.join(" ")
        );
        if vue.schema().genre() != GenreNoeud::Liste
            && let Some(valeur) = vue.valeur()
        {
            ligne.push(' ');
            ligne.push_str(&valeur.canonique());
        }
        sortie.push(ligne);
        let cles = if vue.schema().genre() == GenreNoeud::Liste {
            vue.schema()
                .cles()
                .iter()
                .map(|c| c.nom())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        for enfant in vue.enfants() {
            if cles.contains(&enfant.nom()) {
                continue;
            }
            rendre(enfant, profondeur.saturating_add(1), &chemin, sortie);
        }
        if vue.schema().genre() == GenreNoeud::Liste {
            sortie.push("!".to_owned());
        }
    }

    let mut lignes = Vec::new();
    let racines = arbre.racines();
    for (index, racine) in racines.iter().enumerate() {
        rendre(*racine, 0, &[], &mut lignes);
        if index + 1 < racines.len() {
            lignes.push("!".to_owned());
        }
    }
    lignes.join("\n")
}

/// La session d'un utilisateur de la CLI.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_north::cli_interactive::session::SessionCli;
///
/// # fn exemple(c: Arc<nos_north::tls::ContextePortes>, i: nos_north::tls::InfoSession) {
/// use nos_north::netconf_serveur::session::ParametresTerminal;
/// let s = SessionCli::nouvelle(c, i, ParametresTerminal::par_defaut());
/// assert_eq!(s.invite(), "nos# ");
/// # }
/// ```
pub struct SessionCli {
    contexte_portes: Arc<ContextePortes>,
    info: InfoSession,
    terminal: ParametresTerminal,
    contexte: ContexteCli,
    positions_precedentes: Vec<Option<crate::tls::CibleNord>>,
    ligne: String,
    curseur: usize,
    historique_operationnel: Vec<String>,
    historique_configuration: Vec<String>,
    index_historique: Option<usize>,
    ouverte: bool,
    fermee: bool,
    candidate_modifiee: std::sync::atomic::AtomicBool,
    inventaire_en_attente: std::sync::Mutex<Attente>,
    pagination: bool,
    pages_suivantes: std::collections::VecDeque<String>,
    sequence_terminal: Vec<u8>,
    utf8_en_cours: Vec<u8>,
    collage_en_cours: bool,
    collage_debut: Option<std::time::Instant>,
    collage_octets: usize,
}

impl SessionCli {
    async fn equipment_proposals(&self, ligne: &str) -> Option<Vec<super::analyse::Proposition>> {
        let mots = ligne.split_whitespace().collect::<Vec<_>>();
        let retrait = mots
            .first()
            .is_some_and(|mot| mot.eq_ignore_ascii_case("no"));
        let offset = usize::from(retrait);
        if mots.len() < offset + 2
            || !mots[offset].eq_ignore_ascii_case("devices")
            || !mots[offset + 1].eq_ignore_ascii_case("device")
        {
            return None;
        }
        let noms = self
            .contexte_portes
            .coeur
            .lister_equipements()
            .await
            .unwrap_or_default();
        let cible = mots
            .get(offset + 2)
            .and_then(|nom| nos_store::moteur::IdEquipement::nouveau(nom).ok())
            .map(|id| crate::tls::CibleNord::Equipement {
                id,
                chemin: nos_data::chemin::CheminDonnees::racine(),
            })
            .unwrap_or_else(|| {
                crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine())
            });
        let ecriture_permise = self
            .contexte_portes
            .coeur
            .autoriser(
                &self.info.identite,
                crate::tls::ActionAcces::Ecriture,
                &cible,
            )
            .is_ok();
        super::equipements::completer_equipements(
            ligne,
            self.contexte.mode,
            &noms,
            ecriture_permise,
        )
    }

    /// Session neuve en mode opérationnel, pour une session déjà enregistrée dans le
    /// `RegistreSessions` (`info`). Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(c: std::sync::Arc<nos_north::tls::ContextePortes>, i: nos_north::tls::InfoSession) {
    /// use nos_north::netconf_serveur::session::ParametresTerminal;
    /// let _ = nos_north::cli_interactive::session::SessionCli::nouvelle(c, i, ParametresTerminal::par_defaut());
    /// # }
    /// ```
    pub fn nouvelle(
        contexte_portes: Arc<ContextePortes>,
        info: InfoSession,
        terminal: ParametresTerminal,
    ) -> SessionCli {
        SessionCli {
            contexte_portes,
            info,
            terminal,
            contexte: ContexteCli::nouveau(),
            positions_precedentes: Vec::new(),
            ligne: String::new(),
            curseur: 0,
            historique_operationnel: Vec::new(),
            historique_configuration: Vec::new(),
            index_historique: None,
            ouverte: false,
            fermee: false,
            candidate_modifiee: std::sync::atomic::AtomicBool::new(false),
            inventaire_en_attente: std::sync::Mutex::new(Attente::default()),
            pagination: true,
            pages_suivantes: std::collections::VecDeque::new(),
            sequence_terminal: Vec::new(),
            utf8_en_cours: Vec::new(),
            collage_en_cours: false,
            collage_debut: None,
            collage_octets: 0,
        }
    }

    /// L'invite courante : `nos# ` en mode opérationnel, `nos(config)# ` en mode configuration.
    /// Fonction écrite.
    ///
    /// ```no_run
    /// # fn exemple(s: &nos_north::cli_interactive::session::SessionCli) {
    /// println!("{}", s.invite());
    /// # }
    /// ```
    pub fn invite(&self) -> &'static str {
        match (
            self.contexte.mode,
            self.contexte
                .position
                .as_ref()
                .map_or(0, |p| p.chemin().profondeur()),
        ) {
            (ModeCli::Operationnel, _) => "nos# ",
            (ModeCli::Configuration, 0) => "nos(config)# ",
            (ModeCli::Configuration, 1..=2) => "nos(config-ex)# ",
            (ModeCli::Configuration, _) => "nos(config-ex-top)# ",
        }
    }

    /// Octets à écrire à l'ouverture : bannière et invite. Corps : WP419.
    ///
    /// ```no_run
    /// # fn exemple(s: &mut nos_north::cli_interactive::session::SessionCli) {
    /// let octets = s.ouverture_octets();
    /// assert!(!octets.is_empty());
    /// # }
    /// ```
    pub fn ouverture_octets(&mut self) -> Vec<u8> {
        if self.ouverte {
            return self.invite().as_bytes().to_vec();
        }
        self.ouverte = true;
        format!("NOS CLI\r\n{}", self.invite()).into_bytes()
    }

    /// Traite des octets reçus : édition de ligne, puis commandes complètes. Rend les octets à écrire
    /// et l'indication de fermeture. Une ligne de plus de `taille_message_max` octets est refusée avec
    /// un message, sans fermer la session. Corps : WP419.
    ///
    /// ```no_run
    /// # async fn exemple(s: &mut nos_north::cli_interactive::session::SessionCli) {
    /// let sortie = s.recevoir_octets(b"configure\r").await;
    /// assert!(!sortie.fermer);
    /// # }
    /// ```
    pub async fn recevoir_octets(&mut self, octets: &[u8]) -> SortieSession {
        if self.fermee {
            return SortieSession {
                octets: Vec::new(),
                fermer: true,
            };
        }
        if !self.ouverte {
            let _ = self.ouverture_octets();
        }
        let mut out = Vec::new();
        if self.collage_en_cours
            && self
                .collage_debut
                .is_some_and(|debut| debut.elapsed() > COLLAGE_DUREE_MAX)
        {
            self.collage_en_cours = false;
            self.collage_debut = None;
            self.collage_octets = 0;
        }
        let max = self
            .contexte_portes
            .limites
            .taille_message_max
            .min(1_048_576);
        let mut ligne_a_redessiner = false;
        let mut i = 0usize;
        while i < octets.len() {
            let b = octets[i];
            if !self.sequence_terminal.is_empty() {
                self.sequence_terminal.push(b);
                if self.sequence_terminal.len() == 2 {
                    if self.sequence_terminal[1] == b'[' || self.sequence_terminal[1] == b'O' {
                        i += 1;
                        continue;
                    }
                    self.sequence_terminal.clear();
                    // ESC seul ne consomme pas l'octet suivant : il est traité normalement.
                }
                if !self.sequence_terminal.is_empty() {
                    if b < 0x20 {
                        self.sequence_terminal.clear();
                    } else {
                        i += 1;
                        let prefix = self.sequence_terminal[1];
                        if prefix == b'O' {
                            if self.sequence_terminal.len() == 3 {
                                let navigation = matches!(self.sequence_terminal[2], b'A' | b'B');
                                match self.sequence_terminal[2] {
                                    b'A' => self.rappeler_historique(true),
                                    b'B' => self.rappeler_historique(false),
                                    b'C' => {
                                        self.curseur = self.suivant_caractere(self.curseur);
                                        out.extend_from_slice(b"\x1b[C");
                                    }
                                    b'D' => {
                                        self.curseur = self.precedent_caractere(self.curseur);
                                        out.extend_from_slice(b"\x1b[D");
                                    }
                                    _ => {}
                                }
                                if navigation {
                                    out.extend_from_slice(self.ligne.as_bytes());
                                }
                                self.sequence_terminal.clear();
                            }
                            continue;
                        }
                        if prefix == b'[' {
                            let dernier = *self.sequence_terminal.last().unwrap_or(&0);
                            if (0x40..=0x7e).contains(&dernier) {
                                let navigation = matches!(
                                    self.sequence_terminal.as_slice(),
                                    b"\x1b[A" | b"\x1b[B"
                                );
                                if self.sequence_terminal == b"\x1b[200~" {
                                    self.collage_en_cours = true;
                                    self.collage_debut = Some(std::time::Instant::now());
                                    self.collage_octets = 0;
                                } else if self.sequence_terminal == b"\x1b[201~" {
                                    self.collage_en_cours = false;
                                    self.collage_debut = None;
                                    self.collage_octets = 0;
                                }
                                match self.sequence_terminal.as_slice() {
                                    b"\x1b[D" => {
                                        self.curseur = self.precedent_caractere(self.curseur);
                                        out.extend_from_slice(b"\x1b[D");
                                    }
                                    b"\x1b[C" => {
                                        self.curseur = self.suivant_caractere(self.curseur);
                                        out.extend_from_slice(b"\x1b[C");
                                    }
                                    b"\x1b[A" => self.rappeler_historique(true),
                                    b"\x1b[B" => self.rappeler_historique(false),
                                    _ => {}
                                }
                                if navigation {
                                    out.extend_from_slice(self.ligne.as_bytes());
                                }
                                self.sequence_terminal.clear();
                            } else if self.sequence_terminal.len() >= ESCAPE_MAX {
                                self.sequence_terminal.clear();
                            }
                            continue;
                        }
                    }
                }
            }
            if b == 0x1b {
                if !self.utf8_en_cours.is_empty() {
                    self.utf8_en_cours.clear();
                    out.extend_from_slice("\r\nErreur : séquence UTF-8 incomplète\r\n".as_bytes());
                }
                self.sequence_terminal.push(b);
                i += 1;
                continue;
            }
            if self.collage_en_cours {
                self.collage_octets = self.collage_octets.saturating_add(1);
                if self.collage_octets > COLLAGE_OCTETS_MAX {
                    self.collage_en_cours = false;
                    self.collage_debut = None;
                    out.extend_from_slice(b"\r\nErreur : collage trop volumineux\r\n");
                }
            }
            if !self.pages_suivantes.is_empty() && b != b' ' && !matches!(b, b'\r' | b'\n') {
                self.pages_suivantes.clear();
                if b == b'q' || b == b'Q' {
                    i += 1;
                    continue;
                }
            }
            if !self.utf8_en_cours.is_empty() && b.is_ascii() {
                self.utf8_en_cours.clear();
                out.extend_from_slice("\r\nErreur : séquence UTF-8 incomplète\r\n".as_bytes());
            }
            if !self.utf8_en_cours.is_empty() || !b.is_ascii() {
                self.utf8_en_cours.push(b);
                i += 1;
                match std::str::from_utf8(&self.utf8_en_cours) {
                    Ok(texte) => {
                        let texte = texte.to_owned();
                        if self.ligne.len().saturating_add(texte.len()) <= max {
                            self.inserer(&texte);
                            ligne_a_redessiner = true;
                        } else {
                            self.utf8_en_cours.clear();
                            self.ligne.clear();
                            self.curseur = 0;
                            out.extend_from_slice(
                                b"\r\nErreur : ligne trop longue (limite atteinte)\r\n",
                            );
                            continue;
                        }
                        self.utf8_en_cours.clear();
                    }
                    Err(e) if e.error_len().is_none() && self.utf8_en_cours.len() < 4 => {}
                    Err(_) => {
                        self.utf8_en_cours.clear();
                        out.extend_from_slice(
                            "\r\nErreur : séquence UTF-8 invalide\r\n".as_bytes(),
                        );
                    }
                }
                continue;
            }
            match b {
                b'\r' | b'\n' => {
                    if ligne_a_redessiner {
                        self.redessiner(&mut out);
                        ligne_a_redessiner = false;
                    }
                    if b == b'\r' && octets.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    out.extend_from_slice(b"\r\n");
                    let ligne = std::mem::take(&mut self.ligne);
                    self.curseur = 0;
                    self.index_historique = None;
                    if !ligne.trim().is_empty() {
                        let ignorer_historique = matches!(
                            ligne.trim().to_ascii_lowercase().as_str(),
                            "exit" | "top" | "up" | "end"
                        );
                        let contient_secret = self.ligne_contient_secret(&ligne)
                            || equipements::ligne_sensible(&ligne);
                        let historique = if self.contexte.mode == ModeCli::Operationnel {
                            &mut self.historique_operationnel
                        } else {
                            &mut self.historique_configuration
                        };
                        if !ignorer_historique && !contient_secret {
                            let memoire = if ligne.len() > HISTORIQUE_LIGNE_MAX {
                                let max_prefixe =
                                    HISTORIQUE_LIGNE_MAX.saturating_sub('…'.len_utf8());
                                let fin = (0..=max_prefixe)
                                    .rev()
                                    .find(|i| ligne.is_char_boundary(*i))
                                    .unwrap_or(0);
                                format!("{}…", &ligne[..fin])
                            } else {
                                ligne.clone()
                            };
                            if historique.last() != Some(&memoire) {
                                historique.push(memoire);
                            }
                            if historique.len() > HISTORIQUE_MAX {
                                historique.remove(0);
                            }
                        }
                        let (reponse, fermer) = self.executer(&ligne).await;
                        out.extend_from_slice(reponse.as_bytes());
                        self.fermee |= fermer;
                    }
                    if !self.fermee {
                        out.extend_from_slice(self.invite().as_bytes());
                    }
                }
                0x03 => {
                    self.ligne.clear();
                    self.curseur = 0;
                    self.index_historique = None;
                    self.pages_suivantes.clear();
                    self.collage_en_cours = false;
                    self.collage_debut = None;
                    self.collage_octets = 0;
                    out.extend_from_slice(b"\r\n");
                }
                0x04 if self.ligne.is_empty() => {
                    out.extend_from_slice(self.fermer().await.as_bytes());
                    self.fermee = true;
                }
                0x1a => {
                    self.contexte.mode = ModeCli::Operationnel;
                    self.contexte.position = None;
                    self.positions_precedentes.clear();
                    // L'historique change avec le mode : la position dans l'ancien n'a plus de sens.
                    self.index_historique = None;
                    out.extend_from_slice(b"\r\n");
                }
                0x10 => {
                    self.rappeler_historique(true);
                    out.extend_from_slice(self.ligne.as_bytes());
                }
                0x0e => {
                    self.rappeler_historique(false);
                    out.extend_from_slice(self.ligne.as_bytes());
                }
                0x01 => self.curseur = 0,
                0x05 => self.curseur = self.ligne.len(),
                0x15 => {
                    self.ligne.clear();
                    self.curseur = 0;
                    self.index_historique = None;
                }
                0x17 => {
                    let fin_mot = self.curseur;
                    while self.curseur > 0
                        && self.ligne[..self.curseur].ends_with(char::is_whitespace)
                    {
                        self.curseur = self.precedent_caractere(self.curseur);
                    }
                    while self.curseur > 0
                        && !self.ligne[..self.curseur].ends_with(char::is_whitespace)
                    {
                        self.curseur = self.precedent_caractere(self.curseur);
                    }
                    self.ligne.replace_range(self.curseur..fin_mot, "");
                    ligne_a_redessiner = true;
                }
                0x08 | 0x7f => {
                    if self.curseur > 0 {
                        let p = self.precedent_caractere(self.curseur);
                        self.ligne.replace_range(p..self.curseur, "");
                        self.curseur = p;
                        ligne_a_redessiner = true;
                    }
                }
                b'\t' => {
                    let ligne = &self.ligne[..self.curseur];
                    let props = match self.equipment_proposals(ligne).await {
                        Some(props) => props,
                        None => {
                            let schema = self.contexte_portes.coeur.schema_serveur();
                            completer(ligne, &self.contexte, &schema, None)
                        }
                    };
                    let debut_mot = self.ligne[..self.curseur]
                        .rfind(char::is_whitespace)
                        .map_or(0, |i| i + 1);
                    let prefixe = &self.ligne[debut_mot..self.curseur];
                    if props.len() == 1
                        && let Some(p) = props.first()
                        && p.texte.starts_with(prefixe)
                    {
                        let suffixe = &p.texte[prefixe.len()..];
                        self.inserer(suffixe);
                        ligne_a_redessiner = true;
                    } else if props.len() > 1 {
                        ligne_a_redessiner = true;
                    }
                }
                b'?' => {
                    let ligne = &self.ligne[..self.curseur];
                    let propositions = match self.equipment_proposals(ligne).await {
                        Some(props) => props,
                        None => {
                            let schema = self.contexte_portes.coeur.schema_serveur();
                            completer(ligne, &self.contexte, &schema, None)
                        }
                    };
                    if !propositions.is_empty() {
                        out.extend_from_slice(b"\r\n");
                        for proposition in propositions {
                            out.extend_from_slice(proposition.texte.as_bytes());
                            out.extend_from_slice(b"  ");
                        }
                        out.extend_from_slice(b"\r\n");
                    }
                    self.redessiner(&mut out);
                    ligne_a_redessiner = false;
                }
                b' ' if !self.pages_suivantes.is_empty() => {
                    if let Some(page) = self.pages_suivantes.pop_front() {
                        out.extend_from_slice(page.as_bytes());
                        if !self.pages_suivantes.is_empty() {
                            out.extend_from_slice(b"--More--");
                        }
                    }
                }
                b if b.is_ascii_graphic() || b == b' ' => {
                    if self.ligne.len() >= max {
                        out.extend_from_slice(
                            b"\r\nErreur : ligne trop longue (limite atteinte)\r\n",
                        );
                        self.ligne.clear();
                        self.curseur = 0;
                    } else {
                        let c = char::from(b);
                        self.inserer(&c.to_string());
                        ligne_a_redessiner = true;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if ligne_a_redessiner {
            self.redessiner(&mut out);
        }
        SortieSession {
            octets: out,
            fermer: self.fermee,
        }
    }

    fn precedent_caractere(&self, pos: usize) -> usize {
        self.ligne[..pos]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i)
    }

    fn redessiner(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"\r\x1b[K");
        out.extend_from_slice(self.invite().as_bytes());
        if !self.ligne_contient_secret(&self.ligne) && !equipements::ligne_sensible(&self.ligne) {
            out.extend_from_slice(self.ligne.as_bytes());
            let apres_curseur = self.ligne[self.curseur..].chars().count();
            if apres_curseur > 0 {
                out.extend_from_slice(format!("\x1b[{apres_curseur}D").as_bytes());
            }
        }
    }

    fn suivant_caractere(&self, pos: usize) -> usize {
        self.ligne[pos..]
            .char_indices()
            .nth(1)
            .map_or(self.ligne.len(), |(i, _)| pos + i)
    }
    fn inserer(&mut self, texte: &str) {
        self.ligne.insert_str(self.curseur, texte);
        self.curseur += texte.len();
    }
    fn rappeler_historique(&mut self, precedent: bool) {
        let historique = if self.contexte.mode == ModeCli::Operationnel {
            &self.historique_operationnel
        } else {
            &self.historique_configuration
        };
        if historique.is_empty() {
            return;
        }
        // Une position qui dépasse l'historique courant (changement de mode) est oubliée, jamais lue.
        let actuel = self.index_historique.filter(|n| *n <= historique.len());
        let index = match (actuel, precedent) {
            (None, true) => historique.len() - 1,
            (None, false) => return,
            (Some(0), true) => return,
            (Some(n), true) => n - 1,
            (Some(n), false) if n >= historique.len() - 1 => {
                self.index_historique = Some(historique.len());
                self.ligne.clear();
                self.curseur = 0;
                return;
            }
            (Some(n), false) => n + 1,
        };
        let Some(ligne) = historique.get(index) else {
            self.index_historique = None;
            return;
        };
        self.ligne = ligne.clone();
        self.index_historique = Some(index);
        self.curseur = self.ligne.len();
    }

    fn ligne_contient_secret(&self, ligne: &str) -> bool {
        ligne_contient_secret(ligne)
    }

    async fn fermer(&self) -> String {
        let changements = self
            .candidate_modifiee
            .load(std::sync::atomic::Ordering::Acquire);
        let fin = self
            .contexte_portes
            .coeur
            .session_terminee(self.info.id)
            .await;
        self.contexte_portes.sessions.fermer(self.info.id);
        let mut message = String::new();
        if changements {
            message.push_str("Des changements non commités restent dans candidate.\r\n");
        }
        if !self.attente().est_vide() {
            message.push_str("Des changements d'inventaire non commités sont perdus.\r\n");
        }
        if let Err(e) = fin {
            message.push_str(&format!("Erreur lors de la fin de session : {e}\r\n"));
        }
        message
    }

    async fn executer(&mut self, brut: &str) -> (String, bool) {
        let ligne = brut.trim();
        if ligne.is_empty() {
            return (String::new(), false);
        }
        let lower = ligne.to_ascii_lowercase();
        if let Some(analyse) = equipements::analyser(ligne) {
            return (self.ligne_equipement(analyse).await, false);
        }
        if lower == "logout" || lower == "exit" && self.contexte.mode == ModeCli::Operationnel {
            let message = self.fermer().await;
            return (format!("{message}Session fermée.\r\n"), true);
        }
        if lower == "configure" && self.contexte.mode == ModeCli::Operationnel {
            self.contexte.mode = ModeCli::Configuration;
            self.contexte.position = None;
            return (String::new(), false);
        }
        if lower == "show cli" {
            return (
                format!(
                    "Screen width: {}\r\nScreen length: {}\r\nHistory: {}\r\nIdle timeout: {:?}\r\nPagination: more\r\nCompletion: espace\r\n",
                    self.terminal.colonnes,
                    self.terminal.lignes,
                    HISTORIQUE_MAX,
                    self.contexte_portes.limites.inactivite_cli
                ),
                false,
            );
        }
        if lower == "who" {
            let s = self
                .contexte_portes
                .sessions
                .lister()
                .into_iter()
                .map(|s| {
                    let courant = if s.id == self.info.id { "* " } else { "  " };
                    format!("{courant}{} {}\r\n", s.id, s.identite.nom)
                })
                .collect::<String>();
            return (s, false);
        }
        if lower.starts_with("logout session ") {
            let parsed = lower
                .split_whitespace()
                .nth(2)
                .and_then(|x| x.parse::<u32>().ok());
            if let Some(id) = parsed {
                if id == self.info.id {
                    return (
                        "Erreur : impossible de fermer sa propre session\r\n".to_owned(),
                        false,
                    );
                }
                return (
                    match self
                        .contexte_portes
                        .sessions
                        .demander_fermeture(id, &self.info.identite)
                    {
                        Ok(()) => match self.contexte_portes.coeur.session_terminee(id).await {
                            Ok(()) => "Fermeture demandée.\r\n".to_owned(),
                            Err(erreur) => format!("Erreur : {erreur}\r\n"),
                        },
                        Err(e) => format!("Erreur : {e}\r\n"),
                    },
                    false,
                );
            }
        }
        if commande_reservee_configuration(&lower) && self.contexte.mode != ModeCli::Configuration {
            return (
                "Erreur : commande réservée au mode configuration\r\n".to_owned(),
                false,
            );
        }
        if lower == "commit and-quit" {
            let (s, _) = self.commit(None, None, None, false).await;
            if !s.starts_with("Erreur :") {
                self.contexte.mode = ModeCli::Operationnel;
                self.contexte.position = None;
            }
            return (s, false);
        }
        if lower == "commit check" {
            let r = self
                .contexte_portes
                .coeur
                .valider(&self.info.identite, Datastore::Candidate)
                .await;
            return (
                r.map_or_else(
                    |e| format!("Erreur : {}\r\n", rendu_erreur(&e)),
                    |_| "Configuration validée.\r\n".to_owned(),
                ),
                false,
            );
        }
        if lower == "abort" {
            self.attente().vider();
            let r = self
                .contexte_portes
                .coeur
                .annuler_candidate(&self.info.identite)
                .await;
            if r.is_ok() {
                self.candidate_modifiee
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            self.contexte.mode = ModeCli::Operationnel;
            self.contexte.position = None;
            return (
                r.map_or_else(|e| format!("Erreur : {e}\r\n"), |_| String::new()),
                false,
            );
        }
        if lower == "revert" {
            self.attente().vider();
            let r = self
                .contexte_portes
                .coeur
                .annuler_candidate(&self.info.identite)
                .await;
            if r.is_ok() {
                self.candidate_modifiee
                    .store(false, std::sync::atomic::Ordering::Release);
            }
            return (
                r.map_or_else(|e| format!("Erreur : {e}\r\n"), |_| String::new()),
                false,
            );
        }
        if lower.starts_with("revert ") {
            return self.revert_chemin(ligne["revert ".len()..].trim()).await;
        }
        if lower.starts_with("delete ") {
            return self
                .editer_candidat(ligne["delete ".len()..].trim(), "delete")
                .await;
        }
        if lower.starts_with("copy ")
            || lower.starts_with("rename ")
            || lower.starts_with("insert ")
            || lower.starts_with("move ")
        {
            let (action, reste) = ligne.split_once(' ').unwrap_or((ligne, ""));
            return self
                .editer_candidat(reste.trim(), &action.to_ascii_lowercase())
                .await;
        }
        if lower == "top" {
            self.contexte.position = None;
            self.positions_precedentes.clear();
            return (String::new(), false);
        }
        if lower == "end"
            || lower == "ex"
                && !self
                    .contexte_portes
                    .coeur
                    .schema_serveur()
                    .racines()
                    .iter()
                    .any(|racine| racine.nom() == "ex")
        {
            self.contexte.mode = ModeCli::Operationnel;
            self.contexte.position = None;
            return (String::new(), false);
        }
        if lower.starts_with("show history") {
            let limit = lower
                .split_whitespace()
                .nth(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20)
                .min(1000);
            let historique = if self.contexte.mode == ModeCli::Operationnel {
                &self.historique_operationnel
            } else {
                &self.historique_configuration
            };
            let debut = historique.len().saturating_sub(limit);
            return (
                historique[debut..]
                    .iter()
                    .enumerate()
                    .map(|(i, ligne)| format!("{}  {}\r\n", debut + i + 1, ligne))
                    .collect(),
                false,
            );
        }
        if lower == "show"
            || lower == "show configuration"
            || lower.starts_with("show running-config")
            || lower.starts_with("show full-configuration")
            || lower.starts_with("show configuration running")
            || lower == "show configuration commit changes"
        {
            return self.afficher(ligne).await;
        }
        if lower.starts_with("commit")
            && let Ok(CommandeCli::Commit {
                confirme,
                commentaire,
                etiquette,
                sans_effet,
            }) = self.analyser(ligne).await
        {
            return self
                .commit(confirme, commentaire, etiquette, sans_effet)
                .await;
        }
        if lower == "validate" {
            let r = self
                .contexte_portes
                .coeur
                .valider(&self.info.identite, Datastore::Candidate)
                .await;
            return (
                r.map_or_else(
                    |e| format!("Erreur : {}\r\n", rendu_erreur(&e)),
                    |_| "Configuration validée.\r\n".to_owned(),
                ),
                false,
            );
        }
        if lower == "exit" && self.contexte.mode == ModeCli::Configuration {
            if self.contexte.position.is_some() {
                self.contexte.position = self.positions_precedentes.pop().flatten();
                return (String::new(), false);
            }
            self.contexte.mode = ModeCli::Operationnel;
            return (String::new(), false);
        }
        let parsed = self.analyser(ligne).await;
        match parsed {
            Ok(CommandeCli::Configurer) => {
                self.contexte.mode = ModeCli::Configuration;
                self.contexte.position = None;
                (String::new(), false)
            }
            Ok(CommandeCli::Aide) => (
                "Commandes : show, configure, commit, abort, exit\r\n".to_owned(),
                false,
            ),
            Ok(CommandeCli::Racine) => {
                self.contexte.position = None;
                self.positions_precedentes.clear();
                (String::new(), false)
            }
            Ok(CommandeCli::Monter) => {
                if self.contexte.position.is_some() {
                    self.contexte.position = self.positions_precedentes.pop().flatten();
                }
                (String::new(), false)
            }
            Ok(CommandeCli::Sortir) => {
                self.contexte.mode = ModeCli::Operationnel;
                self.contexte.position = None;
                (String::new(), false)
            }
            Ok(CommandeCli::Definir { cible, valeur })
                if self.contexte.mode == ModeCli::Configuration =>
            {
                if valeur.is_none() && !self.est_liste_feuilles(&cible).await {
                    self.positions_precedentes
                        .push(self.contexte.position.clone());
                    self.contexte.position = Some(cible);
                    (String::new(), false)
                } else {
                    self.modifier(cible, valeur, false).await
                }
            }
            Ok(CommandeCli::Definir { cible, valeur }) => self.modifier(cible, valeur, false).await,
            Ok(CommandeCli::Supprimer { cible }) => self.modifier(cible, None, true).await,
            Ok(CommandeCli::CiblesMultiples {
                cibles,
                valeur,
                suppression,
            }) => {
                let mut erreurs = String::new();
                for cible in cibles {
                    let (s, _) = self.modifier(cible, valeur.clone(), suppression).await;
                    if !s.is_empty() {
                        erreurs.push_str(&s);
                    }
                }
                (erreurs, false)
            }
            Ok(CommandeCli::Commit {
                confirme,
                commentaire,
                etiquette,
                sans_effet,
            }) => {
                self.commit(confirme, commentaire, etiquette, sans_effet)
                    .await
            }
            Ok(CommandeCli::Valider) => {
                let r = self
                    .contexte_portes
                    .coeur
                    .valider(&self.info.identite, Datastore::Candidate)
                    .await;
                (
                    r.map_or_else(
                        |e| format!("Erreur : {}\r\n", rendu_erreur(&e)),
                        |_| "Configuration validée.\r\n".to_owned(),
                    ),
                    false,
                )
            }
            Ok(CommandeCli::Abandonner) => {
                self.attente().vider();
                let r = self
                    .contexte_portes
                    .coeur
                    .annuler_candidate(&self.info.identite)
                    .await;
                if r.is_ok() {
                    self.candidate_modifiee
                        .store(false, std::sync::atomic::Ordering::Release);
                }
                (
                    r.map_or_else(|e| format!("Erreur : {e}\r\n"), |_| String::new()),
                    false,
                )
            }
            Ok(CommandeCli::Show { .. }) => self.afficher(ligne).await,
            Ok(CommandeCli::Vide) => (String::new(), false),
            Ok(_) => ("Commande non prise en charge.\r\n".to_owned(), false),
            Err(e) => (format!("Erreur : {}\r\n", e.message), false),
        }
    }

    async fn est_liste_feuilles(&self, cible: &crate::tls::CibleNord) -> bool {
        let schema = if let Some(id) = cible.equipement() {
            match self.contexte_portes.coeur.schema_equipement(id).await {
                Ok(schema) => schema,
                Err(_) => return false,
            }
        } else {
            self.contexte_portes.coeur.schema_serveur()
        };
        let mut etapes = cible.chemin().etapes().to_vec();
        if let Some(dernier) = etapes.last_mut() {
            dernier.predicat = nos_data::chemin::Predicat::Aucun;
        }
        let chemin = nos_data::chemin::CheminDonnees::depuis_etapes(etapes);
        schema
            .noeud(&chemin.to_string())
            .is_ok_and(|noeud| noeud.genre() == GenreNoeud::ListeFeuilles)
    }

    async fn analyser(&self, ligne: &str) -> Result<CommandeCli, super::analyse::ErreurAnalyse> {
        let schema = self.contexte_portes.coeur.schema_serveur();
        let identifiant = equipement_vise(ligne, &self.contexte)?;
        let schema_equipement = match identifiant {
            Some(id) => Some(
                self.contexte_portes
                    .coeur
                    .schema_equipement(&id)
                    .await
                    .map_err(|e| super::analyse::ErreurAnalyse {
                        position: 0,
                        message: rendu_erreur(&e),
                        attendus: Vec::new(),
                    })?,
            ),
            None => None,
        };
        let normalise = if ligne.eq_ignore_ascii_case("commit confirmed") {
            "commit confirmed 600".to_owned()
        } else {
            ligne.to_owned()
        };
        let mut contexte = self.contexte.clone();
        if ligne.starts_with("ex ") {
            contexte.position = None;
        }
        analyser_ligne(&normalise, &contexte, &schema, schema_equipement.as_deref())
    }

    async fn modifier(
        &self,
        cible: crate::tls::CibleNord,
        valeur: Option<String>,
        suppression: bool,
    ) -> (String, bool) {
        let racine = match &cible {
            crate::tls::CibleNord::Serveur(_) => {
                crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine())
            }
            crate::tls::CibleNord::Equipement { id, .. } => crate::tls::CibleNord::Equipement {
                id: id.clone(),
                chemin: nos_data::chemin::CheminDonnees::racine(),
            },
        };
        let lu = self
            .contexte_portes
            .coeur
            .lire_config(
                &self.info.identite,
                Datastore::Candidate,
                &racine,
                VersionLue::Courante,
            )
            .await;
        let mut arbre = match lu {
            Ok(Some(a)) => a,
            Ok(None) if cible.equipement().is_some() => {
                return (
                    "Erreur : configuration de l'équipement absente\r\n".to_owned(),
                    false,
                );
            }
            Ok(None) => {
                nos_data::arbre::ArbreDonnees::nouveau(self.contexte_portes.coeur.schema_serveur())
            }
            Err(e) => return (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
        };
        let mut chemin_schema = cible.chemin().etapes().to_vec();
        if let Some(dernier) = chemin_schema.last_mut() {
            dernier.predicat = nos_data::chemin::Predicat::Aucun;
        }
        let schema_chemin = nos_data::chemin::CheminDonnees::depuis_etapes(chemin_schema);
        let est_liste_feuilles = arbre
            .schema()
            .noeud(&schema_chemin.to_string())
            .is_ok_and(|noeud| noeud.genre() == GenreNoeud::ListeFeuilles);
        let resultat = if suppression {
            match arbre.supprimer(cible.chemin()) {
                Ok(true) => Ok(()),
                Ok(false) => return (String::new(), false),
                Err(e) => Err(e),
            }
        } else if est_liste_feuilles && valeur.is_none() {
            match arbre.creer(cible.chemin()) {
                Ok(true) => Ok(()),
                Ok(false) => return (String::new(), false),
                Err(e) => Err(e),
            }
        } else {
            match valeur {
                Some(v) => arbre.definir_texte(cible.chemin(), &v),
                None => return ("Erreur : valeur requise\r\n".to_owned(), false),
            }
        };
        if let Err(e) = resultat {
            return (format!("Erreur : {e}\r\n"), false);
        }
        let operation = if suppression {
            GenreOperation::Effacement
        } else if est_liste_feuilles {
            GenreOperation::Creation
        } else {
            GenreOperation::Remplacement
        };
        let valeur = if suppression {
            None
        } else {
            arbre
                .obtenir(cible.chemin())
                .and_then(|vue| vue.valeur())
                .cloned()
        };
        let mut edition = Edition::nouvelle(arbre.schema().clone());
        if let Err(e) = edition.ajouter(cible.chemin(), Some(operation), valeur, None) {
            return (format!("Erreur : {e}\r\n"), false);
        }
        let modification = ModificationNord {
            equipement: cible.equipement().cloned(),
            cible: CibleModification::Edition(edition),
        };
        match self
            .contexte_portes
            .coeur
            .modifier_candidate(&self.info.identite, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modifiee
                    .store(true, std::sync::atomic::Ordering::Release);
                (String::new(), false)
            }
            Err(e) => (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
        }
    }

    async fn lire_candidate(
        &self,
        cible: &crate::tls::CibleNord,
    ) -> Result<nos_data::arbre::ArbreDonnees, String> {
        let root = match cible {
            crate::tls::CibleNord::Serveur(_) => {
                crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine())
            }
            crate::tls::CibleNord::Equipement { id, .. } => crate::tls::CibleNord::Equipement {
                id: id.clone(),
                chemin: nos_data::chemin::CheminDonnees::racine(),
            },
        };
        match self
            .contexte_portes
            .coeur
            .lire_config(
                &self.info.identite,
                Datastore::Candidate,
                &root,
                VersionLue::Courante,
            )
            .await
        {
            Ok(Some(arbre)) => Ok(arbre),
            Ok(None) => Err("configuration candidate absente".to_owned()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn enregistrer_candidate(
        &self,
        avant: &nos_data::arbre::ArbreDonnees,
        arbre: nos_data::arbre::ArbreDonnees,
        cible: &crate::tls::CibleNord,
    ) -> (String, bool) {
        let edition = match nos_data::diff::diff(avant, &arbre) {
            // Rien ne change (`revert` d'un nœud déjà égal, `move` sans effet) : rien n'est envoyé et
            // `candidate` n'est pas marqué modifié.
            Ok(difference) if difference.est_vide() => return (String::new(), false),
            Ok(difference) => difference.en_edition(nos_data::fusion::Suppression::Delete),
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
        };
        let modification = ModificationNord {
            equipement: cible.equipement().cloned(),
            cible: CibleModification::Edition(edition),
        };
        match self
            .contexte_portes
            .coeur
            .modifier_candidate(&self.info.identite, vec![modification])
            .await
        {
            Ok(()) => {
                self.candidate_modifiee
                    .store(true, std::sync::atomic::Ordering::Release);
                (String::new(), false)
            }
            Err(e) => (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
        }
    }

    async fn cible_analysee(&self, chemin: &str) -> Result<crate::tls::CibleNord, String> {
        match self.analyser(&format!("show {}", chemin)).await {
            Ok(CommandeCli::Show {
                cible: Some(cible), ..
            }) => Ok(cible),
            Ok(_) => Err("cible de données attendue".to_owned()),
            Err(e) => Err(e.message),
        }
    }

    async fn revert_chemin(&self, texte: &str) -> (String, bool) {
        let cible = match self.cible_analysee(texte).await {
            Ok(c) => c,
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
        };
        let racine = match &cible {
            crate::tls::CibleNord::Serveur(_) => {
                crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine())
            }
            crate::tls::CibleNord::Equipement { id, .. } => crate::tls::CibleNord::Equipement {
                id: id.clone(),
                chemin: nos_data::chemin::CheminDonnees::racine(),
            },
        };
        let candidate = self
            .contexte_portes
            .coeur
            .lire_config(
                &self.info.identite,
                Datastore::Candidate,
                &racine,
                VersionLue::Courante,
            )
            .await;
        let running = self
            .contexte_portes
            .coeur
            .lire_config(
                &self.info.identite,
                Datastore::Running,
                &racine,
                VersionLue::Courante,
            )
            .await;
        let (Ok(Some(mut candidate)), Ok(Some(running))) = (candidate, running) else {
            return ("Erreur : configuration indisponible\r\n".to_owned(), false);
        };
        let avant = candidate.clone();
        let texte_cible = cible.chemin().to_string();
        if candidate.supprimer(cible.chemin()).is_err() {
            return ("Erreur : cible invalide\r\n".to_owned(), false);
        }
        if let Some(vue) = running.obtenir(cible.chemin()) {
            let cible_liste = vue.schema().genre() == GenreNoeud::Liste;
            if cible_liste {
                let _ = candidate.creer(cible.chemin());
            }
            let valeurs = running
                .parcourir()
                .filter_map(|(chemin, vue)| {
                    let texte = chemin.to_string();
                    (texte == texte_cible
                        || texte
                            .strip_prefix(&texte_cible)
                            .is_some_and(|s| s.starts_with('/')))
                    .then(|| vue.valeur().map(|v| (chemin, v.canonique())))
                    .flatten()
                })
                .collect::<Vec<_>>();
            for (chemin, valeur) in valeurs {
                if candidate.definir_texte(&chemin, &valeur).is_err() {
                    return ("Erreur : restauration impossible\r\n".to_owned(), false);
                }
            }
        }
        self.enregistrer_candidate(&avant, candidate, &cible).await
    }

    async fn editer_candidat(&self, reste: &str, action: &str) -> (String, bool) {
        let mots = reste.split_whitespace().collect::<Vec<_>>();
        if mots.len() < 2 {
            return ("Erreur : arguments insuffisants\r\n".to_owned(), false);
        }
        let (path_words, arg) = match action {
            "insert" | "move" | "copy" | "rename" => {
                (&mots[..mots.len() - 1], mots[mots.len() - 1])
            }
            _ => (&mots[..], ""),
        };
        let path = path_words.join(" ");
        let cible = match self.cible_analysee(&path).await {
            Ok(c) => c,
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
        };
        let mut arbre = match self.lire_candidate(&cible).await {
            Ok(a) => a,
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
        };
        let avant = arbre.clone();
        match action {
            "delete" => match arbre.supprimer(cible.chemin()) {
                Ok(true) => {}
                Ok(false) => return (String::new(), false),
                Err(e) => return (format!("Erreur : {e}\r\n"), false),
            },
            "insert" => {
                if let Err(e) = arbre.creer(cible.chemin()) {
                    return (format!("Erreur : {e}\r\n"), false);
                }
                let position = if arg == "first" {
                    nos_data::arbre::Position::Premier
                } else {
                    nos_data::arbre::Position::Dernier
                };
                if let Err(e) = arbre.placer(cible.chemin(), position) {
                    return (format!("Erreur : {e}\r\n"), false);
                }
            }
            "move" => {
                let position = if arg == "first" {
                    nos_data::arbre::Position::Premier
                } else {
                    nos_data::arbre::Position::Dernier
                };
                if let Err(e) = arbre.placer(cible.chemin(), position) {
                    return (format!("Erreur : {e}\r\n"), false);
                }
            }
            "copy" | "rename" => {
                let source = cible.chemin().to_string();
                let Some(debut) = source.rfind("='") else {
                    return (
                        "Erreur : la cible doit être une entrée de liste\r\n".to_owned(),
                        false,
                    );
                };
                let Some(fin_rel) = source[debut + 2..].find('\'') else {
                    return ("Erreur : clé de liste invalide\r\n".to_owned(), false);
                };
                let fin = debut + 2 + fin_rel;
                let destination = format!("{}{}{}", &source[..debut + 2], arg, &source[fin..]);
                let Ok(destination) = nos_data::chemin::CheminDonnees::analyser(&destination)
                else {
                    return ("Erreur : clé invalide\r\n".to_owned(), false);
                };
                let cles = arbre
                    .obtenir(cible.chemin())
                    .map(|vue| {
                        vue.schema()
                            .cles()
                            .iter()
                            .map(|cle| cle.nom().to_owned())
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let champs = arbre
                    .parcourir()
                    .filter_map(|(chemin, vue)| {
                        let t = chemin.to_string();
                        let suffixe = t.strip_prefix(&source)?;
                        if !suffixe.is_empty() && !suffixe.starts_with('/') {
                            return None;
                        }
                        if cles.iter().any(|cle| suffixe == format!("/{}", cle)) {
                            return None;
                        }
                        let cible = nos_data::chemin::CheminDonnees::analyser(&format!(
                            "{}{}",
                            destination, suffixe
                        ))
                        .ok()?;
                        vue.valeur().map(|v| (cible, v.canonique()))
                    })
                    .collect::<Vec<_>>();
                if arbre.creer(&destination).is_err() {
                    return (
                        "Erreur : destination invalide ou existante\r\n".to_owned(),
                        false,
                    );
                }
                for (chemin, valeur) in champs {
                    if let Err(e) = arbre.definir_texte(&chemin, &valeur) {
                        return (format!("Erreur : {e}\r\n"), false);
                    }
                }
                if action == "rename" && arbre.supprimer(cible.chemin()).is_err() {
                    return (
                        "Erreur : suppression de la source impossible\r\n".to_owned(),
                        false,
                    );
                }
            }
            _ => return ("Erreur : commande inconnue\r\n".to_owned(), false),
        }
        self.enregistrer_candidate(&avant, arbre, &cible).await
    }

    fn attente(&self) -> std::sync::MutexGuard<'_, Attente> {
        self.inventaire_en_attente
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ligne de gestion d'équipement (module `equipements`) : champ ou retrait mis en attente jusqu'au
    /// `commit`, ou action immédiate adressée au cœur.
    async fn ligne_equipement(&mut self, analyse: Result<LigneEquipement, String>) -> String {
        match analyse {
            Err(message) => format!("Erreur : {message}\r\n"),
            Ok(LigneEquipement::Action(demande)) => match self.demander_equipement(demande).await {
                Ok(texte) | Err(texte) => texte,
            },
            Ok(_) if self.contexte.mode != ModeCli::Configuration => {
                "Erreur : commande réservée au mode configuration\r\n".to_owned()
            }
            Ok(LigneEquipement::Champ { id, champ }) => {
                self.attente().champ(id, champ);
                String::new()
            }
            Ok(LigneEquipement::Retrait(id)) => {
                self.attente().retrait(id);
                String::new()
            }
        }
    }

    /// Droit puis appel du cœur. `Ok` : texte à écrire ; `Err` : texte d'erreur déjà mis en forme.
    async fn demander_equipement(
        &self,
        demande: crate::tls::DemandeEquipement,
    ) -> Result<String, String> {
        let cible = crate::tls::CibleNord::Equipement {
            id: demande.equipement().clone(),
            chemin: nos_data::chemin::CheminDonnees::racine(),
        };
        let coeur = &self.contexte_portes.coeur;
        if coeur
            .autoriser(&self.info.identite, demande.action(), &cible)
            .is_err()
        {
            return Err("Erreur : accès refusé\r\n".to_owned());
        }
        match coeur.gerer_equipement(&self.info.identite, demande).await {
            Ok(resultat) => {
                let texte = resultat.texte.replace("\r\n", "\n").replace('\n', "\r\n");
                Ok(texte)
            }
            Err(e) => Err(format!("Erreur : {}\r\n", rendu_erreur(&e))),
        }
    }

    /// Applique les équipements en attente, un par un, dans l'ordre de saisie. Au premier refus :
    /// arrêt, les restants (et celui qui a échoué) restent en attente.
    async fn appliquer_inventaire(&self) -> Result<String, String> {
        let demandes = self.attente().demandes();
        let mut sortie = String::new();
        let mut faits = Vec::new();
        for demande in demandes {
            let id = demande.equipement().clone();
            match self.demander_equipement(demande).await {
                Ok(texte) => {
                    sortie.push_str(&texte);
                    faits.push(id);
                }
                Err(erreur) => {
                    self.attente().retirer_faits(&faits);
                    return Err(format!("{sortie}{erreur}"));
                }
            }
        }
        self.attente().retirer_faits(&faits);
        Ok(sortie)
    }

    async fn commit(
        &self,
        confirme: Option<u32>,
        commentaire: Option<String>,
        etiquette: Option<String>,
        sans_effet: bool,
    ) -> (String, bool) {
        if self.attente().est_vide() {
            return self
                .commit_candidate(confirme, commentaire, etiquette, sans_effet)
                .await;
        }
        let candidate_modifiee = self
            .candidate_modifiee
            .load(std::sync::atomic::Ordering::Acquire);
        let mut sortie = if sans_effet {
            self.attente().apercu()
        } else {
            match self.appliquer_inventaire().await {
                Ok(texte) => texte,
                Err(erreur) => return (erreur, false),
            }
        };
        if !candidate_modifiee && confirme.is_none() {
            if !sans_effet {
                sortie.push_str("Commit terminé.\r\n");
            }
            return (sortie, false);
        }
        let (suite, fermer) = self
            .commit_candidate(confirme, commentaire, etiquette, sans_effet)
            .await;
        sortie.push_str(&suite);
        (sortie, fermer)
    }

    async fn commit_candidate(
        &self,
        confirme: Option<u32>,
        commentaire: Option<String>,
        etiquette: Option<String>,
        sans_effet: bool,
    ) -> (String, bool) {
        if confirme.is_none()
            && !sans_effet
            && matches!(
                self.contexte_portes.coeur.etat_confirmation().await,
                Ok(Some(_))
            )
        {
            return match self
                .contexte_portes
                .coeur
                .confirmer(&self.info.identite, None)
                .await
            {
                Ok(()) => ("Commit confirmé.\r\n".to_owned(), false),
                Err(e) => (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
            };
        }
        let plan = match self
            .contexte_portes
            .coeur
            .preparer_plan_candidate(&self.info.identite)
            .await
        {
            Ok(p) => p,
            Err(e) => return (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
        };
        let mut options = OptionsCommitNord::nouvelles("cli commit");
        options.commentaire = commentaire;
        options.etiquette = etiquette;
        options.sans_effet = sans_effet;
        options.confirme = confirme.map(|s| crate::tls::ConfirmeNord {
            delai: std::time::Duration::from_secs(u64::from(s)),
            persist: None,
        });
        let resultat = self
            .contexte_portes
            .coeur
            .appliquer_plan(&self.info.identite, &plan, &options)
            .await;
        match resultat {
            Ok(r) if sans_effet => (format!("{}\r\n", r.plan_texte.unwrap_or_default()), false),
            Ok(_) => {
                self.candidate_modifiee
                    .store(false, std::sync::atomic::Ordering::Release);
                ("Commit terminé.\r\n".to_owned(), false)
            }
            Err(e) => (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
        }
    }

    async fn afficher(&mut self, ligne: &str) -> (String, bool) {
        let lower = ligne.to_ascii_lowercase();
        let commande = self.analyser(ligne).await;
        let (source, cible, filtres) = match &commande {
            Ok(CommandeCli::Show {
                source,
                cible,
                filtres,
                ..
            }) => (
                match source {
                    SourceShow::Candidate | SourceShow::Differences => Datastore::Candidate,
                    SourceShow::Running | SourceShow::Historique => Datastore::Running,
                },
                cible.clone(),
                filtres.clone(),
            ),
            _ => (
                if self.contexte.mode == ModeCli::Configuration {
                    Datastore::Candidate
                } else {
                    Datastore::Running
                },
                None,
                Vec::new(),
            ),
        };
        let source = if lower.starts_with("show running-config")
            || lower.starts_with("show configuration running")
        {
            Datastore::Running
        } else {
            source
        };
        let root = crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine());
        let cible_lue = cible.as_ref().unwrap_or(&root);
        let lecture_etat = lower.contains(" etat") || lower.ends_with(" etat");
        let arbre = match if lecture_etat {
            self.contexte_portes
                .coeur
                .lire_etat(&self.info.identite, cible_lue)
                .await
        } else {
            self.contexte_portes
                .coeur
                .lire_config(&self.info.identite, source, cible_lue, VersionLue::Courante)
                .await
        } {
            Ok(Some(a)) => a,
            Ok(None) => return (String::new(), false),
            Err(e) => return (format!("Erreur : {}\r\n", rendu_erreur(&e)), false),
        };
        let mut texte = if lower.contains("display xml") {
            encoder_xml(
                &arbre,
                &OptionsEncodage {
                    indentation: Some(2),
                    ..OptionsEncodage::default()
                },
            )
        } else if lower.contains("display json") {
            encoder_json(&arbre, &OptionsEncodageJson::default())
        } else {
            let mut lignes = rendu_cli(&arbre);
            if (lower == "show configuration" && self.contexte.mode == ModeCli::Configuration)
                || matches!(
                    &commande,
                    Ok(CommandeCli::Show {
                        source: SourceShow::Differences,
                        ..
                    })
                )
            {
                let running = self
                    .contexte_portes
                    .coeur
                    .lire_config(
                        &self.info.identite,
                        Datastore::Running,
                        &root,
                        VersionLue::Courante,
                    )
                    .await;
                if let Ok(Some(running)) = running {
                    let anciennes = rendu_cli(&running)
                        .lines()
                        .map(str::to_owned)
                        .collect::<std::collections::HashSet<_>>();
                    lignes = lignes
                        .lines()
                        .filter(|l| !anciennes.contains(*l))
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                        .join("\n");
                }
            }
            for filtre in &filtres {
                match filtre {
                    FiltreSortie::Inclure(texte) => {
                        lignes = lignes
                            .lines()
                            .filter(|l| l.contains(texte))
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                    FiltreSortie::Exclure(texte) => {
                        lignes = lignes
                            .lines()
                            .filter(|l| !l.contains(texte))
                            .collect::<Vec<_>>()
                            .join("\n")
                    }
                    FiltreSortie::Compter => lignes = lignes.lines().count().to_string(),
                    _ => {}
                }
            }
            lignes
        };
        if lower.contains("| nomore")
            || filtres.contains(&FiltreSortie::SansPagination)
            || self.terminal.lignes == 0
        {
            self.pagination = false;
        } else {
            let n = usize::from(self.terminal.lignes.max(1));
            let mut lignes = texte.lines().map(str::to_owned).collect::<Vec<_>>();
            if lignes.len() > n {
                self.pages_suivantes.clear();
                let suite = lignes.split_off(n);
                self.pages_suivantes = suite
                    .chunks(n)
                    .map(|page| format!("{}\r\n", page.join("\r\n")))
                    .collect();
                texte = format!("{}\r\n--More--", lignes.join("\r\n"));
            }
        }
        texte.push_str("\r\n");
        (texte, false)
    }
}

impl std::fmt::Debug for SessionCli {
    /// Utilisateur et mode seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionCli")
            .field("identite", &self.info.identite)
            .field("mode", &self.contexte.mode)
            .finish_non_exhaustive()
    }
}

impl SessionOctets for SessionCli {
    /// Voir [`SessionCli::ouverture_octets`].
    fn ouverture(&mut self) -> Vec<u8> {
        self.ouverture_octets()
    }

    /// Mémorise la nouvelle taille du terminal. Fonction écrite.
    fn redimensionner(&mut self, terminal: &ParametresTerminal) {
        self.terminal = terminal.clone();
    }

    /// Voir [`SessionCli::recevoir_octets`].
    fn recevoir<'a>(
        &'a mut self,
        octets: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = SortieSession> + Send + 'a>> {
        Box::pin(self.recevoir_octets(octets))
    }
}

/// Fabrique de sessions interactives. La fermeture déléguée par le serveur libère les verrous
/// détenus par la session et annule un commit confirmé qui n'a pas été persisté.
pub struct FabriqueCli {
    contexte_portes: Arc<ContextePortes>,
}

impl FabriqueCli {
    /// Construit une fabrique liée au cœur et au registre du serveur.
    pub fn nouvelle(contexte_portes: Arc<ContextePortes>) -> FabriqueCli {
        FabriqueCli { contexte_portes }
    }
}

impl FabriqueSessionCli for FabriqueCli {
    fn ouvrir(&self, info: InfoSession, terminal: ParametresTerminal) -> Box<dyn SessionOctets> {
        Box::new(SessionCli::nouvelle(
            self.contexte_portes.clone(),
            info,
            terminal,
        ))
    }

    fn session_fermee<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            let _ = self
                .contexte_portes
                .coeur
                .session_terminee(session.id)
                .await;
        })
    }
}

impl Drop for SessionCli {
    fn drop(&mut self) {
        // Le serveur appelle `session_fermee` pour les fermetures propres. Sur une coupure SSH
        // brutale, russh peut abandonner le canal sans livrer `channel_close` à son handler ; la
        // destruction de la session CLI assure alors le nettoyage des verrous du cœur.
        if self.fermee {
            return;
        }
        let coeur = self.contexte_portes.coeur.clone();
        let session = self.info.id;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = coeur.session_terminee(session).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::erreurs::{EtiquetteErreur, TypeErreur};
    #[test]
    fn historique_detecte_mots_secrets_separes_et_composes() {
        for ligne in [
            "set password hunter2",
            "set enable-password hunter2",
            "set secret-key hunter2",
            "set api_key hunter2",
            "set private-key hunter2",
            "set passwd hunter2",
            "set token hunter2",
        ] {
            assert!(ligne_contient_secret(ligne), "secret non détecté: {ligne}");
        }
        assert!(!ligne_contient_secret("show interface key-state"));
        assert!(!ligne_contient_secret("set description secretariat"));
    }

    #[test]
    fn rendu_erreur_protocole_affiche_le_chemin_en_display() {
        let erreur = crate::erreurs::ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: EtiquetteErreur::InvalidValue,
            chemin: Some("/ex-cli:ex/top/name".to_owned()),
            message: "valeur invalide".to_owned(),
            app_tag: None,
            info: Vec::new(),
        };
        let rendu = rendu_erreur(&erreur);
        assert!(rendu.starts_with("valeur invalide"));
        assert!(rendu.contains("/ex-cli:ex/top/name"));
        assert!(!rendu.contains("Protocole"));
    }

    #[test]
    fn commande_commit_and_quit_est_bloquee_hors_configuration() {
        assert!(commande_reservee_configuration("commit and-quit"));
        assert!(!commande_reservee_configuration("commit"));
    }

    mod session_reelle {
        use super::*;
        use crate::erreurs::ErreurNord;
        use crate::tls::{
            ActionAcces, Authentificateur, CibleNord, Coeur, EtatConfirmationNord, FuturCoeur,
            Identite, LimitesPortes, Methode, PlanNord, Porte, ResultatCommitNord,
        };
        use nos_data::arbre::ArbreDonnees;
        use nos_data::codec_json::ArbreOperation;
        use nos_data::fusion::{OperationParDefaut, appliquer_edition};
        use nos_store::historique::ResumeCommit;
        use nos_store::moteur::{Horodatage, IdEquipement};
        use nos_txn::plan::CibleModification;
        use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
        use std::net::IpAddr;
        use std::sync::{Mutex, OnceLock};

        const YANG: &str = r#"
module ex-cli {
  yang-version 1.1;
  namespace "urn:nos:test:ex-cli";
  prefix exc;
  container ex { container top {
    leaf name { type string; }
    leaf description { type string; }
    leaf mtu { type uint16; }
    leaf-list tags { type string; }
    list item { key "id"; ordered-by user; leaf id { type string; } leaf mtu { type uint16; } }
    list slot { key "num"; leaf num { type uint32; } leaf mtu { type uint16; } }
  } }
}
"#;

        fn schema() -> Arc<ContexteYang> {
            static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
            SCHEMA
                .get_or_init(|| {
                    Arc::new(
                        ConstructeurContexte::nouveau()
                            .ajouter_module_texte(YANG, FormatSource::Yang)
                            .and_then(ConstructeurContexte::compiler)
                            .unwrap_or_else(|e| panic!("schéma de test invalide : {e}")),
                    )
                })
                .clone()
        }

        fn arbre() -> ArbreDonnees {
            let mut a = ArbreDonnees::nouveau(schema());
            a.definir_texte(
                &nos_data::chemin::CheminDonnees::analyser("/ex-cli:ex/top/name").unwrap(),
                "R1",
            )
            .unwrap();
            let item =
                nos_data::chemin::CheminDonnees::analyser("/ex-cli:ex/top/item[id='a']").unwrap();
            a.creer(&item).unwrap();
            a.definir_texte(
                &nos_data::chemin::CheminDonnees::analyser("/ex-cli:ex/top/item[id='a']/mtu")
                    .unwrap(),
                "1400",
            )
            .unwrap();
            for num in ["1", "2"] {
                let ligne = format!("/ex-cli:ex/top/slot[num='{num}']");
                a.creer(&nos_data::chemin::CheminDonnees::analyser(&ligne).unwrap())
                    .unwrap();
            }
            a
        }

        fn erreur<'a, T: Send + 'a>() -> FuturCoeur<'a, T> {
            Box::pin(std::future::ready(Err(ErreurNord::Usage {
                message: "refus test".to_owned(),
            })))
        }

        #[derive(Default)]
        struct EtatSpy {
            candidate: Option<ArbreDonnees>,
            running: Option<ArbreDonnees>,
            appels: Vec<&'static str>,
            modifications: Vec<ModificationNord>,
            refuser: bool,
            echec_validation: bool,
            echec_lecture: bool,
            concurrent: bool,
            refuser_troisieme: bool,
            annulations: usize,
            terminees: usize,
        }

        struct CoeurSpy {
            etat: Mutex<EtatSpy>,
        }
        impl CoeurSpy {
            fn nouveau() -> Arc<Self> {
                Arc::new(Self {
                    etat: Mutex::new(EtatSpy {
                        candidate: Some(arbre()),
                        running: Some(arbre()),
                        ..EtatSpy::default()
                    }),
                })
            }
            fn g(&self) -> std::sync::MutexGuard<'_, EtatSpy> {
                self.etat
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }
            fn valeur(&self, chemin: &str) -> Option<String> {
                let e = self.g();
                let c = nos_data::chemin::CheminDonnees::analyser(chemin).ok()?;
                e.candidate
                    .as_ref()?
                    .obtenir(&c)?
                    .valeur()
                    .map(|v| v.canonique())
            }
            fn valeur_running(&self, chemin: &str) -> Option<String> {
                let e = self.g();
                let c = nos_data::chemin::CheminDonnees::analyser(chemin).ok()?;
                e.running
                    .as_ref()?
                    .obtenir(&c)?
                    .valeur()
                    .map(|v| v.canonique())
            }
            fn erreur_chemin() -> ErreurNord {
                ErreurNord::Protocole {
                    type_erreur: crate::erreurs::TypeErreur::Application,
                    etiquette: crate::erreurs::EtiquetteErreur::InvalidValue,
                    chemin: Some("/ex-cli:ex/top/name".to_owned()),
                    message: "valeur invalide".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }
            }
            fn valeurs(&self, prefixe: &str) -> Vec<String> {
                self.g()
                    .candidate
                    .as_ref()
                    .into_iter()
                    .flat_map(|a| a.parcourir())
                    .filter_map(|(c, v)| {
                        c.to_string()
                            .starts_with(prefixe)
                            .then(|| v.valeur().map(|valeur| valeur.canonique()))
                            .flatten()
                    })
                    .collect()
            }
        }

        struct AuthSpy;
        impl Authentificateur for AuthSpy {
            fn verifier_mot_de_passe(
                &self,
                _: &str,
                _: &str,
                _: IpAddr,
                _: Porte,
            ) -> Result<Identite, ErreurNord> {
                Err(ErreurNord::Usage {
                    message: "inutilisé".into(),
                })
            }
            fn verifier_cle_publique(
                &self,
                _: &str,
                _: &str,
                _: IpAddr,
                _: Porte,
            ) -> Result<Identite, ErreurNord> {
                Err(ErreurNord::Usage {
                    message: "inutilisé".into(),
                })
            }
            fn identite_depuis_certificat(
                &self,
                _: &[u8],
                _: IpAddr,
                _: Porte,
            ) -> Result<Identite, ErreurNord> {
                Err(ErreurNord::Usage {
                    message: "inutilisé".into(),
                })
            }
        }

        impl Coeur for CoeurSpy {
            fn schema_serveur(&self) -> Arc<ContexteYang> {
                schema()
            }
            fn schema_equipement(&self, _: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
                Box::pin(std::future::ready(Ok(schema())))
            }
            fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
                Box::pin(std::future::ready(Ok(Vec::new())))
            }
            fn lire_config(
                &self,
                _: &Identite,
                _: Datastore,
                _: &CibleNord,
                _: VersionLue,
            ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
                let mut e = self.g();
                e.appels.push("lire_config");
                if e.echec_lecture {
                    return Box::pin(std::future::ready(Err(Self::erreur_chemin())));
                }
                Box::pin(std::future::ready(Ok(e.candidate.clone())))
            }
            fn lire_etat(
                &self,
                _: &Identite,
                _: &CibleNord,
            ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn preparer_plan(
                &self,
                _: &Identite,
                _: Vec<ModificationNord>,
            ) -> FuturCoeur<'_, PlanNord> {
                self.g().appels.push("preparer_plan");
                erreur()
            }
            fn preparer_plan_candidate(&self, _: &Identite) -> FuturCoeur<'_, PlanNord> {
                self.g().appels.push("preparer_plan_candidate");
                Box::pin(std::future::ready(Err(Self::erreur_chemin())))
            }
            fn appliquer_plan(
                &self,
                _: &Identite,
                _: &PlanNord,
                _: &OptionsCommitNord,
            ) -> FuturCoeur<'_, ResultatCommitNord> {
                self.g().appels.push("appliquer_plan");
                erreur()
            }
            fn modifier_candidate(
                &self,
                _: &Identite,
                modifications: Vec<ModificationNord>,
            ) -> FuturCoeur<'_, ()> {
                let mut e = self.g();
                e.appels.push("modifier_candidate");
                if e.refuser {
                    return Box::pin(std::future::ready(Err(Self::erreur_chemin())));
                }
                if e.concurrent {
                    if let Some(arbre) = e.candidate.as_mut() {
                        let chemin =
                            nos_data::chemin::CheminDonnees::analyser("/ex-cli:ex/top/description")
                                .expect("chemin de changement concurrent");
                        let _ = arbre.definir_texte(&chemin, "concurrent");
                    }
                    e.concurrent = false;
                }
                if e.refuser_troisieme
                    && e.appels
                        .iter()
                        .filter(|appel| **appel == "modifier_candidate")
                        .count()
                        == 3
                {
                    return erreur();
                }
                if let Some(arbre) = e.candidate.as_mut() {
                    for m in &modifications {
                        if let CibleModification::Edition(ed) = &m.cible
                            && let Err(err) =
                                appliquer_edition(arbre, ed, OperationParDefaut::Fusion)
                        {
                            return Box::pin(std::future::ready(Err(ErreurNord::Donnees(
                                Box::new(err),
                            ))));
                        }
                    }
                }
                e.modifications.extend(modifications);
                Box::pin(std::future::ready(Ok(())))
            }
            fn valider(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
                self.g().appels.push("valider");
                if self.g().echec_validation {
                    Box::pin(std::future::ready(Err(ErreurNord::Protocole {
                        type_erreur: crate::erreurs::TypeErreur::Application,
                        etiquette: crate::erreurs::EtiquetteErreur::InvalidValue,
                        chemin: Some("/ex-cli:ex/top/name".to_owned()),
                        message: "valeur invalide".to_owned(),
                        app_tag: None,
                        info: Vec::new(),
                    })))
                } else {
                    Box::pin(std::future::ready(Ok(())))
                }
            }
            fn annuler_candidate(&self, _: &Identite) -> FuturCoeur<'_, ()> {
                self.g().annulations += 1;
                Box::pin(std::future::ready(Ok(())))
            }
            fn poser_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn liberer_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn session_terminee(&self, _: u32) -> FuturCoeur<'_, ()> {
                self.g().terminees += 1;
                Box::pin(std::future::ready(Ok(())))
            }
            fn tenant_verrou(
                &self,
                _: Datastore,
            ) -> FuturCoeur<'_, Option<crate::tls::VerrouNord>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn confirmer(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn annuler_confirmation(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
                Box::pin(std::future::ready(Ok(())))
            }
            fn executer_operation(
                &self,
                _: &Identite,
                _: Option<&IdEquipement>,
                _: ArbreOperation,
            ) -> FuturCoeur<'_, Option<ArbreOperation>> {
                Box::pin(std::future::ready(Ok(None)))
            }
            fn source_module(&self, _: &str, _: Option<&str>) -> FuturCoeur<'_, String> {
                Box::pin(std::future::ready(Ok(String::new())))
            }
            fn historique(&self, _: &Identite, _: usize) -> FuturCoeur<'_, Vec<ResumeCommit>> {
                Box::pin(std::future::ready(Ok(Vec::new())))
            }
            fn autoriser(
                &self,
                _: &Identite,
                _: ActionAcces,
                _: &CibleNord,
            ) -> Result<(), ErreurNord> {
                Ok(())
            }
        }

        fn session() -> (SessionCli, Arc<CoeurSpy>) {
            session_avec_lignes(24)
        }

        fn session_avec_lignes(lignes: u16) -> (SessionCli, Arc<CoeurSpy>) {
            let coeur = CoeurSpy::nouveau();
            let contexte = Arc::new(ContextePortes::nouveau(
                coeur.clone(),
                Arc::new(AuthSpy),
                LimitesPortes::default(),
            ));
            let identite = Identite::nouvelle(
                "alice",
                Methode::MotDePasse,
                IpAddr::from([127, 0, 0, 1]),
                Porte::Cli,
            )
            .avec_session(1);
            let info = InfoSession {
                id: 1,
                identite,
                ouverte_le: Horodatage(0),
                rpc_recus: 0,
                rpc_en_erreur: 0,
            };
            let terminal = ParametresTerminal {
                lignes,
                ..ParametresTerminal::par_defaut()
            };
            (SessionCli::nouvelle(contexte, info, terminal), coeur)
        }

        async fn envoyer(s: &mut SessionCli, b: &[u8]) -> String {
            String::from_utf8_lossy(&s.recevoir_octets(b).await.octets).into_owned()
        }

        #[tokio::test]
        async fn show_configuration_affiche_arbre_running_du_coeur() {
            let (mut s, c) = session();

            let sortie = envoyer(&mut s, b"show configuration\r").await;

            assert!(sortie.contains("R1"), "configuration absente : {sortie:?}");
            assert!(c.g().appels.contains(&"lire_config"));
        }

        #[tokio::test]
        async fn commit_and_quit_operational_est_refuse_par_la_session() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\rex top name R2\r\x1a").await;
            let out = envoyer(&mut s, b"commit and-quit\r").await;
            assert!(out.contains("commande réservée au mode configuration"));
            assert_eq!(
                c.g()
                    .appels
                    .iter()
                    .filter(|a| a.starts_with("preparer"))
                    .count(),
                0
            );
            assert_eq!(c.valeur("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert_eq!(
                c.valeur_running("/ex-cli:ex/top/name").as_deref(),
                Some("R1")
            );
        }

        #[tokio::test]
        async fn commit_and_quit_garde_configuration_apres_refus_du_coeur() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\rex top name R2\r").await;
            let out = envoyer(&mut s, b"commit and-quit\r").await;
            assert!(out.contains("Erreur : valeur invalide (/ex-cli:ex/top/name)"));
            assert_eq!(s.invite(), "nos(config)# ");
            assert_eq!(c.valeur("/ex-cli:ex/top/name").as_deref(), Some("R2"));
        }

        #[tokio::test]
        async fn logout_termine_sans_annuler_candidate() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\rex top name R2\r").await;
            let out = envoyer(&mut s, b"logout\r").await;
            assert!(out.contains("Des changements non commités restent dans candidate."));
            assert_eq!(c.valeur("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert_eq!(c.g().annulations, 0);
            assert_eq!(c.g().terminees, 1);
            let (mut sans_changement, _) = session();
            let out = envoyer(&mut sans_changement, b"logout\r").await;
            assert!(!out.contains("Des changements non commités"));
        }

        #[tokio::test]
        async fn commandes_configuration_sont_refusees_en_mode_operationnel() {
            let (mut s, c) = session();
            for cmd in [
                "delete ex top name",
                "copy ex top name R3",
                "rename ex top name R3",
                "insert ex top item first",
                "move ex top item first",
                "revert",
                "revert ex top name",
                "top",
                "validate",
                "commit check",
                "abort",
            ] {
                let out = envoyer(&mut s, format!("{cmd}\r").as_bytes()).await;
                assert!(
                    out.contains("réservée au mode configuration"),
                    "{cmd}: {out}"
                );
            }
            assert_eq!(c.g().appels.len(), 0);
        }

        #[tokio::test]
        async fn sequence_csi_incomplete_traite_entree() {
            let (mut s, _) = session();
            envoyer(&mut s, b"configure\x1b[").await;
            envoyer(&mut s, b"\r").await;
            assert_eq!(s.invite(), "nos(config)# ");
        }

        #[tokio::test]
        async fn ss3_et_csi_inconnus_ne_sont_pas_inseres() {
            let (mut s, _) = session();
            envoyer(&mut s, b"abc").await;
            let a = envoyer(&mut s, b"\x1b[D").await;
            let (mut ss3, _) = session();
            envoyer(&mut ss3, b"abc").await;
            let b = envoyer(&mut ss3, b"\x1bOD").await;
            assert_eq!(a.as_bytes(), b"\x1b[D");
            assert_eq!(b.as_bytes(), b"\x1b[D");
            let (mut del, _) = session();
            envoyer(&mut del, b"\x1b[3~configure\r").await;
            assert_eq!(del.invite(), "nos(config)# ");
            assert!(!del.ligne.contains("3~"));
        }

        #[tokio::test]
        async fn touche_esc_puis_entree_est_retraitee() {
            let (mut s, _) = session();
            envoyer(&mut s, b"configure\x1b").await;
            envoyer(&mut s, b"\r").await;
            assert_eq!(s.invite(), "nos(config)# ");
            let (mut combinée, _) = session();
            envoyer(&mut combinée, b"configure\x1b\r").await;
            assert_eq!(combinée.invite(), "nos(config)# ");
        }

        #[tokio::test]
        async fn utf8_incomplet_est_signale_et_entree_continue() {
            let (mut s, _) = session();
            let out = envoyer(&mut s, b"configure\xc3\r").await;
            assert!(out.contains("séquence UTF-8 incomplète"));
            assert_eq!(s.invite(), "nos(config)# ");
            let (mut multioctet, c) = session();
            envoyer(&mut multioctet, b"configure\r").await;
            envoyer(&mut multioctet, b"ex top description \xc3").await;
            envoyer(&mut multioctet, b"\xa9\r").await;
            assert_eq!(c.valeur("/ex-cli:ex/top/description").as_deref(), Some("é"));
            let (mut emoji, c_emoji) = session();
            envoyer(&mut emoji, "configure\rex top description 😀\r".as_bytes()).await;
            assert_eq!(
                c_emoji.valeur("/ex-cli:ex/top/description").as_deref(),
                Some("😀")
            );
            let invalid = envoyer(&mut emoji, b"\xff").await;
            assert!(invalid.contains("invalide"));
        }

        #[tokio::test]
        async fn collage_bracketed_applique_la_commande() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\r").await;
            envoyer(&mut s, b"\x1b[200~ex top name R9\x1b[201~\r").await;
            assert_eq!(c.valeur("/ex-cli:ex/top/name").as_deref(), Some("R9"));
        }

        #[tokio::test]
        async fn collage_sans_marqueur_fin_peut_suivre_commande() {
            let (mut s, _) = session();
            envoyer(&mut s, b"\x1b[200~").await;
            envoyer(&mut s, b"configure\r").await;
            assert_eq!(s.invite(), "nos(config)# ");
            let (mut annule, _) = session();
            envoyer(&mut annule, b"\x1b[200~abc\x03configure\r").await;
            assert_eq!(annule.invite(), "nos(config)# ");
            let (mut gros, _) = session();
            envoyer(&mut gros, b"\x1b[200~").await;
            let payload = vec![b'a'; 1_048_577];
            let debut = std::time::Instant::now();
            let out = gros.recevoir_octets(&payload).await;
            let duree = debut.elapsed();
            eprintln!(
                "mesure collage 1 048 577 octets: {:.3} ms",
                duree.as_secs_f64() * 1_000.0
            );
            assert!(String::from_utf8_lossy(&out.octets).contains("collage trop volumineux"));
            assert!(!out.fermer);
            envoyer(&mut gros, b"configure\r").await;
            assert_eq!(gros.invite(), "nos(config)# ");
        }

        #[tokio::test]
        async fn pagination_q_efface_pages_sans_inserer_q_et_autres_touches_sinsere() {
            let (mut s, c) = session_avec_lignes(6);
            {
                let mut g = c.g();
                let arbre = g.candidate.as_mut().expect("candidate préparée");
                for n in 3..20 {
                    let chemin = format!("/ex-cli:ex/top/slot[num='{n}']");
                    arbre
                        .creer(&nos_data::chemin::CheminDonnees::analyser(&chemin).unwrap())
                        .unwrap();
                }
            }
            let out = envoyer(&mut s, b"show running-config\r").await;
            assert!(out.contains("--More--"));
            envoyer(&mut s, b"q").await;
            assert!(s.pages_suivantes.is_empty());
            assert!(s.ligne.is_empty());
            envoyer(&mut s, b"configure\r").await;
            assert_eq!(s.invite(), "nos(config)# ");

            let (mut x, c) = session_avec_lignes(6);
            {
                let mut g = c.g();
                let arbre = g.candidate.as_mut().expect("candidate préparée");
                for n in 3..20 {
                    let chemin = format!("/ex-cli:ex/top/slot[num='{n}']");
                    arbre
                        .creer(&nos_data::chemin::CheminDonnees::analyser(&chemin).unwrap())
                        .unwrap();
                }
            }
            envoyer(&mut x, b"show running-config\r").await;
            assert!(!x.pages_suivantes.is_empty());
            envoyer(&mut x, b"x").await;
            assert!(x.pages_suivantes.is_empty());
            assert_eq!(x.ligne, "x");
        }

        #[tokio::test]
        async fn historique_apres_ctrl_z_ne_panique_pas() {
            // Retouche de l'orchestrateur : position d'historique de configuration lue dans l'historique
            // opérationnel après Ctrl-Z (index hors limites, panique).
            let (mut s, _) = session();
            envoyer(&mut s, b"configure\r").await;
            envoyer(&mut s, b"foo1\rfoo2\rfoo3\rfoo4\rfoo5\r").await;
            envoyer(&mut s, b"\x1b[A").await;
            envoyer(&mut s, b"\x1b[A").await;
            envoyer(&mut s, b"\x1a").await;
            envoyer(&mut s, b"\x1b[A").await;
            assert_eq!(s.ligne, "configure");
            assert_eq!(s.index_historique, Some(0));
        }

        #[tokio::test]
        async fn historique_remonte_vers_les_commandes_anciennes() {
            let (mut s, _) = session();
            envoyer(&mut s, b"foo1\rfoo2\r").await;
            envoyer(&mut s, b"\x1b[A").await;
            envoyer(&mut s, b"\x1b[A").await;
            assert_eq!(s.ligne, "foo1");
            envoyer(&mut s, b"\x1b[B").await;
            assert_eq!(s.ligne, "foo2");
        }

        #[tokio::test]
        async fn historique_borne_les_lignes_et_omet_les_secrets() {
            let (mut s, _) = session();
            for n in 0..150 {
                envoyer(&mut s, format!("cmd{n}\r").as_bytes()).await;
            }
            assert_eq!(s.historique_operationnel.len(), HISTORIQUE_MAX);
            let longue = format!("{}\r", "a".repeat(5_000));
            envoyer(&mut s, longue.as_bytes()).await;
            envoyer(
                &mut s,
                b"foo password hunter2\rfoo enable-password x\rfoo api_key x\r",
            )
            .await;
            let historique = s.historique_operationnel.join("\n");
            assert!(!historique.contains("hunter2"));
            assert!(!historique.contains("enable-password"));
            assert!(!historique.contains("api_key"));
            envoyer(&mut s, b"\x1b[A").await;
            assert_eq!(s.ligne.len(), HISTORIQUE_LIGNE_MAX);
            assert!(s.ligne.ends_with('…'));
        }

        #[tokio::test]
        async fn commit_check_erreur_affiche_display_et_chemin() {
            let (mut s, c) = session();
            c.g().echec_validation = true;
            envoyer(&mut s, b"configure\r").await;
            let out = envoyer(&mut s, b"commit check\r").await;
            assert!(out.contains("valeur invalide"));
            assert!(out.contains("/ex-cli:ex/top/name"));
            assert!(!out.contains("Protocole"));
        }

        #[tokio::test]
        async fn erreurs_modifier_commit_et_show_affichent_le_chemin() {
            let (mut modifier, c_modifier) = session();
            c_modifier.g().refuser = true;
            envoyer(&mut modifier, b"configure\r").await;
            let sortie_modifier = envoyer(&mut modifier, b"ex top name R2\r").await;
            assert!(sortie_modifier.contains("valeur invalide (/ex-cli:ex/top/name)"));
            assert!(!sortie_modifier.contains("Protocole"));

            let (mut commit, _) = session();
            envoyer(&mut commit, b"configure\r").await;
            let sortie_commit = envoyer(&mut commit, b"commit\r").await;
            assert!(sortie_commit.contains("valeur invalide (/ex-cli:ex/top/name)"));
            assert!(!sortie_commit.contains("Protocole"));

            let (mut show, c_show) = session();
            c_show.g().echec_lecture = true;
            let sortie_show = envoyer(&mut show, b"show running-config\r").await;
            assert!(sortie_show.contains("valeur invalide (/ex-cli:ex/top/name)"));
            assert!(!sortie_show.contains("Protocole"));
        }

        #[tokio::test]
        async fn entree_vide_apres_suppression_absente_ne_modifie_pas_candidate() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\r").await;
            let out = envoyer(&mut s, b"delete ex top description\r").await;
            assert!(
                c.g().modifications.is_empty(),
                "sortie={out:?}, appels={:?}",
                c.g().appels
            );
        }

        #[tokio::test]
        async fn feuille_simple_remplacement_garde_la_valeur() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\rex top name R2\r").await;
            assert_eq!(c.valeur("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert!(matches!(
                c.g().modifications[0].cible,
                CibleModification::Edition(_)
            ));
        }

        #[tokio::test]
        async fn feuille_liste_garde_deux_valeurs_successives() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\r").await;
            envoyer(&mut s, b"ex top\r").await;
            envoyer(&mut s, b"tags premier\r").await;
            let out = envoyer(&mut s, b"tags second\r").await;
            assert_eq!(
                c.valeurs("/ex-cli:ex/top/tags"),
                vec!["premier", "second"],
                "sortie={out:?}, appels={:?}",
                c.g().appels
            );
            assert!(
                c.g()
                    .modifications
                    .iter()
                    .all(|m| matches!(m.cible, CibleModification::Edition(_)))
            );
        }

        #[tokio::test]
        async fn equipement_cible_modifie_avec_edition_et_preserve_concurrence() {
            let (mut s, c) = session();
            c.g().concurrent = true;
            envoyer(&mut s, b"configure\r").await;
            let out = envoyer(&mut s, b"devices device sim-r1 config ex top name R2\r").await;
            assert!(!out.contains("Erreur :"), "{out}");
            let id = IdEquipement::nouveau("sim-r1").expect("id de test");
            let g = c.g();
            assert_eq!(g.modifications.len(), 1);
            assert_eq!(g.modifications[0].equipement.as_ref(), Some(&id));
            assert!(matches!(
                g.modifications[0].cible,
                CibleModification::Edition(_)
            ));
            drop(g);
            assert_eq!(c.valeur("/ex-cli:ex/top/name").as_deref(), Some("R2"));
            assert_eq!(
                c.valeur("/ex-cli:ex/top/description").as_deref(),
                Some("concurrent")
            );
        }

        #[tokio::test]
        async fn cibles_multiples_continuent_apres_refus_dune_cible() {
            let (mut s, c) = session();
            c.g().refuser_troisieme = true;
            envoyer(&mut s, b"configure\r").await;
            let analyse = s.analyser("ex top slot 1,2,99 mtu 1400").await;
            assert!(
                matches!(analyse, Ok(CommandeCli::CiblesMultiples { .. })),
                "{analyse:?}"
            );
            let out = envoyer(&mut s, b"ex top slot 1,2,99 mtu 1400\r").await;
            assert!(out.contains("Erreur : refus test"), "{out}");
            assert_eq!(
                c.valeur("/ex-cli:ex/top/slot[num='1']/mtu").as_deref(),
                Some("1400")
            );
            assert_eq!(
                c.valeur("/ex-cli:ex/top/slot[num='2']/mtu").as_deref(),
                Some("1400")
            );
            assert_eq!(c.g().modifications.len(), 2);
        }

        #[tokio::test]
        async fn actions_equipement_sont_rendues_en_editions() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\r").await;
            let id = IdEquipement::nouveau("sim-r1").expect("id de test");
            for commande in [
                "copy devices device sim-r1 config ex top item a b",
                "rename devices device sim-r1 config ex top item a c",
                "insert devices device sim-r1 config ex top item a first",
                "move devices device sim-r1 config ex top item a last",
                "delete devices device sim-r1 config ex top item a",
            ] {
                let avant = c.g().modifications.len();
                let out = envoyer(&mut s, format!("{commande}\r").as_bytes()).await;
                assert!(!out.contains("Erreur :"), "{commande}: {out}");
                let g = c.g();
                assert_eq!(g.modifications.len(), avant + 1, "{commande}");
                let modification = &g.modifications[avant];
                assert_eq!(modification.equipement.as_ref(), Some(&id));
                assert!(matches!(modification.cible, CibleModification::Edition(_)));
            }
            // `revert` d'un nœud déjà égal à `running` : rien n'est envoyé (retouche de l'orchestrateur).
            let avant = c.g().modifications.len();
            let out = envoyer(&mut s, b"revert devices device sim-r1 config ex top name\r").await;
            assert!(!out.contains("Erreur :"), "{out}");
            assert_eq!(c.g().modifications.len(), avant);
        }

        #[tokio::test]
        async fn actions_de_modification_gardent_la_cible_equipement() {
            let (mut s, c) = session();
            envoyer(&mut s, b"configure\r").await;
            let id = IdEquipement::nouveau("sim-r1").expect("id de test");
            for commande in [
                "copy devices device sim-r1 config ex top item a b",
                "rename devices device sim-r1 config ex top item a c",
                "insert devices device sim-r1 config ex top item e first",
                "move devices device sim-r1 config ex top item a last",
                "delete devices device sim-r1 config ex top item a",
            ] {
                let avant = c.g().modifications.len();
                let out = envoyer(&mut s, format!("{commande}\r").as_bytes()).await;
                assert!(!out.contains("Erreur :"), "{commande}: {out}");
                let g = c.g();
                assert_eq!(g.modifications.len(), avant + 1, "{commande}: {out}");
                let modification = &g.modifications[avant];
                assert_eq!(modification.equipement.as_ref(), Some(&id));
                assert!(matches!(modification.cible, CibleModification::Edition(_)));
            }
            // `revert` d'un nœud déjà égal à `running` : rien n'est envoyé (retouche de l'orchestrateur).
            let avant = c.g().modifications.len();
            let out = envoyer(&mut s, b"revert devices device sim-r1 config ex top name\r").await;
            assert!(!out.contains("Erreur :"), "{out}");
            assert_eq!(c.g().modifications.len(), avant);
        }
    }
}
