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
//!    complètent par [`completer`](super::analyse::completer)) ; la ligne validée par Entrée est
//!    analysée par [`analyser_ligne`](super::analyse::analyser_ligne).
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
//! let sortie = session.recevoir_octets(b"show configuration\r").await;
//! println!("{}", sortie.octets.len());
//! # }
//! ```

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use super::analyse::{CommandeCli, ContexteCli, ModeCli, analyser_ligne, completer};
use crate::netconf_serveur::session::{ParametresTerminal, SessionOctets, SortieSession};
use crate::tls::{
    ContextePortes, Datastore, InfoSession, ModificationNord, OptionsCommitNord, VersionLue,
};
use nos_data::codec_json::{OptionsEncodageJson, encoder_json};
use nos_data::codec_xml::{OptionsEncodage, encoder_xml};
use nos_txn::plan::CibleModification;

const HISTORIQUE_MAX: usize = 100;
const ESCAPE_MAX: usize = 16;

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
    ligne: String,
    curseur: usize,
    historique: Vec<String>,
    index_historique: Option<usize>,
    ouverte: bool,
    fermee: bool,
    pagination: bool,
}

impl SessionCli {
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
            ligne: String::new(),
            curseur: 0,
            historique: Vec::new(),
            index_historique: None,
            ouverte: false,
            fermee: false,
            pagination: true,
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
        match self.contexte.mode {
            ModeCli::Operationnel => "nos# ",
            ModeCli::Configuration => "nos(config)# ",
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
        let max = self
            .contexte_portes
            .limites
            .taille_message_max
            .min(1_048_576);
        let mut i = 0usize;
        while i < octets.len() {
            let b = octets[i];
            if b == 0x1b {
                let fin = (i + ESCAPE_MAX).min(octets.len());
                let seq = &octets[i..fin];
                if seq.starts_with(b"\x1b[D") {
                    self.curseur = self.precedent_caractere(self.curseur);
                    i += 3;
                    continue;
                }
                if seq.starts_with(b"\x1b[C") {
                    self.curseur = self.suivant_caractere(self.curseur);
                    i += 3;
                    continue;
                }
                if seq.starts_with(b"\x1b[A") || seq.starts_with(b"\x1b[B") {
                    self.rappeler_historique(seq.starts_with(b"\x1b[A"));
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            match b {
                b'\r' | b'\n' => {
                    if b == b'\r' && octets.get(i + 1) == Some(&b'\n') {
                        i += 1;
                    }
                    out.extend_from_slice(b"\r\n");
                    let ligne = std::mem::take(&mut self.ligne);
                    self.curseur = 0;
                    self.index_historique = None;
                    if !ligne.trim().is_empty() {
                        if self.historique.last() != Some(&ligne) {
                            self.historique.push(ligne.clone());
                            if self.historique.len() > HISTORIQUE_MAX {
                                self.historique.remove(0);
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
                    out.extend_from_slice(b"\r\n");
                }
                0x04 if self.ligne.is_empty() => {
                    self.fermer().await;
                    self.fermee = true;
                }
                0x1a => {
                    self.contexte.mode = ModeCli::Operationnel;
                    self.contexte.position = None;
                    out.extend_from_slice(b"\r\n");
                }
                0x01 => self.curseur = 0,
                0x05 => self.curseur = self.ligne.len(),
                0x15 => {
                    self.ligne.clear();
                    self.curseur = 0;
                }
                0x17 => {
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
                    self.ligne.replace_range(self.curseur..self.ligne.len(), "");
                }
                0x08 | 0x7f => {
                    if self.curseur > 0 {
                        let p = self.precedent_caractere(self.curseur);
                        self.ligne.replace_range(p..self.curseur, "");
                        self.curseur = p;
                    }
                }
                b'\t' => {
                    let schema = self.contexte_portes.coeur.schema_serveur();
                    let props =
                        completer(&self.ligne[..self.curseur], &self.contexte, &schema, None);
                    if let Some(p) = props.first()
                        && p.texte.starts_with(&self.ligne[..self.curseur])
                    {
                        self.inserer(&p.texte[self.curseur..]);
                    }
                }
                b if b.is_ascii_graphic() || b == b' ' => {
                    if self.ligne.len() >= max {
                        out.extend_from_slice(
                            b"\r\nErreur : ligne trop longue (limite atteinte)\r\n",
                        );
                        self.ligne.clear();
                        self.curseur = 0;
                    } else if b.is_ascii() {
                        let c = char::from(b);
                        self.inserer(&c.to_string());
                    }
                }
                _ => {}
            }
            i += 1;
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
        if self.historique.is_empty() {
            return;
        }
        let index = match (self.index_historique, precedent) {
            (None, true) => self.historique.len() - 1,
            (None, false) => return,
            (Some(0), false) => return,
            (Some(n), true) => (n + 1).min(self.historique.len() - 1),
            (Some(n), false) => n - 1,
        };
        self.index_historique = Some(index);
        self.ligne = self.historique[index].clone();
        self.curseur = self.ligne.len();
    }

    async fn fermer(&self) {
        let _ = self
            .contexte_portes
            .coeur
            .session_terminee(self.info.id)
            .await;
        self.contexte_portes.sessions.fermer(self.info.id);
    }

    async fn executer(&mut self, brut: &str) -> (String, bool) {
        let ligne = brut.trim();
        if ligne.is_empty() {
            return (String::new(), false);
        }
        let lower = ligne.to_ascii_lowercase();
        if lower == "logout"
            || lower == "exit" && self.contexte.mode == ModeCli::Operationnel
            || lower == "ctrl-d"
        {
            self.fermer().await;
            return ("Session fermée.\r\n".to_owned(), true);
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
                .map(|s| format!("{} {}\r\n", s.id, s.identite.nom))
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
                        Ok(()) => "Fermeture demandée.\r\n".to_owned(),
                        Err(e) => format!("Erreur : {e}\r\n"),
                    },
                    false,
                );
            }
        }
        if lower == "commit and-quit" {
            let (s, _) = self.commit(None, None, None, false).await;
            self.contexte.mode = ModeCli::Operationnel;
            self.contexte.position = None;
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
                    |e| format!("Erreur : {e}\r\n"),
                    |_| "Configuration validée.\r\n".to_owned(),
                ),
                false,
            );
        }
        if lower == "abort" {
            let r = self
                .contexte_portes
                .coeur
                .annuler_candidate(&self.info.identite)
                .await;
            self.contexte.mode = ModeCli::Operationnel;
            self.contexte.position = None;
            return (
                r.map_or_else(|e| format!("Erreur : {e}\r\n"), |_| String::new()),
                false,
            );
        }
        if lower == "revert" {
            let r = self
                .contexte_portes
                .coeur
                .annuler_candidate(&self.info.identite)
                .await;
            return (
                r.map_or_else(|e| format!("Erreur : {e}\r\n"), |_| String::new()),
                false,
            );
        }
        if lower == "top" || lower == "ex top" {
            self.contexte.position = None;
            return (String::new(), false);
        }
        if lower == "end" || lower == "ex" {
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
            return match self
                .contexte_portes
                .coeur
                .historique(&self.info.identite, limit)
                .await
            {
                Ok(items) => (
                    items
                        .into_iter()
                        .map(|c| format!("{} {} {}\r\n", c.numero.0, c.auteur, c.message))
                        .collect(),
                    false,
                ),
                Err(e) => (format!("Erreur : {e}\r\n"), false),
            };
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
            }) = self.analyser(ligne)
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
                    |e| format!("Erreur : {e}\r\n"),
                    |_| "Configuration validée.\r\n".to_owned(),
                ),
                false,
            );
        }
        if lower == "exit" && self.contexte.mode == ModeCli::Configuration {
            if self.contexte.position.take().is_some() {
                return (String::new(), false);
            }
            self.contexte.mode = ModeCli::Operationnel;
            return (String::new(), false);
        }
        let parsed = self.analyser(ligne);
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
                (String::new(), false)
            }
            Ok(CommandeCli::Monter) => {
                self.contexte.position = None;
                (String::new(), false)
            }
            Ok(CommandeCli::Sortir) => {
                self.contexte.mode = ModeCli::Operationnel;
                self.contexte.position = None;
                (String::new(), false)
            }
            Ok(CommandeCli::Definir { cible, valeur }) => self.modifier(cible, valeur, false).await,
            Ok(CommandeCli::Supprimer { cible }) => self.modifier(cible, None, true).await,
            Ok(CommandeCli::CiblesMultiples {
                cibles,
                valeur,
                suppression,
            }) => {
                let mut dernier = String::new();
                for cible in cibles {
                    let (s, _) = self.modifier(cible, valeur.clone(), suppression).await;
                    dernier = s;
                }
                (dernier, false)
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
                        |e| format!("Erreur : {e}\r\n"),
                        |_| "Configuration validée.\r\n".to_owned(),
                    ),
                    false,
                )
            }
            Ok(CommandeCli::Abandonner) => {
                let r = self
                    .contexte_portes
                    .coeur
                    .annuler_candidate(&self.info.identite)
                    .await;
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

    fn analyser(&self, ligne: &str) -> Result<CommandeCli, super::analyse::ErreurAnalyse> {
        let schema = self.contexte_portes.coeur.schema_serveur();
        let normalise = if ligne.starts_with("ex ") {
            ligne.replacen("ex ", "", 1)
        } else {
            ligne.to_owned()
        };
        let normalise = if [
            "show running-config",
            "show full-configuration",
            "show configuration running",
        ]
        .contains(&normalise.as_str())
        {
            "show configuration".to_owned()
        } else {
            normalise
        };
        analyser_ligne(&normalise, &self.contexte, &schema, None)
    }

    async fn modifier(
        &self,
        cible: crate::tls::CibleNord,
        valeur: Option<String>,
        suppression: bool,
    ) -> (String, bool) {
        let lu = self
            .contexte_portes
            .coeur
            .lire_config(
                &self.info.identite,
                Datastore::Candidate,
                &crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine()),
                VersionLue::Courante,
            )
            .await;
        let mut arbre = match lu {
            Ok(Some(a)) => a,
            Ok(None) => {
                return (
                    "Erreur : configuration candidate absente\r\n".to_owned(),
                    false,
                );
            }
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
        };
        let resultat = if suppression {
            arbre.supprimer(cible.chemin()).map(|_| ())
        } else {
            match valeur {
                Some(v) => arbre.definir_texte(cible.chemin(), &v),
                None => return ("Erreur : valeur requise\r\n".to_owned(), false),
            }
        };
        if let Err(e) = resultat {
            return (format!("Erreur : {e}\r\n"), false);
        }
        let modification = ModificationNord {
            equipement: cible.equipement().cloned(),
            cible: CibleModification::Voulue(arbre),
        };
        match self
            .contexte_portes
            .coeur
            .modifier_candidate(&self.info.identite, vec![modification])
            .await
        {
            Ok(()) => (String::new(), false),
            Err(e) => (format!("Erreur : {e}\r\n"), false),
        }
    }

    async fn commit(
        &self,
        confirme: Option<u32>,
        commentaire: Option<String>,
        etiquette: Option<String>,
        sans_effet: bool,
    ) -> (String, bool) {
        let plan = match self
            .contexte_portes
            .coeur
            .preparer_plan_candidate(&self.info.identite)
            .await
        {
            Ok(p) => p,
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
        };
        let mut options = OptionsCommitNord::nouvelles("cli commit");
        options.commentaire = commentaire;
        options.etiquette = etiquette;
        options.sans_effet = sans_effet;
        options.confirme = confirme.map(|s| crate::tls::ConfirmeNord {
            delai: std::time::Duration::from_secs(u64::from(s)),
            persist: None,
        });
        match self
            .contexte_portes
            .coeur
            .appliquer_plan(&self.info.identite, &plan, &options)
            .await
        {
            Ok(r) if sans_effet => (format!("{}\r\n", r.plan_texte.unwrap_or_default()), false),
            Ok(_) => ("Commit terminé.\r\n".to_owned(), false),
            Err(e) => (format!("Erreur : {e}\r\n"), false),
        }
    }

    async fn afficher(&mut self, ligne: &str) -> (String, bool) {
        let lower = ligne.to_ascii_lowercase();
        let source = if self.contexte.mode == ModeCli::Configuration {
            Datastore::Candidate
        } else {
            Datastore::Running
        };
        let root = crate::tls::CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine());
        let arbre = match self
            .contexte_portes
            .coeur
            .lire_config(&self.info.identite, source, &root, VersionLue::Courante)
            .await
        {
            Ok(Some(a)) => a,
            Ok(None) => return (String::new(), false),
            Err(e) => return (format!("Erreur : {e}\r\n"), false),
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
            encoder_xml(
                &arbre,
                &OptionsEncodage {
                    indentation: Some(2),
                    ..OptionsEncodage::default()
                },
            )
        };
        if lower.contains("| nomore") || self.terminal.lignes == 0 {
            self.pagination = false;
        } else if texte.lines().count() > usize::from(self.terminal.lignes.max(1)) {
            texte = texte
                .lines()
                .take(usize::from(self.terminal.lignes.max(1)))
                .collect::<Vec<_>>()
                .join("\r\n");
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
