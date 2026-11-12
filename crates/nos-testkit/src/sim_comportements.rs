//! Réglages du simulateur : latence, pannes, particularités, générateur de configuration.
//!
//! Contrat de WP016 et extensions J2 de WP223. Aucune particularité de marque n'est écrite
//! en dur : elles viennent de fichiers de comportements (YAML).

use std::time::Duration;

use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::sim_netconf::{ConfigSimulateur, VersionBase};
use crate::sim_store::{
    CheminLeger, DefinitionListe, NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur,
};

/// Générateur pseudo-aléatoire déterministe, sans dépendance externe.
///
/// Même graine, même suite de valeurs.
#[derive(Debug, Clone)]
pub struct Alea {
    etat: u64,
}

impl Alea {
    /// Crée un générateur à partir d'une graine.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::Alea;
    /// let _a = Alea::nouveau(42);
    /// ```
    pub fn nouveau(graine: u64) -> Alea {
        Alea { etat: graine }
    }

    /// Valeur suivante de la suite.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::Alea;
    /// let mut a = Alea::nouveau(42);
    /// let mut b = Alea::nouveau(42);
    /// assert_eq!(a.suivant(), b.suivant());
    /// ```
    pub fn suivant(&mut self) -> u64 {
        // SplitMix64 : accepte toute graine (y compris 0) et donne une suite variée.
        self.etat = self.etat.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.etat;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Valeur suivante ramenée dans l'intervalle fermé `[min, max]`.
    ///
    /// Si `min > max`, les bornes sont échangées.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::Alea;
    /// let mut a = Alea::nouveau(1);
    /// let v = a.entre(5, 10);
    /// assert!((5..=10).contains(&v));
    /// ```
    pub fn entre(&mut self, min: u64, max: u64) -> u64 {
        let (min, max) = if min > max { (max, min) } else { (min, max) };
        let ecart = u128::from(max - min) + 1;
        let decalage = u128::from(self.suivant()) % ecart;
        // `decalage < ecart <= 2^64` : la conversion ne peut pas échouer.
        min.saturating_add(u64::try_from(decalage).unwrap_or(u64::MAX))
    }
}

/// Latence ajoutée avant chaque réponse. `Default` (dérivé) : aucune latence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Latence {
    /// Délai fixe.
    pub fixe: Duration,
    /// Gigue : un délai tiré entre 0 et cette valeur est ajouté.
    pub gigue: Duration,
    /// Délai ajouté par Kio de réponse.
    pub par_kio: Duration,
}

impl Latence {
    /// Calcule le délai pour une réponse de `taille_octets` octets.
    ///
    /// Résultat : `fixe` + gigue tirée avec `alea` + `par_kio` pour chaque Kio entamé. La
    /// gigue est tirée dans `[0, gigue]` (en nanosecondes) ; sans gigue, `alea` n'est pas
    /// consommé. Le calcul **sature** à `Duration::MAX` au lieu de déborder.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::{Alea, Latence};
    /// let mut alea = Alea::nouveau(7);
    /// let d = Latence::default().calculer(2048, &mut alea);
    /// assert!(d.is_zero());
    /// ```
    pub fn calculer(&self, taille_octets: usize, alea: &mut Alea) -> Duration {
        let gigue = if self.gigue.is_zero() {
            Duration::ZERO
        } else {
            let nanos = u64::try_from(self.gigue.as_nanos()).unwrap_or(u64::MAX);
            Duration::from_nanos(alea.entre(0, nanos))
        };
        let kio = u32::try_from(taille_octets.div_ceil(1024)).unwrap_or(u32::MAX);
        self.fixe
            .saturating_add(gigue)
            .saturating_add(self.par_kio.saturating_mul(kio))
    }
}

/// Quand une panne se déclenche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Declencheur {
    /// À chaque occasion : à chaque RPC reçu, sauf si l'effet est `RefuserConnexion`
    /// (alors à chaque connexion).
    Toujours,
    /// Après `n` RPC normaux : le `n+1`-ième déclenche. Le compteur est **par simulateur**
    /// (toutes sessions confondues), pas par connexion.
    ApresMessages(u64),
    /// Sur une opération choisie, désignée par son nom local (`commit`, `edit-config`...).
    ///
    /// C'est l'injection d'erreurs sur une opération, avec l'effet `ErreurRpc`. Les étapes
    /// précises d'une opération (« après réception du `commit`, avant la réponse ») arrivent
    /// en J2 (WP203, WP223).
    Operation(String),
    /// Après `n` connexions acceptées (compteur par simulateur) : la `n+1`-ième déclenche,
    /// au moment de la connexion.
    ApresConnexions(u64),
    /// **J2 (WP203)** : à une étape précise du traitement d'une opération (`commit`, `edit-config`...) :
    /// `EtatPannes::sur_etape`. L'effet est appliqué à ce moment-là, une fois que le magasin a (ou n'a
    /// pas encore) changé selon l'étape. YAML : `declencheur: {etape: {operation: commit, etape:
    /// applique}}`.
    Etape {
        /// Nom local de l'opération.
        operation: String,
        /// Étape visée.
        etape: EtapeOperation,
    },
}

/// Ce que fait une panne quand elle se déclenche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effet {
    /// Coupe la connexion TCP sans fermeture propre.
    CouperConnexion,
    /// Ne répond pas, mais garde la connexion ouverte.
    Muet,
    /// Répond par une `<rpc-error>` de `error-type` `protocol`, de sévérité `error`, avec
    /// ce `tag` et ce `message`, au lieu du traitement normal (le magasin n'est pas modifié).
    ErreurRpc {
        /// Code `error-tag` renvoyé.
        tag: TagErreur,
        /// Texte de `error-message`.
        message: String,
    },
    /// Attend avant de répondre.
    Delai(Duration),
    /// Refuse la connexion (à l'ouverture de la session).
    RefuserConnexion,
    /// Répond normalement, puis ferme la connexion.
    FermerApresReponse,
}

/// Nombre de déclenchements d'une panne.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repetition {
    /// Une seule fois, puis la panne est épuisée.
    UneFois,
    /// À chaque fois que le déclencheur est vrai.
    Toujours,
}

/// Une panne : un déclencheur, un effet, une répétition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Panne {
    /// Quand la panne se déclenche.
    pub declencheur: Declencheur,
    /// Ce qui se passe.
    pub effet: Effet,
    /// Combien de fois.
    pub repetition: Repetition,
}

/// Suivi de l'état des pannes d'un simulateur (compteurs de messages, de connexions).
#[derive(Debug, Clone)]
pub struct EtatPannes {
    pannes: Vec<SuiviPanne>,
    messages: u64,
    connexions: u64,
}

/// Une panne et son état d'épuisement.
#[derive(Debug, Clone)]
struct SuiviPanne {
    panne: Panne,
    epuisee: bool,
}

impl EtatPannes {
    /// Crée le suivi pour une liste de pannes.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::EtatPannes;
    /// let _e = EtatPannes::nouveau(&[]);
    /// ```
    pub fn nouveau(pannes: &[Panne]) -> EtatPannes {
        EtatPannes {
            pannes: pannes
                .iter()
                .map(|p| SuiviPanne {
                    panne: p.clone(),
                    epuisee: false,
                })
                .collect(),
            messages: 0,
            connexions: 0,
        }
    }

    /// À appeler à chaque connexion : renvoie l'effet à appliquer, s'il y en a un. Les pannes
    /// concernées sont celles de déclencheur `ApresConnexions` et celles de déclencheur
    /// `Toujours` avec l'effet `RefuserConnexion`. Compte la connexion.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::EtatPannes;
    /// let mut e = EtatPannes::nouveau(&[]);
    /// assert!(e.sur_connexion().is_none());
    /// ```
    pub fn sur_connexion(&mut self) -> Option<Effet> {
        let avant = self.connexions;
        self.connexions = self.connexions.saturating_add(1);
        self.premiere(|d, e| match d {
            Declencheur::ApresConnexions(n) => avant >= *n,
            Declencheur::Toujours => *e == Effet::RefuserConnexion,
            _ => false,
        })
    }

    /// À appeler à chaque RPC reçu, avec le nom local de l'opération : renvoie l'effet à
    /// appliquer, s'il y en a un. Les pannes concernées sont celles de déclencheur
    /// `ApresMessages`, `Operation` et `Toujours` (hors `RefuserConnexion`). Compte le
    /// message. Si plusieurs pannes se déclenchent, la première de la liste l'emporte ; une
    /// panne `UneFois` est épuisée dès qu'elle est renvoyée.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::EtatPannes;
    /// let mut e = EtatPannes::nouveau(&[]);
    /// assert!(e.sur_message("commit").is_none());
    /// ```
    pub fn sur_message(&mut self, operation: &str) -> Option<Effet> {
        let avant = self.messages;
        self.messages = self.messages.saturating_add(1);
        self.premiere(|d, e| match d {
            Declencheur::Toujours => *e != Effet::RefuserConnexion,
            Declencheur::ApresMessages(n) => avant >= *n,
            Declencheur::Operation(nom) => nom == operation,
            Declencheur::ApresConnexions(_) | Declencheur::Etape { .. } => false,
        })
    }

    /// **J2 (WP203)** : à appeler à chaque étape de chaque opération ; rend l'effet d'une panne
    /// `Declencheur::Etape { operation, etape }` correspondante et non épuisée (`UneFois` s'épuise ici).
    /// Ne compte aucun message (le compteur d'`ApresMessages` ne bouge pas) et ne déclenche jamais les
    /// autres déclencheurs.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::{EtapeOperation, EtatPannes};
    /// let mut e = EtatPannes::nouveau(&[]);
    /// assert!(e.sur_etape("commit", EtapeOperation::Applique).is_none());
    /// ```
    pub fn sur_etape(&mut self, operation: &str, etape: EtapeOperation) -> Option<Effet> {
        self.premiere(|declencheur, _| matches!(declencheur, Declencheur::Etape { operation: nom, etape: cible } if nom == operation && *cible == etape))
    }
}

impl EtatPannes {
    /// Première panne non épuisée dont le déclencheur est vrai ; une panne `UneFois` est
    /// épuisée dès qu'elle est renvoyée.
    fn premiere(&mut self, se_declenche: impl Fn(&Declencheur, &Effet) -> bool) -> Option<Effet> {
        let suivi = self
            .pannes
            .iter_mut()
            .find(|s| !s.epuisee && se_declenche(&s.panne.declencheur, &s.panne.effet))?;
        if suivi.panne.repetition == Repetition::UneFois {
            suivi.epuisee = true;
        }
        Some(suivi.panne.effet.clone())
    }
}

/// Particularités d'un équipement imitées par le simulateur. `Default` (dérivé) : aucune.
///
/// Chaque champ `Some`/non vide remplace la valeur de la configuration du simulateur.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Particularites {
    /// Remplace les capacités supplémentaires annoncées.
    pub capacites: Option<Vec<String>>,
    /// Remplace les versions de base annoncées.
    pub versions_base: Option<Vec<VersionBase>>,
    /// Remplace `avec_candidate`.
    pub avec_candidate: Option<bool>,
    /// Remplace `running_modifiable`.
    pub running_modifiable: Option<bool>,
    /// Préfixe d'espace de noms utilisé dans les réponses (`<nc:rpc-reply>`).
    pub prefixe_reponse: Option<String>,
    /// Attributs ajoutés à chaque `<rpc-reply>` (paires nom, valeur).
    pub attributs_reponse: Vec<(String, String)>,
}

impl Particularites {
    /// Applique les particularités à une configuration de simulateur.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::Particularites;
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur};
    /// let mut config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::ClesPubliques { utilisateur: "u".into(), cles_openssh: vec![] },
    /// );
    /// Particularites::default().appliquer(&mut config);
    /// ```
    pub fn appliquer(&self, config: &mut ConfigSimulateur) {
        if let Some(capacites) = &self.capacites {
            config.capacites_supplementaires.clone_from(capacites);
        }
        if let Some(versions) = &self.versions_base {
            config.versions_base.clone_from(versions);
        }
        if let Some(valeur) = self.avec_candidate {
            config.avec_candidate = valeur;
        }
        if let Some(valeur) = self.running_modifiable {
            config.running_modifiable = valeur;
        }
    }
}

/// Étape précise du traitement d'une opération par le simulateur (J2, WP203) : permet une panne
/// **entre** deux moments d'une même opération (par exemple coupure après l'application d'un `commit`
/// et avant sa réponse). YAML : `recu`, `applique`, `avant_reponse`.
///
/// | Étape | Moment | Effet de la panne sur le magasin |
/// |---|---|---|
/// | `Recu` | message reçu, **rien appliqué** | inchangé |
/// | `Applique` | opération **appliquée** au magasin, réponse pas encore construite | modifié |
/// | `AvantReponse` | réponse construite, **pas encore envoyée** | modifié |
///
/// ```
/// use nos_testkit::sim_comportements::EtapeOperation;
///
/// assert_ne!(EtapeOperation::Recu, EtapeOperation::Applique);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtapeOperation {
    /// Après réception, avant tout traitement.
    Recu,
    /// Après application au magasin, avant la réponse.
    Applique,
    /// Réponse prête, avant l'envoi.
    AvantReponse,
}

/// Réglages J2 du simulateur qui ne tiennent pas dans [`Particularites`] (dont les littéraux des tests
/// de J1 ne doivent pas casser). `None` : valeur de la configuration (voir `ConfigSimulateur`).
/// YAML, sous `particularites` : `avec_confirmed_commit`, `avec_validate`, `ignorer_minuteur`.
///
/// ```
/// use nos_testkit::sim_comportements::ParticularitesJ2;
///
/// assert_eq!(ParticularitesJ2::default().avec_validate, None);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParticularitesJ2 {
    /// Annonce et gère `:confirmed-commit:1.1` (`persist`, `persist-id`, `cancel-commit`).
    pub avec_confirmed_commit: Option<bool>,
    /// Annonce et gère `:validate:1.1`.
    pub avec_validate: Option<bool>,
    /// Le minuteur d'un commit confirmé **ne revient jamais** (équipement qui ne se remet pas en
    /// arrière tout seul : sert aux tests de reprise).
    pub ignorer_minuteur: Option<bool>,
}

impl ParticularitesJ2 {
    /// Applique ces réglages à une configuration de simulateur (les `None` ne changent rien).
    ///
    /// ```no_run
    /// # fn exemple(p: &nos_testkit::sim_comportements::ParticularitesJ2, c: &mut nos_testkit::sim_netconf::ConfigSimulateur) {
    /// p.appliquer(c);
    /// # }
    /// ```
    pub fn appliquer(&self, config: &mut ConfigSimulateur) {
        if let Some(actif) = self.avec_confirmed_commit {
            config.version_commit_confirme = if actif {
                crate::sim_netconf::VersionCommitConfirme::V1_1
            } else {
                crate::sim_netconf::VersionCommitConfirme::Aucune
            };
            config.avec_confirmed_commit = actif;
        }
        if let Some(actif) = self.avec_validate {
            config.avec_validate = actif;
        }
        if let Some(ignorer) = self.ignorer_minuteur {
            config.ignorer_minuteur = ignorer;
        }
    }
}

/// Ensemble des réglages d'un simulateur. `Default` (dérivé) : neutre.
///
/// Neutre = aucune latence, aucune panne, aucune particularité, graine 0.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Comportements {
    /// Latence des réponses.
    pub latence: Latence,
    /// Pannes à injecter.
    pub pannes: Vec<Panne>,
    /// Particularités imitées.
    pub particularites: Particularites,
    /// Graine de l'aléa (gigue).
    pub graine: u64,
}

impl Comportements {
    /// Lit des comportements **et** les réglages J2 (`ParticularitesJ2`) d'un même YAML. Mêmes clés
    /// que [`Comportements::depuis_yaml`] plus, sous `particularites`, `avec_confirmed_commit`,
    /// `avec_validate`, `ignorer_minuteur` (booléens).
    ///
    /// `depuis_yaml` de J1 garde sa signature ; **à partir de WP223 il accepte aussi** le déclencheur
    /// `declencheur: {etape: {operation: commit, etape: applique}}` (valeur de `Declencheur::Etape`) ;
    /// il refuse toujours les clés J2 de `particularites` (J1 intact).
    ///
    /// # Erreurs
    ///
    /// [`ErreurComportements::Yaml`] ou [`ErreurComportements::Valeur`] (`etape: milieu`, opération
    /// vide, booléen mal écrit : le champ fautif est nommé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::Comportements;
    ///
    /// let r = Comportements::depuis_yaml_j2("particularites:\n  avec_confirmed_commit: false\n");
    /// assert!(r.is_ok());
    /// ```
    pub fn depuis_yaml_j2(
        texte: &str,
    ) -> Result<(Comportements, ParticularitesJ2), ErreurComportements> {
        let valeur: Value = yaml_serde::from_str(texte).map_err(|e| ErreurComportements::Yaml {
            message: e.to_string(),
        })?;
        if valeur.is_null() {
            return Ok((Comportements::default(), ParticularitesJ2::default()));
        }
        let racine = table(&valeur, "(racine)")?;
        verifier_cles(
            racine,
            "(racine)",
            &["graine", "latence", "pannes", "particularites"],
        )?;
        let mut comportements = Comportements::default();
        if let Some(v) = racine.get("graine") {
            comportements.graine = entier(v, "graine")?;
        }
        if let Some(v) = racine.get("latence") {
            comportements.latence = lire_latence(v)?;
        }
        if let Some(v) = racine.get("pannes") {
            comportements.pannes = lire_pannes(v)?;
        }
        let mut j2 = ParticularitesJ2::default();
        if let Some(v) = racine.get("particularites") {
            if v.is_null() {
                return Ok((comportements, j2));
            }
            let t = table(v, "particularites")?;
            verifier_cles(
                t,
                "particularites",
                &[
                    "capacites",
                    "versions_base",
                    "avec_candidate",
                    "running_modifiable",
                    "prefixe_reponse",
                    "attributs_reponse",
                    "avec_confirmed_commit",
                    "avec_validate",
                    "ignorer_minuteur",
                ],
            )?;
            let mut standard = Mapping::new();
            for (k, valeur) in t {
                if !matches!(
                    k.as_str(),
                    Some("avec_confirmed_commit" | "avec_validate" | "ignorer_minuteur")
                ) {
                    standard.insert(k.clone(), valeur.clone());
                }
            }
            comportements.particularites = lire_particularites(&Value::Mapping(standard))?;
            if let Some(v) = t.get("avec_confirmed_commit") {
                j2.avec_confirmed_commit =
                    Some(booleen(v, "particularites.avec_confirmed_commit")?);
            }
            if let Some(v) = t.get("avec_validate") {
                j2.avec_validate = Some(booleen(v, "particularites.avec_validate")?);
            }
            if let Some(v) = t.get("ignorer_minuteur") {
                j2.ignorer_minuteur = Some(booleen(v, "particularites.ignorer_minuteur")?);
            }
        }
        Ok((comportements, j2))
    }

    /// Lit des comportements au format YAML.
    ///
    /// Clés fixées : `graine`, `latence` (`fixe_ms`, `gigue_ms`, `par_kio_ms`), `pannes`
    /// (`declencheur`, `effet`, `repetition`), `particularites` (`capacites`,
    /// `versions_base`, `avec_candidate`, `running_modifiable`, `prefixe_reponse`,
    /// `attributs_reponse`). Toute clé absente prend la valeur neutre. Le `tag` d'une
    /// erreur RPC utilise les textes de l'annexe A de RFC 6241. Détail dans le contrat.
    ///
    /// # Erreurs
    ///
    /// [`ErreurComportements::Yaml`] (YAML invalide) ou [`ErreurComportements::Valeur`]
    /// (valeur inconnue : tag, version de base, déclencheur...).
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::Comportements;
    /// let c = Comportements::depuis_yaml("graine: 7\nlatence:\n  fixe_ms: 20\n");
    /// assert!(c.is_ok());
    /// ```
    pub fn depuis_yaml(texte: &str) -> Result<Comportements, ErreurComportements> {
        let valeur: Value = yaml_serde::from_str(texte).map_err(|e| ErreurComportements::Yaml {
            message: e.to_string(),
        })?;
        if valeur.is_null() {
            return Ok(Comportements::default());
        }
        let racine = table(&valeur, "(racine)")?;
        verifier_cles(
            racine,
            "(racine)",
            &["graine", "latence", "pannes", "particularites"],
        )?;
        let mut resultat = Comportements::default();
        if let Some(v) = racine.get("graine") {
            resultat.graine = entier(v, "graine")?;
        }
        if let Some(v) = racine.get("latence") {
            resultat.latence = lire_latence(v)?;
        }
        if let Some(v) = racine.get("pannes") {
            resultat.pannes = lire_pannes(v)?;
        }
        if let Some(v) = racine.get("particularites") {
            resultat.particularites = lire_particularites(v)?;
        }
        Ok(resultat)
    }
}

/// Erreur de lecture d'un fichier de comportements.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurComportements {
    /// Le YAML est invalide.
    #[error("comportements : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Une valeur n'est pas permise.
    #[error("comportements : champ « {champ} » : {raison}")]
    Valeur {
        /// Le champ fautif.
        champ: String,
        /// Pourquoi la valeur est refusée.
        raison: String,
    },
}

/// Générateur de configuration synthétique, de taille réglable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenerateurConfig {
    /// Nombre de lignes visé (lignes de `NoeudXml::serialiser_indente`).
    pub lignes_cible: usize,
    /// Graine : même graine, même sortie.
    pub graine: u64,
}

impl GenerateurConfig {
    /// Génère une configuration et son schéma léger.
    ///
    /// La configuration est un élément `<data>` (espace de noms de base NETCONF) prêt pour
    /// `ConfigSimulateur.config_initiale` (après `Arc::new`).
    ///
    /// Espace de noms : `urn:nosopensource:testkit:synthetique`. Le nombre de lignes de
    /// `serialiser_indente` est compris entre `lignes_cible` et `lignes_cible + 9`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_comportements::GenerateurConfig;
    /// let (config, _schema) = GenerateurConfig { lignes_cible: 1000, graine: 1 }.generer();
    /// assert!(config.serialiser_indente().lines().count() >= 1000);
    /// ```
    pub fn generer(&self) -> (NoeudXml, SchemaLeger) {
        let config = NoeudXml::element(Some(NS_NETCONF_BASE), "data");
        let schema = SchemaLeger {
            listes: vec![DefinitionListe {
                chemin: CheminLeger {
                    segments: vec![
                        (Some(NS_SYNTHETIQUE.to_string()), "interfaces".to_string()),
                        (Some(NS_SYNTHETIQUE.to_string()), "interface".to_string()),
                    ],
                },
                cles: vec!["nom".to_string()],
            }],
            listes_feuilles: Vec::new(),
        };
        // 0 et 1 : configuration vide (une ligne).
        if self.lignes_cible <= 1 {
            return (config, schema);
        }
        // `<data>` + `<interfaces>` = 4 lignes ; une entrée de `f` feuilles en prend `2 + f`.
        // Une entrée minimale (une feuille, 3 lignes) est toujours présente : de 2 à 7 lignes
        // demandées, le résultat en a 7 (dépassement au plus de 5).
        let reste = self.lignes_cible.saturating_sub(4);
        let pleines = reste / LIGNES_ENTREE_PLEINE;
        let residu = reste % LIGNES_ENTREE_PLEINE;
        let mut feuilles = vec![FEUILLES_ENTREE_PLEINE; pleines];
        match residu {
            0 if pleines > 0 => {}
            // Une entrée de `residu - 2` feuilles tombe juste.
            3..=5 => feuilles.push(residu - 2),
            // 1 ou 2 lignes manquantes (ou rien du tout) : entrée minimale.
            _ => feuilles.push(1),
        }
        let mut alea = Alea::nouveau(self.graine);
        let mut liste = NoeudXml::element(Some(NS_SYNTHETIQUE), "interfaces");
        for (rang, nombre) in feuilles.into_iter().enumerate() {
            liste = liste.avec_enfant(entree(rang + 1, nombre, &mut alea));
        }
        (config.avec_enfant(liste), schema)
    }
}

/// Espace de noms de la configuration synthétique.
const NS_SYNTHETIQUE: &str = "urn:nosopensource:testkit:synthetique";
/// Feuilles d'une entrée complète : `nom`, `mtu`, `description`, `actif`.
const FEUILLES_ENTREE_PLEINE: usize = 4;
/// Lignes d'une entrée complète (ouverture, fermeture, feuilles).
const LIGNES_ENTREE_PLEINE: usize = FEUILLES_ENTREE_PLEINE + 2;

/// Entrée de la liste `interface` ayant `feuilles` feuilles (au moins la clé `nom`).
fn entree(numero: usize, feuilles: usize, alea: &mut Alea) -> NoeudXml {
    let ns = Some(NS_SYNTHETIQUE);
    let mut noeud = NoeudXml::element(ns, "interface")
        .avec_enfant(NoeudXml::element(ns, "nom").avec_texte(&format!("if-{numero:06}")));
    if feuilles > 1 {
        let mtu = alea.entre(576, 9216);
        noeud = noeud.avec_enfant(NoeudXml::element(ns, "mtu").avec_texte(&mtu.to_string()));
    }
    if feuilles > 2 {
        let description = format!("liaison-{:08x}", alea.entre(0, u64::from(u32::MAX)));
        noeud = noeud.avec_enfant(NoeudXml::element(ns, "description").avec_texte(&description));
    }
    if feuilles > 3 {
        let actif = if alea.entre(0, 1) == 0 {
            "false"
        } else {
            "true"
        };
        noeud = noeud.avec_enfant(NoeudXml::element(ns, "actif").avec_texte(actif));
    }
    noeud
}

fn invalide(champ: &str, raison: impl Into<String>) -> ErreurComportements {
    ErreurComportements::Valeur {
        champ: champ.to_string(),
        raison: raison.into(),
    }
}

fn table<'a>(valeur: &'a Value, champ: &str) -> Result<&'a Mapping, ErreurComportements> {
    valeur
        .as_mapping()
        .ok_or_else(|| invalide(champ, "une table (clé: valeur) est attendue"))
}

/// Refuse les clés inconnues (une faute de frappe ne doit pas passer pour « neutre »).
fn verifier_cles(
    table: &Mapping,
    champ: &str,
    permises: &[&str],
) -> Result<(), ErreurComportements> {
    for cle in table.keys() {
        match cle.as_str() {
            Some(nom) if permises.contains(&nom) => {}
            Some(nom) => return Err(invalide(&format!("{champ}.{nom}"), "clé inconnue")),
            None => return Err(invalide(champ, "clé qui n'est pas un texte")),
        }
    }
    Ok(())
}

fn entier(valeur: &Value, champ: &str) -> Result<u64, ErreurComportements> {
    valeur
        .as_u64()
        .ok_or_else(|| invalide(champ, "un entier positif ou nul est attendu"))
}

fn texte<'a>(valeur: &'a Value, champ: &str) -> Result<&'a str, ErreurComportements> {
    valeur
        .as_str()
        .ok_or_else(|| invalide(champ, "un texte est attendu"))
}

fn booleen(valeur: &Value, champ: &str) -> Result<bool, ErreurComportements> {
    valeur
        .as_bool()
        .ok_or_else(|| invalide(champ, "un booléen est attendu"))
}

fn liste<'a>(valeur: &'a Value, champ: &str) -> Result<&'a [Value], ErreurComportements> {
    valeur
        .as_sequence()
        .map(Vec::as_slice)
        .ok_or_else(|| invalide(champ, "une liste est attendue"))
}

fn lire_latence(valeur: &Value) -> Result<Latence, ErreurComportements> {
    if valeur.is_null() {
        return Ok(Latence::default());
    }
    let t = table(valeur, "latence")?;
    verifier_cles(t, "latence", &["fixe_ms", "gigue_ms", "par_kio_ms"])?;
    let duree = |cle: &str| -> Result<Duration, ErreurComportements> {
        match t.get(cle) {
            None => Ok(Duration::ZERO),
            Some(v) => Ok(Duration::from_millis(entier(v, &format!("latence.{cle}"))?)),
        }
    };
    Ok(Latence {
        fixe: duree("fixe_ms")?,
        gigue: duree("gigue_ms")?,
        par_kio: duree("par_kio_ms")?,
    })
}

fn lire_pannes(valeur: &Value) -> Result<Vec<Panne>, ErreurComportements> {
    if valeur.is_null() {
        return Ok(Vec::new());
    }
    liste(valeur, "pannes")?
        .iter()
        .enumerate()
        .map(|(i, v)| lire_panne(v, &format!("pannes[{i}]")))
        .collect()
}

fn lire_panne(valeur: &Value, champ: &str) -> Result<Panne, ErreurComportements> {
    let t = table(valeur, champ)?;
    verifier_cles(t, champ, &["declencheur", "effet", "repetition"])?;
    let declencheur = t
        .get("declencheur")
        .ok_or_else(|| invalide(&format!("{champ}.declencheur"), "champ obligatoire"))?;
    let effet = t
        .get("effet")
        .ok_or_else(|| invalide(&format!("{champ}.effet"), "champ obligatoire"))?;
    // Défaut prudent : une panne qui n'a pas dit « toujours » ne se déclenche qu'une fois.
    let repetition = match t.get("repetition") {
        None => Repetition::UneFois,
        Some(v) => match texte(v, &format!("{champ}.repetition"))? {
            "une_fois" => Repetition::UneFois,
            "toujours" => Repetition::Toujours,
            autre => {
                return Err(invalide(
                    &format!("{champ}.repetition"),
                    format!("« {autre} » inconnu (une_fois ou toujours)"),
                ));
            }
        },
    };
    Ok(Panne {
        declencheur: lire_declencheur(declencheur, &format!("{champ}.declencheur"))?,
        effet: lire_effet(effet, &format!("{champ}.effet"))?,
        repetition,
    })
}

/// Lit une valeur de la forme `nom` ou `{nom: argument}` : renvoie le nom et l'argument.
fn forme<'a>(
    valeur: &'a Value,
    champ: &str,
) -> Result<(&'a str, Option<&'a Value>), ErreurComportements> {
    match valeur {
        Value::String(nom) => Ok((nom.as_str(), None)),
        Value::Mapping(t) if t.len() == 1 => {
            let (cle, argument) = t
                .iter()
                .next()
                .ok_or_else(|| invalide(champ, "table vide"))?;
            let nom = cle
                .as_str()
                .ok_or_else(|| invalide(champ, "le nom doit être un texte"))?;
            Ok((nom, Some(argument)))
        }
        _ => Err(invalide(
            champ,
            "un nom ou une table à une seule clé est attendu",
        )),
    }
}

fn lire_declencheur(valeur: &Value, champ: &str) -> Result<Declencheur, ErreurComportements> {
    match forme(valeur, champ)? {
        ("toujours", None) => Ok(Declencheur::Toujours),
        ("apres_messages", Some(v)) => Ok(Declencheur::ApresMessages(entier(v, champ)?)),
        ("apres_connexions", Some(v)) => Ok(Declencheur::ApresConnexions(entier(v, champ)?)),
        ("operation", Some(v)) => {
            let nom = texte(v, champ)?;
            if nom.trim().is_empty() {
                Err(invalide(champ, "le nom d'opération est vide"))
            } else {
                Ok(Declencheur::Operation(nom.to_string()))
            }
        }
        ("etape", Some(v)) => lire_etape(v, champ),
        (nom, _) => Err(invalide(champ, format!("« {nom} » inconnu ou mal formé"))),
    }
}

fn lire_etape(valeur: &Value, champ: &str) -> Result<Declencheur, ErreurComportements> {
    let t = table(valeur, champ)?;
    verifier_cles(t, champ, &["operation", "etape"])?;
    let operation = texte(
        t.get("operation")
            .ok_or_else(|| invalide(&format!("{champ}.operation"), "champ obligatoire"))?,
        &format!("{champ}.operation"),
    )?;
    if operation.trim().is_empty() {
        return Err(invalide(
            &format!("{champ}.operation"),
            "le nom d'opération est vide",
        ));
    }
    let nom_etape = texte(
        t.get("etape")
            .ok_or_else(|| invalide(&format!("{champ}.etape"), "champ obligatoire"))?,
        &format!("{champ}.etape"),
    )?;
    let etape = match nom_etape {
        "recu" => EtapeOperation::Recu,
        "applique" => EtapeOperation::Applique,
        "avant_reponse" => EtapeOperation::AvantReponse,
        autre => {
            return Err(invalide(
                &format!("{champ}.etape"),
                format!("étape « {autre} » inconnue"),
            ));
        }
    };
    Ok(Declencheur::Etape {
        operation: operation.to_string(),
        etape,
    })
}

fn lire_effet(valeur: &Value, champ: &str) -> Result<Effet, ErreurComportements> {
    match forme(valeur, champ)? {
        ("couper_connexion", None) => Ok(Effet::CouperConnexion),
        ("muet", None) => Ok(Effet::Muet),
        ("refuser_connexion", None) => Ok(Effet::RefuserConnexion),
        ("fermer_apres_reponse", None) => Ok(Effet::FermerApresReponse),
        ("delai_ms", Some(v)) => Ok(Effet::Delai(Duration::from_millis(entier(
            v,
            &format!("{champ}.delai_ms"),
        )?))),
        ("erreur_rpc", Some(v)) => {
            let chemin = format!("{champ}.erreur_rpc");
            let t = table(v, &chemin)?;
            verifier_cles(t, &chemin, &["tag", "message"])?;
            let champ_tag = format!("{chemin}.tag");
            let tag_texte = texte(
                t.get("tag")
                    .ok_or_else(|| invalide(&champ_tag, "champ obligatoire"))?,
                &champ_tag,
            )?;
            let tag = TagErreur::depuis_texte(tag_texte).ok_or_else(|| {
                invalide(
                    &champ_tag,
                    format!("« {tag_texte} » n'est pas un code de l'annexe A de RFC 6241"),
                )
            })?;
            let message = match t.get("message") {
                None => String::new(),
                Some(m) => texte(m, &format!("{chemin}.message"))?.to_string(),
            };
            Ok(Effet::ErreurRpc { tag, message })
        }
        (nom, _) => Err(invalide(champ, format!("« {nom} » inconnu ou mal formé"))),
    }
}

fn lire_particularites(valeur: &Value) -> Result<Particularites, ErreurComportements> {
    if valeur.is_null() {
        return Ok(Particularites::default());
    }
    let t = table(valeur, "particularites")?;
    verifier_cles(
        t,
        "particularites",
        &[
            "capacites",
            "versions_base",
            "avec_candidate",
            "running_modifiable",
            "prefixe_reponse",
            "attributs_reponse",
        ],
    )?;
    let mut p = Particularites::default();
    if let Some(v) = t.get("capacites") {
        let champ = "particularites.capacites";
        p.capacites = Some(
            liste(v, champ)?
                .iter()
                .map(|c| texte(c, champ).map(str::to_string))
                .collect::<Result<_, _>>()?,
        );
    }
    if let Some(v) = t.get("versions_base") {
        let champ = "particularites.versions_base";
        p.versions_base = Some(
            liste(v, champ)?
                .iter()
                .map(|e| lire_version(e, champ))
                .collect::<Result<_, _>>()?,
        );
    }
    if let Some(v) = t.get("avec_candidate") {
        p.avec_candidate = Some(booleen(v, "particularites.avec_candidate")?);
    }
    if let Some(v) = t.get("running_modifiable") {
        p.running_modifiable = Some(booleen(v, "particularites.running_modifiable")?);
    }
    if let Some(v) = t.get("prefixe_reponse") {
        p.prefixe_reponse = Some(texte(v, "particularites.prefixe_reponse")?.to_string());
    }
    if let Some(v) = t.get("attributs_reponse") {
        let champ = "particularites.attributs_reponse";
        p.attributs_reponse = liste(v, champ)?
            .iter()
            .map(|paire| match liste(paire, champ)? {
                [nom, valeur] => Ok((
                    texte(nom, champ)?.to_string(),
                    texte(valeur, champ)?.to_string(),
                )),
                _ => Err(invalide(
                    champ,
                    "chaque élément doit être une paire [nom, valeur]",
                )),
            })
            .collect::<Result<_, _>>()?;
    }
    Ok(p)
}

fn lire_version(valeur: &Value, champ: &str) -> Result<VersionBase, ErreurComportements> {
    // `1.0` écrit sans guillemets est un nombre pour YAML : on l'accepte aussi.
    let version = match valeur {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => {
            return Err(invalide(
                champ,
                "une version (« 1.0 » ou « 1.1 ») est attendue",
            ));
        }
    };
    match version.as_str() {
        "1.0" => Ok(VersionBase::V1_0),
        "1.1" => Ok(VersionBase::V1_1),
        autre => Err(invalide(
            champ,
            format!("version de base « {autre} » inconnue (1.0 ou 1.1)"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valeur_erreur(texte: &str) -> Option<String> {
        match Comportements::depuis_yaml(texte) {
            Err(ErreurComportements::Valeur { champ, .. }) => Some(champ),
            _ => None,
        }
    }

    #[test]
    fn alea_suite_de_reference_splitmix64() {
        // Valeurs publiées de SplitMix64 pour la graine 0 : l'aléa ne change pas d'une version
        // à l'autre, donc les gigues et les configurations générées restent reproductibles.
        let mut a = Alea::nouveau(0);
        assert_eq!(a.suivant(), 0xE220_A839_7B1D_CDAF);
        assert_eq!(a.suivant(), 0x6E78_9E6A_A1B9_65F4);
        assert_eq!(a.suivant(), 0x06C4_5D18_8009_454F);
    }

    #[test]
    fn alea_entre_borne_pleine_et_echangee() {
        let mut a = Alea::nouveau(3);
        // Intervalle complet de u64 : pas de débordement.
        let _ = a.entre(0, u64::MAX);
        let v = a.entre(10, 5);
        assert!((5..=10).contains(&v));
        assert_eq!(a.entre(7, 7), 7);
        assert_ne!(Alea::nouveau(0).suivant(), 0);
    }

    #[test]
    fn latence_sans_gigue_ne_consomme_pas_alea() {
        let l = Latence {
            fixe: Duration::from_millis(5),
            gigue: Duration::ZERO,
            par_kio: Duration::ZERO,
        };
        let mut a = Alea::nouveau(9);
        assert_eq!(l.calculer(100_000, &mut a), Duration::from_millis(5));
        assert_eq!(a.suivant(), Alea::nouveau(9).suivant());
    }

    #[test]
    fn latence_gigue_bornee() {
        let l = Latence {
            gigue: Duration::from_nanos(7),
            ..Latence::default()
        };
        let mut a = Alea::nouveau(1);
        for _ in 0..200 {
            assert!(l.calculer(0, &mut a) <= Duration::from_nanos(7));
        }
    }

    #[test]
    fn apres_messages_zero_declenche_au_premier() {
        let p = Panne {
            declencheur: Declencheur::ApresMessages(0),
            effet: Effet::Muet,
            repetition: Repetition::UneFois,
        };
        let mut e = EtatPannes::nouveau(&[p]);
        assert_eq!(e.sur_message("get"), Some(Effet::Muet));
        assert_eq!(e.sur_message("get"), None);
    }

    #[test]
    fn apres_connexions_ne_se_declenche_pas_sur_message() {
        let p = Panne {
            declencheur: Declencheur::ApresConnexions(0),
            effet: Effet::Muet,
            repetition: Repetition::Toujours,
        };
        let mut e = EtatPannes::nouveau(&[p]);
        assert_eq!(e.sur_message("get"), None);
        assert_eq!(e.sur_connexion(), Some(Effet::Muet));
    }

    #[test]
    fn panne_d_operation_ignoree_sur_connexion() {
        let p = Panne {
            declencheur: Declencheur::Operation("commit".into()),
            effet: Effet::Muet,
            repetition: Repetition::Toujours,
        };
        let mut e = EtatPannes::nouveau(&[p]);
        assert_eq!(e.sur_connexion(), None);
    }

    #[test]
    fn yaml_vide_ou_null() {
        assert_eq!(
            Comportements::depuis_yaml("").ok(),
            Some(Comportements::default())
        );
        assert_eq!(
            Comportements::depuis_yaml("latence:\npannes:\nparticularites:\n").ok(),
            Some(Comportements::default())
        );
    }

    #[test]
    fn yaml_formes_de_declencheurs_et_effets() {
        let texte = "pannes:
  - {declencheur: toujours, effet: muet}
  - {declencheur: {apres_connexions: 4}, effet: {delai_ms: 0}, repetition: toujours}
  - {declencheur: {operation: lock}, effet: {erreur_rpc: {tag: lock-denied}}}
";
        let c = Comportements::depuis_yaml(texte).ok();
        let pannes = c.map(|c| c.pannes).unwrap_or_default();
        assert_eq!(pannes.len(), 3);
        assert_eq!(pannes[0].repetition, Repetition::UneFois);
        assert_eq!(pannes[0].declencheur, Declencheur::Toujours);
        assert_eq!(pannes[1].declencheur, Declencheur::ApresConnexions(4));
        assert_eq!(pannes[1].effet, Effet::Delai(Duration::ZERO));
        assert_eq!(
            pannes[2].effet,
            Effet::ErreurRpc {
                tag: TagErreur::LockDenied,
                message: String::new()
            }
        );
    }

    #[test]
    fn yaml_versions_sans_guillemets() {
        let c = Comportements::depuis_yaml("particularites:\n  versions_base: [1.0, 1.1]\n").ok();
        assert_eq!(
            c.and_then(|c| c.particularites.versions_base),
            Some(vec![VersionBase::V1_0, VersionBase::V1_1])
        );
    }

    #[test]
    fn yaml_erreurs_de_valeur() {
        let cas = [
            ("autre: 1\n", "autre"),
            ("[1, 2]\n", "racine"),
            ("graine: -1\n", "graine"),
            ("graine: abc\n", "graine"),
            ("latence: 3\n", "latence"),
            ("latence:\n  vitesse: 3\n", "vitesse"),
            ("pannes: 3\n", "pannes"),
            ("pannes: [3]\n", "pannes[0]"),
            ("pannes:\n  - {effet: muet}\n", "declencheur"),
            ("pannes:\n  - {declencheur: toujours}\n", "effet"),
            (
                "pannes:\n  - {declencheur: toujours, effet: muet, x: 1}\n",
                "x",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: muet, repetition: 3}\n",
                "repetition",
            ),
            (
                "pannes:\n  - {declencheur: {apres_messages: x}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {a: 1, b: 2}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: 3, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {operation: 3}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: {toujours: 1}, effet: muet}\n",
                "declencheur",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {muet: 1}}\n",
                "effet",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: 3}}\n",
                "erreur_rpc",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {message: m}}}\n",
                "tag",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: 3}}}\n",
                "tag",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: in-use, message: 3}}}\n",
                "message",
            ),
            (
                "pannes:\n  - {declencheur: toujours, effet: {erreur_rpc: {tag: in-use, z: 3}}}\n",
                "z",
            ),
            ("particularites: 3\n", "particularites"),
            ("particularites:\n  zzz: 3\n", "zzz"),
            ("particularites:\n  capacites: 3\n", "capacites"),
            ("particularites:\n  capacites: [3]\n", "capacites"),
            (
                "particularites:\n  versions_base: [true]\n",
                "versions_base",
            ),
            ("particularites:\n  avec_candidate: oui\n", "avec_candidate"),
            (
                "particularites:\n  running_modifiable: 1\n",
                "running_modifiable",
            ),
            ("particularites:\n  prefixe_reponse: 1\n", "prefixe_reponse"),
            (
                "particularites:\n  attributs_reponse: [[a]]\n",
                "attributs_reponse",
            ),
            (
                "particularites:\n  attributs_reponse: [[a, 1]]\n",
                "attributs_reponse",
            ),
            (
                "particularites:\n  attributs_reponse: [a]\n",
                "attributs_reponse",
            ),
        ];
        for (texte, fragment) in cas {
            let champ = valeur_erreur(texte);
            assert!(
                champ.as_deref().is_some_and(|c| c.contains(fragment)),
                "{texte:?} -> {champ:?}, attendu un champ contenant {fragment:?}"
            );
        }
    }

    #[test]
    fn generateur_petites_cibles() {
        for cible in 0..=40usize {
            let (config, schema) = GenerateurConfig {
                lignes_cible: cible,
                graine: 5,
            }
            .generer();
            let lignes = config.serialiser_indente().lines().count();
            assert!(
                lignes >= cible.min(7) && lignes <= cible + 9,
                "cible {cible} : {lignes}"
            );
            assert_eq!(schema.listes.len(), 1);
            if cible <= 1 {
                assert!(config.enfants.is_empty());
                assert_eq!(lignes, 1);
            } else {
                assert_eq!(config.enfants.len(), 1);
            }
        }
    }

    #[test]
    fn generateur_nombre_de_lignes_exact_ou_depassement_minime() {
        // Une entrée complète prend 6 lignes, `<data>` et `<interfaces>` 4 : le reste de la
        // division par 6 donne le dépassement (0 pour un reste de 0, 3, 4 ou 5).
        for cible in 10..=70usize {
            let (config, _) = GenerateurConfig {
                lignes_cible: cible,
                graine: 8,
            }
            .generer();
            let lignes = config.serialiser_indente().lines().count();
            let attendu = match (cible - 4) % 6 {
                1 | 2 => cible + 3 - (cible - 4) % 6,
                _ => cible,
            };
            assert_eq!(lignes, attendu, "cible {cible}");
        }
    }

    #[test]
    fn generateur_feuilles_des_entrees() {
        // 4 + 6 (pleine) + 3 (reste 3 : une entrée à une feuille) lignes.
        let (config, _) = GenerateurConfig {
            lignes_cible: 13,
            graine: 1,
        }
        .generer();
        let entrees = &config.enfants[0].enfants;
        let feuilles: Vec<usize> = entrees.iter().map(|e| e.enfants.len()).collect();
        assert_eq!(feuilles, vec![4, 1]);
        let noms: Vec<&str> = entrees[0].enfants.iter().map(|f| f.nom.as_str()).collect();
        assert_eq!(noms, vec!["nom", "mtu", "description", "actif"]);
        // Reste de 4 : une entrée de 2 feuilles (nom, mtu) ; reste de 5 : 3 feuilles.
        for (cible, attendu) in [(8usize, vec![2usize]), (9, vec![3])] {
            let (config, _) = GenerateurConfig {
                lignes_cible: cible,
                graine: 1,
            }
            .generer();
            let f: Vec<usize> = config.enfants[0]
                .enfants
                .iter()
                .map(|e| e.enfants.len())
                .collect();
            assert_eq!(f, attendu, "cible {cible}");
        }
    }

    #[test]
    fn generateur_cles_distinctes() {
        let (config, _) = GenerateurConfig {
            lignes_cible: 500,
            graine: 2,
        }
        .generer();
        let noms: Vec<Option<&str>> = config.enfants[0]
            .enfants
            .iter()
            .map(|e| e.enfants.first().and_then(|n| n.texte.as_deref()))
            .collect();
        let uniques: std::collections::HashSet<_> = noms.iter().collect();
        assert_eq!(uniques.len(), noms.len());
        assert!(noms.iter().all(Option::is_some));
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn yaml_j2_lit_particularites_et_etape() {
        let resultat = Comportements::depuis_yaml_j2(
            "pannes:\n  - {declencheur: {etape: {operation: commit, etape: applique}}, effet: muet}\nparticularites:\n  avec_confirmed_commit: false\n  avec_validate: false\n  ignorer_minuteur: true\n",
        );
        let (c, j2) = resultat.unwrap();
        assert_eq!(
            c.pannes[0].declencheur,
            Declencheur::Etape {
                operation: "commit".into(),
                etape: EtapeOperation::Applique
            }
        );
        assert_eq!(
            j2,
            ParticularitesJ2 {
                avec_confirmed_commit: Some(false),
                avec_validate: Some(false),
                ignorer_minuteur: Some(true)
            }
        );
    }
}
