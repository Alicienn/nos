//! Évaluation des templates : de l'arbre analysé et des données d'une instance aux effets par
//! équipement (contrat de WP302, corps de WP314).
//!
//! `Template::appliquer` est **pure et déterministe** : aucune entrée-sortie, aucune horloge, aucune
//! structure à ordre aléatoire. Règles : proposition §3.3 à §3.6.

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape};
use nos_data::valeur::Valeur;
use nos_data::xpath::{FonctionXPath, Prefixes};
use nos_yang::contexte::ContexteYang;

use super::{OperationTemplate, Template};
use crate::erreurs::{ErreurTemplate, PositionTemplate};
use crate::memoire::EtatEquipements;

/// Schémas et profils des équipements (sans connexion). Réalisé par `nos-server` (WP323) et par le bac
/// à sable.
///
/// ```no_run
/// # fn exemple(f: &dyn nos_services::template::evaluation::FournisseurSchemas) {
/// for e in f.equipements() {
///     println!("{e} {:?}", f.profil(&e));
/// }
/// # }
/// ```
pub trait FournisseurSchemas: Send + Sync {
    /// Schéma de l'équipement, ou `None` s'il est inconnu.
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>>;
    /// Profil (M6) de l'équipement, ou `None` s'il est inconnu. Pas de `ned-id` en J3.
    fn profil(&self, equipement: &str) -> Option<String>;
    /// Tous les équipements connus, triés.
    fn equipements(&self) -> Vec<String>;
}

/// Bornes d'une application de template (départ : 64, 100 000, 1 000 000).
///
/// ```
/// use nos_services::template::evaluation::LimitesTemplate;
///
/// let l = LimitesTemplate::default();
/// assert_eq!((l.profondeur, l.iterations, l.effets), (64, 100_000, 1_000_000));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitesTemplate {
    /// Profondeur d'imbrication maximale à l'évaluation.
    pub profondeur: usize,
    /// Nombre total de tours de `foreach` et de `for`.
    pub iterations: usize,
    /// Nombre d'effets.
    pub effets: usize,
}

impl Default for LimitesTemplate {
    /// 64, 100 000, 1 000 000.
    fn default() -> LimitesTemplate {
        LimitesTemplate {
            profondeur: 64,
            iterations: 100_000,
            effets: 1_000_000,
        }
    }
}

/// Position d'une insertion dans une liste `ordered-by user`.
///
/// ```
/// use nos_services::template::evaluation::PositionInsertion;
///
/// assert_ne!(PositionInsertion::Premier, PositionInsertion::Dernier);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionInsertion {
    /// En tête.
    Premier,
    /// En queue.
    Dernier,
    /// Juste avant l'entrée désignée.
    Avant(Etape),
    /// Juste après l'entrée désignée.
    Apres(Etape),
}

/// Un changement demandé à la config d'un équipement.
///
/// `chemin` est relatif à la racine de config de l'équipement et se résout sur son schéma. Un effet est
/// émis pour chaque conteneur de présence, entrée de liste, feuille et entrée de feuille-liste que le
/// template traite (jamais pour un conteneur sans présence, sauf `Remplacement` et `Suppression`).
/// `valeur` n'existe que pour les feuilles et les entrées de feuille-liste.
///
/// ```
/// use nos_services::template::evaluation::EffetEquipement;
/// use nos_services::template::OperationTemplate;
///
/// # fn exemple(chemin: nos_data::chemin::CheminDonnees) {
/// let e = EffetEquipement {
///     equipement: "r1".to_owned(),
///     chemin,
///     operation: OperationTemplate::Fusion,
///     valeur: None,
///     insertion: None,
/// };
/// assert_eq!(e.equipement, "r1");
/// # }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct EffetEquipement {
    /// Équipement.
    pub equipement: String,
    /// Chemin dans la config de l'équipement.
    pub chemin: CheminDonnees,
    /// Opération.
    pub operation: OperationTemplate,
    /// Valeur de la feuille.
    pub valeur: Option<Valeur>,
    /// Position demandée (listes `ordered-by user`) ; `None` : ne pas déplacer.
    pub insertion: Option<PositionInsertion>,
}

/// Une ligne de la trace (`debug template`, `NSO-TEMPLATE-DEBUG-01`).
///
/// ```
/// # fn exemple(l: &nos_services::template::evaluation::LigneTrace) {
/// println!("{} {} -> {}", l.position, l.expression, l.resultat);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LigneTrace {
    /// Position de l'expression.
    pub position: PositionTemplate,
    /// Texte de l'expression.
    pub expression: String,
    /// Résultat : la valeur texte, ou les chemins des nœuds séparés par `, `.
    pub resultat: String,
    /// Nœud de contexte de l'évaluation.
    pub noeud_contexte: CheminDonnees,
    /// Opération de l'élément englobant (`None` hors élément).
    pub operation: Option<OperationTemplate>,
}

/// Résultat d'un template : les effets dans l'ordre d'émission, et la trace éventuelle.
///
/// ```
/// use nos_services::template::evaluation::Effets;
///
/// let e = Effets::nouveau(Vec::new());
/// assert!(e.est_vide() && e.trace().is_empty());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Effets {
    effets: Vec<EffetEquipement>,
    trace: Vec<LigneTrace>,
}

impl std::fmt::Debug for EffetEquipement {
    /// Équipement, chemin, opération ; la valeur est seulement signalée (`BRIEF-SIG-4`, `BRIEF-SEC-5`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EffetEquipement")
            .field("equipement", &self.equipement)
            .field("chemin", &self.chemin.to_string())
            .field("operation", &self.operation)
            .field("valeur", &self.valeur.as_ref().map(|_| "<valeur>"))
            .field("insertion", &self.insertion.is_some())
            .finish()
    }
}

impl std::fmt::Debug for Effets {
    /// Tailles seulement (jamais de valeur de config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Effets")
            .field("effets", &self.effets.len())
            .field("trace", &self.trace.len())
            .finish()
    }
}

impl Effets {
    /// Construit sans contrôle (sert aux tests de la mémoire). Fonction écrite.
    pub fn nouveau(effets: Vec<EffetEquipement>) -> Effets {
        Effets {
            effets,
            trace: Vec::new(),
        }
    }

    /// Ajoute la trace (WP314). Fonction écrite.
    pub fn avec_trace(mut self, trace: Vec<LigneTrace>) -> Effets {
        self.trace = trace;
        self
    }

    /// Les effets dans l'ordre d'émission. Fonction écrite.
    pub fn effets(&self) -> &[EffetEquipement] {
        &self.effets
    }

    /// Les effets groupés par équipement, **sans réordonner** à l'intérieur d'un groupe. Fonction
    /// écrite.
    pub fn par_equipement(&self) -> BTreeMap<String, Vec<EffetEquipement>> {
        let mut groupes: BTreeMap<String, Vec<EffetEquipement>> = BTreeMap::new();
        for e in &self.effets {
            groupes
                .entry(e.equipement.clone())
                .or_default()
                .push(e.clone());
        }
        groupes
    }

    /// `true` si aucun effet. Fonction écrite.
    pub fn est_vide(&self) -> bool {
        self.effets.is_empty()
    }

    /// La trace (vide sans `avec_trace(true)`). Fonction écrite.
    pub fn trace(&self) -> &[LigneTrace] {
        &self.trace
    }
}

/// Tout ce dont l'évaluation d'un template a besoin.
///
/// Au départ, le nœud de contexte **et** la racine XPath sont l'instance (`NSO-TEMPLATE-CONTEXTE-01`).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::template::evaluation::{ContexteTemplate, FournisseurSchemas};
///
/// # fn exemple(donnees: &nos_data::arbre::ArbreDonnees, i: nos_data::chemin::CheminDonnees, s: Arc<dyn FournisseurSchemas>) {
/// let _ctx = ContexteTemplate::nouveau(donnees, i, s).avec_variable("PE", "pe0").avec_trace(true);
/// # }
/// ```
pub struct ContexteTemplate<'a> {
    donnees: &'a ArbreDonnees,
    instance: CheminDonnees,
    schemas: Arc<dyn FournisseurSchemas>,
    variables: BTreeMap<String, String>,
    configs: Option<&'a EtatEquipements>,
    prefixes: Prefixes,
    limites: LimitesTemplate,
    trace: bool,
    fonctions: Vec<(String, Arc<dyn FonctionXPath>)>,
}

impl<'a> ContexteTemplate<'a> {
    /// Contexte pour l'instance `instance` de la vue de données `donnees`. Sans variable, sans config
    /// d'équipement (les équipements sont vus **vides**), limites par défaut, sans trace. Fonction
    /// écrite.
    pub fn nouveau(
        donnees: &'a ArbreDonnees,
        instance: CheminDonnees,
        schemas: Arc<dyn FournisseurSchemas>,
    ) -> ContexteTemplate<'a> {
        ContexteTemplate {
            donnees,
            instance,
            schemas,
            variables: BTreeMap::new(),
            configs: None,
            prefixes: Prefixes::nouveau(),
            limites: LimitesTemplate::default(),
            trace: false,
            fonctions: Vec::new(),
        }
    }

    /// Ajoute une variable (toujours une chaîne ; `""` : l'instruction qui la lit seule est ignorée).
    /// Un nom déjà donné est remplacé. `DEVICE` et `TEMPLATE_NAME` sont définies par le moteur :
    /// la valeur donnée ici est ignorée pour `TEMPLATE_NAME`, et pour `DEVICE` elle n'a d'effet qu'hors
    /// d'une entrée `devices/device`. Fonction écrite.
    pub fn avec_variable(mut self, nom: &str, valeur: &str) -> ContexteTemplate<'a> {
        self.variables.insert(nom.to_owned(), valeur.to_owned());
        self
    }

    /// Donne la config existante de chaque équipement (nécessaire à `create`, `nocreate`, `delete` et
    /// aux listes `ordered-by user`). Sans elle, les équipements sont vus vides. Fonction écrite.
    pub fn avec_configs(mut self, configs: &'a EtatEquipements) -> ContexteTemplate<'a> {
        self.configs = Some(configs);
        self
    }

    /// Préfixes supplémentaires pour les expressions (après ceux que le template déclare par `xmlns`).
    /// Fonction écrite.
    pub fn avec_prefixes(mut self, prefixes: Prefixes) -> ContexteTemplate<'a> {
        self.prefixes = prefixes;
        self
    }

    /// Remplace les limites. Fonction écrite.
    pub fn avec_limites(mut self, limites: LimitesTemplate) -> ContexteTemplate<'a> {
        self.limites = limites;
        self
    }

    /// Active la trace de `Effets::trace`. Fonction écrite.
    pub fn avec_trace(mut self, active: bool) -> ContexteTemplate<'a> {
        self.trace = active;
        self
    }

    /// Ajoute une fonction XPath (en plus de `fonctions_nso`). Fonction écrite.
    pub fn avec_fonction(
        mut self,
        nom: &str,
        fonction: Arc<dyn FonctionXPath>,
    ) -> ContexteTemplate<'a> {
        self.fonctions.push((nom.to_owned(), fonction));
        self
    }

    /// Vue de données. Fonction écrite.
    pub fn donnees(&self) -> &'a ArbreDonnees {
        self.donnees
    }

    /// Chemin de l'instance. Fonction écrite.
    pub fn instance(&self) -> &CheminDonnees {
        &self.instance
    }

    /// Fournisseur de schémas. Fonction écrite.
    pub fn schemas(&self) -> &Arc<dyn FournisseurSchemas> {
        &self.schemas
    }

    /// Valeur d'une variable donnée par `avec_variable`. Fonction écrite.
    pub fn variable(&self, nom: &str) -> Option<&str> {
        self.variables.get(nom).map(String::as_str)
    }

    /// Configs d'équipements données, s'il y en a. Fonction écrite.
    pub fn configs(&self) -> Option<&'a EtatEquipements> {
        self.configs
    }

    /// Préfixes supplémentaires. Fonction écrite.
    pub fn prefixes(&self) -> &Prefixes {
        &self.prefixes
    }

    /// Limites. Fonction écrite.
    pub fn limites(&self) -> LimitesTemplate {
        self.limites
    }

    /// `true` si la trace est active. Fonction écrite.
    pub fn trace_active(&self) -> bool {
        self.trace
    }

    /// Fonctions ajoutées, dans l'ordre. Fonction écrite.
    pub fn fonctions(&self) -> &[(String, Arc<dyn FonctionXPath>)] {
        &self.fonctions
    }
}

impl Template {
    /// Applique le template à une instance : les effets par équipement, dans l'ordre du parcours du
    /// document (puis des itérations). **Pure** : mêmes entrées, mêmes `Effets` dans le même ordre
    /// (invariant `T1`). Contrôle d'abord, avant tout effet, les espaces de noms
    /// (`EspaceDeNomsInconnu`), le `cbtype` (`InstructionNonSupportee`), les blocs `if-ned-id*`
    /// (`InstructionNonSupportee`) et tout élément hors de `devices/device/config`
    /// (`NoeudInconnu`, proposition §3.6).
    ///
    /// # Erreurs
    ///
    /// Dans l'ordre : contrôles statiques ci-dessus (ordre du document), puis, à l'évaluation et dans
    /// l'ordre du parcours, la première rencontrée : `LimiteDepassee`, `VariableAbsente`,
    /// `VariableReservee`, `ExpressionXPath`, `EnsembleNonUnique`, `ContexteInconnu`,
    /// `EquipementInconnu`, `NoeudInconnu`, `ValeurInvalide`, `CreationExistante`. Aucun effet partiel
    /// n'est rendu.
    ///
    /// ```no_run
    /// # use nos_services::template::{Template, evaluation::ContexteTemplate};
    /// # fn exemple(t: &Template, ctx: &ContexteTemplate<'_>) -> Result<(), nos_services::erreurs::ErreurTemplate> {
    /// let effets = t.appliquer(ctx)?;
    /// println!("{}", effets.effets().len());
    /// # Ok(()) }
    /// ```
    pub fn appliquer(&self, _contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurTemplate> {
        unimplemented!("WP314")
    }
}

/// Les fonctions XPath propres à NSO fournies par le moteur : `sort-by`, `compare`, `max`, `min`
/// (`NSO-TEMPLATE-FONCTION-03`, `-04` ; règles au §3.5 de la proposition). Enregistrées par
/// `Template::appliquer` ; exposées pour les autres usages (validation, adaptateurs).
///
/// ```no_run
/// let fonctions = nos_services::template::evaluation::fonctions_nso();
/// assert_eq!(fonctions.len(), 4);
/// ```
pub fn fonctions_nso() -> Vec<(&'static str, Arc<dyn FonctionXPath>)> {
    unimplemented!("WP314")
}

/// Garde de compilation : `Send + Sync`.
const fn verifier_send_sync<T: Send + Sync>() {}
const _: () = {
    verifier_send_sync::<ContexteTemplate<'static>>();
    verifier_send_sync::<Effets>();
    verifier_send_sync::<EffetEquipement>();
};
