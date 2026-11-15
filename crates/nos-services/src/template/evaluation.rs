//! Évaluation des templates : de l'arbre analysé et des données d'une instance aux effets par
//! équipement (contrat de WP302, corps de WP314).
//!
//! `Template::appliquer` est **pure et déterministe** : aucune entrée-sortie, aucune horloge, aucune
//! structure à ordre aléatoire. Règles : proposition §3.3 à §3.6.

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::arbre::{ArbreDonnees, VueNoeud};
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::valeur::Valeur;
use nos_data::xpath::{ContexteXPath, Expression, FonctionXPath, Prefixes, ValeurXPath};
use nos_yang::contexte::ContexteYang;
use nos_yang::schema::GenreNoeud;

use super::{InstructionTemplate, NoeudTemplate, OperationTemplate, SegmentValeur, Template};
use crate::erreurs::{ErreurTemplate, LimiteTemplate, PositionTemplate};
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
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for LigneTrace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LigneTrace")
            .field("position", &self.position)
            .field("expression", &self.expression)
            .field("resultat", &"<résultat>")
            .field("noeud_contexte", &self.noeud_contexte)
            .field("operation", &self.operation)
            .finish()
    }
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
    effets_hors_memoire: Vec<EffetEquipement>,
    nombre_effets_avant_memoire: usize,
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
            nombre_effets_avant_memoire: 0,
            effets,
            effets_hors_memoire: Vec::new(),
            trace: Vec::new(),
        }
    }

    /// Ajoute les écritures du plan hors mémoire, avant puis après les effets ordinaires. Les
    /// effets ordinaires restent accessibles par [`Effets::effets`]. Fonction écrite.
    pub fn avec_effets_hors_memoire(
        mut self,
        avant: Vec<EffetEquipement>,
        apres: Vec<EffetEquipement>,
    ) -> Effets {
        self.nombre_effets_avant_memoire = avant.len();
        self.effets_hors_memoire = avant;
        self.effets_hors_memoire.extend(apres);
        self
    }

    /// Les écritures du plan dans leur ordre d'émission. Fonction écrite.
    pub(crate) fn effets_du_plan(&self) -> impl Iterator<Item = &EffetEquipement> {
        self.effets_hors_memoire[..self.nombre_effets_avant_memoire]
            .iter()
            .chain(&self.effets)
            .chain(&self.effets_hors_memoire[self.nombre_effets_avant_memoire..])
    }

    /// Les écritures hors mémoire émises avant les effets ordinaires.
    pub(crate) fn effets_avant_memoire(&self) -> &[EffetEquipement] {
        &self.effets_hors_memoire[..self.nombre_effets_avant_memoire]
    }

    /// Les écritures hors mémoire émises après les effets ordinaires.
    pub(crate) fn effets_apres_memoire(&self) -> &[EffetEquipement] {
        &self.effets_hors_memoire[self.nombre_effets_avant_memoire..]
    }

    /// Ajoute la trace (WP314). Fonction écrite.
    pub fn avec_trace(mut self, trace: Vec<LigneTrace>) -> Effets {
        self.trace = trace;
        self
    }

    /// Les effets enregistrés dans la mémoire, dans leur ordre d'émission. Fonction écrite.
    pub fn effets(&self) -> &[EffetEquipement] {
        &self.effets
    }

    /// Les effets groupés par équipement, **sans réordonner** à l'intérieur d'un groupe. Fonction
    /// écrite.
    pub fn par_equipement(&self) -> BTreeMap<String, Vec<EffetEquipement>> {
        let mut groupes: BTreeMap<String, Vec<EffetEquipement>> = BTreeMap::new();
        for e in self.effets_du_plan() {
            groupes
                .entry(e.equipement.clone())
                .or_default()
                .push(e.clone());
        }
        groupes
    }

    /// `true` si aucun effet. Fonction écrite.
    pub fn est_vide(&self) -> bool {
        self.effets.is_empty() && self.effets_hors_memoire.is_empty()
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
    pub fn appliquer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurTemplate> {
        let mut evaluation = Evaluation::nouvelle(self, contexte);
        if self.type_rappel != super::TypeRappel::Create {
            let position = match &self.racine {
                NoeudTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::nouvelle(self.nom(), 1, 1),
            };
            return Err(ErreurTemplate::InstructionNonSupportee {
                position,
                nom: "cbtype".into(),
            });
        }
        evaluation.controles_statiques(&self.racine)?;
        if let NoeudTemplate::Element { enfants, .. } = &self.racine {
            evaluation.evaluer_sequence(enfants, Portee::Racine, 0)?;
        }
        Ok(Effets::nouveau(evaluation.effets).avec_trace(evaluation.trace))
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
    vec![
        ("sort-by", Arc::new(FonctionNso::SortBy)),
        ("compare", Arc::new(FonctionNso::Compare)),
        ("max", Arc::new(FonctionNso::Max)),
        ("min", Arc::new(FonctionNso::Min)),
    ]
}

#[derive(Clone, Copy)]
enum FonctionNso {
    SortBy,
    Compare,
    Max,
    Min,
}

impl std::fmt::Debug for FonctionNso {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FonctionNso")
    }
}

impl FonctionXPath for FonctionNso {
    fn appeler(
        &self,
        ctx: &ContexteXPath<'_>,
        args: &[ValeurXPath],
    ) -> Result<ValeurXPath, nos_data::erreurs::ErreurXPath> {
        use nos_data::erreurs::ErreurXPath;
        let erreur = || ErreurXPath::Type {
            raison: "nombre ou type d'arguments invalide".into(),
        };
        match self {
            Self::Compare if args.len() == 2 => {
                let a = args[0].en_chaine(ctx)?;
                let b = args[1].en_chaine(ctx)?;
                let an = args[0].en_nombre(ctx)?;
                let bn = args[1].en_nombre(ctx)?;
                let ordre = if !an.is_nan() && !bn.is_nan() {
                    an.partial_cmp(&bn)
                } else {
                    Some(a.cmp(&b))
                };
                Ok(ValeurXPath::Nombre(match ordre {
                    Some(std::cmp::Ordering::Less) => -1.0,
                    Some(std::cmp::Ordering::Greater) => 1.0,
                    _ => 0.0,
                }))
            }
            Self::Max | Self::Min if args.len() == 1 => {
                let ValeurXPath::Noeuds(nodes) = &args[0] else {
                    return Err(erreur());
                };
                let mut numbers = Vec::new();
                for node in nodes {
                    let local = ContexteXPath::nouveau(ctx.arbre(), node);
                    let value = ValeurXPath::Noeuds(vec![node.clone()]).en_nombre(&local)?;
                    if value.is_nan() {
                        return Ok(ValeurXPath::Nombre(f64::NAN));
                    }
                    numbers.push(value);
                }
                let value = match self {
                    Self::Max => numbers.into_iter().reduce(f64::max),
                    _ => numbers.into_iter().reduce(f64::min),
                };
                Ok(ValeurXPath::Nombre(value.unwrap_or(f64::NAN)))
            }
            Self::SortBy if args.len() == 2 => {
                let (ValeurXPath::Noeuds(nodes), ValeurXPath::Chaine(key)) = (&args[0], &args[1])
                else {
                    return Err(erreur());
                };
                let expression = Expression::analyser(key, &Prefixes::nouveau())?;
                let mut keyed = Vec::new();
                for (index, node) in nodes.iter().enumerate() {
                    let local = ContexteXPath::nouveau(ctx.arbre(), node);
                    let value = expression.evaluer(&local)?.en_chaine(&local)?;
                    keyed.push((index, value, node.clone()));
                }
                keyed.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
                Ok(ValeurXPath::Noeuds(
                    keyed.into_iter().map(|x| x.2).collect(),
                ))
            }
            _ => Err(erreur()),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Portee {
    Racine,
    Config,
    Device,
    Autre,
}

struct ListeEvaluation<'a> {
    attrs: &'a super::AttributsTemplate,
    enfants: &'a [NoeudTemplate],
    pos: &'a PositionTemplate,
    profondeur: usize,
    device: String,
    op: OperationTemplate,
    target: nos_yang::schema::NoeudSchema<'a>,
}

struct Evaluation<'a, 'b> {
    template: &'a Template,
    contexte: &'b ContexteTemplate<'b>,
    noeud: CheminDonnees,
    racine: CheminDonnees,
    cible: CheminDonnees,
    variables: BTreeMap<String, String>,
    sauv: BTreeMap<String, (CheminDonnees, CheminDonnees)>,
    appareil: Option<String>,
    operation_mode: OperationTemplate,
    operation_courante: Option<OperationTemplate>,
    effets: Vec<EffetEquipement>,
    trace: Vec<LigneTrace>,
    iterations: usize,
    expressions: BTreeMap<String, Expression>,
    prefixes_compiles: Prefixes,
    fonctions_compilees: Vec<(String, Arc<dyn FonctionXPath>)>,
    index_effets: BTreeMap<(String, CheminDonnees), (usize, OperationTemplate)>,
    espaces_connus: std::collections::BTreeSet<String>,
}

impl<'a, 'b> Evaluation<'a, 'b> {
    fn nouvelle(template: &'a Template, contexte: &'b ContexteTemplate<'b>) -> Self {
        let espaces_connus = contexte
            .schemas
            .equipements()
            .iter()
            .filter_map(|nom| contexte.schemas.schema(nom))
            .flat_map(|schema| {
                schema
                    .modules()
                    .iter()
                    .map(|module| module.espace_de_noms.clone())
                    .collect::<Vec<_>>()
            })
            .collect();
        Self {
            template,
            contexte,
            noeud: contexte.instance.clone(),
            racine: contexte.instance.clone(),
            cible: CheminDonnees::racine(),
            variables: BTreeMap::new(),
            sauv: BTreeMap::new(),
            appareil: None,
            operation_mode: OperationTemplate::Fusion,
            operation_courante: None,
            effets: Vec::new(),
            trace: Vec::new(),
            iterations: 0,
            expressions: BTreeMap::new(),
            prefixes_compiles: prefixes_template(template, contexte),
            fonctions_compilees: fonctions_nso()
                .into_iter()
                .map(|(name, f)| (name.to_owned(), f))
                .chain(
                    contexte
                        .fonctions
                        .iter()
                        .map(|(name, f)| (name.clone(), Arc::clone(f))),
                )
                .collect(),
            index_effets: BTreeMap::new(),
            espaces_connus,
        }
    }

    fn controles_statiques(&self, n: &NoeudTemplate) -> Result<(), ErreurTemplate> {
        self.controles_statiques_scope(n, Portee::Racine)
    }

    fn controles_statiques_scope(
        &self,
        n: &NoeudTemplate,
        scope: Portee,
    ) -> Result<(), ErreurTemplate> {
        match n {
            NoeudTemplate::Element {
                nom,
                espace_de_noms,
                enfants,
                position,
                ..
            } => {
                if nom == "config-template" {
                    for c in enfants {
                        self.controles_statiques_scope(c, Portee::Racine)?;
                    }
                    return Ok(());
                }
                let child_scope = match scope {
                    Portee::Racine if nom == "devices" => Portee::Autre,
                    Portee::Autre if nom == "device" => Portee::Device,
                    Portee::Device if nom == "config" => Portee::Config,
                    Portee::Device if nom == "name" => Portee::Autre,
                    Portee::Config => Portee::Config,
                    _ => {
                        return Err(ErreurTemplate::NoeudInconnu {
                            position: position.clone(),
                            chemin: nom.clone(),
                        });
                    }
                };
                if scope == Portee::Config && !self.espaces_connus.contains(espace_de_noms) {
                    return Err(ErreurTemplate::EspaceDeNomsInconnu {
                        position: position.clone(),
                        espace: espace_de_noms.clone(),
                    });
                }
                for c in enfants {
                    self.controles_statiques_scope(c, child_scope)?;
                }
                Ok(())
            }
            NoeudTemplate::Instruction(i) => match i {
                InstructionTemplate::SiNedId {
                    branches, position, ..
                } => {
                    let name = branches
                        .first()
                        .map(|(genre, _, _)| match genre {
                            super::GenreNedId::Identifiants => "if-ned-id",
                            super::GenreNedId::Motif => "if-ned-id-match",
                        })
                        .unwrap_or("if-ned-id");
                    Err(ErreurTemplate::InstructionNonSupportee {
                        position: position.clone(),
                        nom: name.into(),
                    })
                }
                InstructionTemplate::Si {
                    branches, sinon, ..
                } => {
                    for (_, body) in branches {
                        for child in body {
                            self.controles_statiques_scope(child, scope)?;
                        }
                    }
                    if let Some(body) = sinon {
                        for child in body {
                            self.controles_statiques_scope(child, scope)?;
                        }
                    }
                    Ok(())
                }
                InstructionTemplate::PourChaque { corps, .. }
                | InstructionTemplate::Pour { corps, .. } => {
                    for child in corps {
                        self.controles_statiques_scope(child, scope)?;
                    }
                    Ok(())
                }
                _ => Ok(()),
            },
            NoeudTemplate::Texte { .. } => Ok(()),
        }
    }

    fn evaluer_sequence(
        &mut self,
        nodes: &[NoeudTemplate],
        portee: Portee,
        profondeur: usize,
    ) -> Result<(), ErreurTemplate> {
        if profondeur > self.contexte.limites.profondeur {
            let position = nodes
                .first()
                .map(position_noeud)
                .unwrap_or_else(|| PositionTemplate::nouvelle(self.template.nom(), 1, 1));
            return Err(self.limite(LimiteTemplate::Profondeur, &position));
        }
        let old_node = self.noeud.clone();
        let old_root = self.racine.clone();
        let old_device = self.appareil.clone();
        let old_vars = self.variables.clone();
        for node in nodes {
            self.evaluer_noeud(node, portee, profondeur)?;
        }
        self.noeud = old_node;
        self.racine = old_root;
        self.appareil = old_device;
        let mut variables_restaurees = old_vars.clone();
        for nom in old_vars.keys() {
            if let Some(value) = self.variables.get(nom) {
                variables_restaurees.insert(nom.clone(), value.clone());
            }
        }
        self.variables = variables_restaurees;
        Ok(())
    }

    fn evaluer_noeud(
        &mut self,
        node: &NoeudTemplate,
        portee: Portee,
        profondeur: usize,
    ) -> Result<(), ErreurTemplate> {
        match node {
            NoeudTemplate::Texte { .. } => Ok(()),
            NoeudTemplate::Instruction(i) => self.evaluer_instruction(i, portee, profondeur),
            NoeudTemplate::Element {
                nom,
                espace_de_noms,
                attributs,
                enfants,
                position,
            } => {
                if matches!(portee, Portee::Racine) {
                    match nom.as_str() {
                        "devices" => self.evaluer_sequence(enfants, Portee::Autre, profondeur + 1),
                        _ => Err(ErreurTemplate::NoeudInconnu {
                            position: position.clone(),
                            chemin: nom.clone(),
                        }),
                    }
                } else if matches!(portee, Portee::Autre) {
                    match nom.as_str() {
                        "device" => {
                            self.evaluer_device(attributs, enfants, position, profondeur + 1)
                        }
                        _ => Err(ErreurTemplate::NoeudInconnu {
                            position: position.clone(),
                            chemin: nom.clone(),
                        }),
                    }
                } else if matches!(portee, Portee::Device) {
                    match nom.as_str() {
                        "name" => Ok(()),
                        "config" => {
                            let old = std::mem::replace(&mut self.cible, CheminDonnees::racine());
                            let result =
                                self.evaluer_sequence(enfants, Portee::Config, profondeur + 1);
                            self.cible = old;
                            result
                        }
                        _ => Err(ErreurTemplate::NoeudInconnu {
                            position: position.clone(),
                            chemin: nom.clone(),
                        }),
                    }
                } else {
                    self.evaluer_element_config(
                        nom,
                        espace_de_noms,
                        attributs,
                        enfants,
                        position,
                        profondeur,
                    )
                }
            }
        }
    }

    fn evaluer_device(
        &mut self,
        attrs: &super::AttributsTemplate,
        enfants: &[NoeudTemplate],
        pos: &PositionTemplate,
        profondeur: usize,
    ) -> Result<(), ErreurTemplate> {
        let mut name = None;
        for child in enfants {
            if let NoeudTemplate::Element { nom, enfants, .. } = child
                && nom == "name"
            {
                for text in enfants {
                    if let NoeudTemplate::Texte { segments, position } = text {
                        name = self.evaluer_valeur(segments, position)?;
                        break;
                    }
                }
                break;
            }
        }
        let name = name.unwrap_or_default();
        if self.contexte.schemas.schema(&name).is_none() {
            if attrs.operation == Some(OperationTemplate::SansCreation) {
                return Ok(());
            }
            return Err(ErreurTemplate::EquipementInconnu {
                position: pos.clone(),
                equipement: name,
            });
        }
        let old = self.appareil.replace(name.clone());
        let result = self.evaluer_sequence(enfants, Portee::Device, profondeur + 1);
        self.appareil = old;
        result
    }

    fn evaluer_element_config(
        &mut self,
        nom: &str,
        ns: &str,
        attrs: &super::AttributsTemplate,
        enfants: &[NoeudTemplate],
        pos: &PositionTemplate,
        profondeur: usize,
    ) -> Result<(), ErreurTemplate> {
        let Some(device) = self.appareil.clone() else {
            return Err(ErreurTemplate::NoeudInconnu {
                position: pos.clone(),
                chemin: nom.into(),
            });
        };
        let Some(schema) = self.contexte.schemas.schema(&device) else {
            return Err(ErreurTemplate::EquipementInconnu {
                position: pos.clone(),
                equipement: device,
            });
        };
        let Some(module) = schema.module_par_espace_de_noms(ns) else {
            return Ok(());
        };
        let path_text = format!("{}/{}", self.cible, nom);
        let local_path = append_step(&self.cible, Etape::simple(Some(&module.nom), nom));
        let schema_path = if self.cible.est_racine() {
            format!("/{}:{}", module.nom, nom)
        } else {
            let parent_module = self.cible.etapes().last().and_then(|e| e.module.as_deref());
            if parent_module == Some(module.nom.as_str()) {
                format!("{}/{}", self.cible, nom)
            } else {
                format!("{}/{}:{}", self.cible, module.nom, nom)
            }
        };
        let schema_path = retirer_predicats(&schema_path);
        let Ok(target) = schema.noeud(&schema_path) else {
            return Err(ErreurTemplate::NoeudInconnu {
                position: pos.clone(),
                chemin: path_text,
            });
        };
        let op = attrs.operation.unwrap_or(self.operation_mode);
        let output_path = CheminDonnees::depuis_etapes(local_path.etapes().to_vec());
        let est_liste = matches!(
            target.genre(),
            GenreNoeud::Liste | GenreNoeud::ListeFeuilles
        );
        if op == OperationTemplate::Suppression && !est_liste {
            self.push_effect(device, output_path, op, None, None, pos)?;
            return Ok(());
        }
        if op == OperationTemplate::Creation
            && !est_liste
            && self.existe_config(&device, &output_path)
        {
            return Err(ErreurTemplate::CreationExistante {
                position: pos.clone(),
                chemin: output_path,
            });
        }
        if op == OperationTemplate::SansCreation
            && !est_liste
            && !self.existe_config(&device, &output_path)
        {
            return Ok(());
        }
        let ancien_mode = self.operation_mode;
        let ancienne_operation = self.operation_courante;
        self.operation_courante = Some(op);
        self.operation_mode = attrs.operation_enfants.unwrap_or_else(|| {
            if attrs.heritage == Some(false) {
                OperationTemplate::Fusion
            } else if attrs.operation.is_none() {
                op
            } else {
                match op {
                    OperationTemplate::Fusion | OperationTemplate::SansCreation => op,
                    OperationTemplate::Remplacement | OperationTemplate::Creation
                        if attrs.heritage == Some(true) =>
                    {
                        op
                    }
                    _ => OperationTemplate::Fusion,
                }
            }
        });
        if matches!(
            target.genre(),
            GenreNoeud::Liste | GenreNoeud::ListeFeuilles
        ) {
            let result = self.evaluer_liste(ListeEvaluation {
                attrs,
                enfants,
                pos,
                profondeur,
                device,
                op,
                target,
            });
            self.operation_mode = ancien_mode;
            self.operation_courante = ancienne_operation;
            return result;
        }
        match target.genre() {
            GenreNoeud::Feuille => {
                let text = enfants.iter().find_map(|n| {
                    if let NoeudTemplate::Texte { segments, .. } = n {
                        Some(segments.as_slice())
                    } else {
                        None
                    }
                });
                let value = if let Some(text) = text {
                    self.evaluer_valeur(text, pos)?
                } else {
                    Some(String::new())
                };
                let Some(value) = value else {
                    return Ok(());
                };
                let value = Valeur::depuis_lexical(target, &value).map_err(|_| {
                    ErreurTemplate::ValeurInvalide {
                        position: pos.clone(),
                        chemin: output_path.clone(),
                        raison: "valeur incompatible avec le type YANG".into(),
                    }
                })?;
                let result = self.push_effect(device, output_path, op, Some(value), None, pos);
                self.operation_mode = ancien_mode;
                self.operation_courante = ancienne_operation;
                result
            }
            GenreNoeud::Conteneur { presence } => {
                if presence || matches!(op, OperationTemplate::Remplacement) {
                    self.push_effect(device.clone(), output_path, op, None, None, pos)?;
                }
                let old = self.cible.clone();
                self.cible = local_path;
                let r = self.evaluer_sequence(enfants, Portee::Config, profondeur + 1);
                self.cible = old;
                self.operation_mode = ancien_mode;
                self.operation_courante = ancienne_operation;
                r
            }
            _ => {
                let old = self.cible.clone();
                self.cible = local_path;
                let r = self.evaluer_sequence(enfants, Portee::Config, profondeur + 1);
                self.cible = old;
                self.operation_mode = ancien_mode;
                self.operation_courante = ancienne_operation;
                r
            }
        }
    }

    fn evaluer_liste(&mut self, liste: ListeEvaluation<'_>) -> Result<(), ErreurTemplate> {
        let ListeEvaluation {
            attrs,
            enfants,
            pos,
            profondeur,
            device,
            op,
            target,
        } = liste;
        let nom = target.nom();
        let module = target.module();
        if target.genre() == GenreNoeud::ListeFeuilles {
            let path = append_step(&self.cible, Etape::simple(Some(module), nom));
            let text = enfants.iter().find_map(|n| match n {
                NoeudTemplate::Texte { segments, .. } => Some(segments.as_slice()),
                _ => None,
            });
            let values = if let Some([SegmentValeur::Expression { texte, position }]) = text {
                if let Some(name) = texte.strip_prefix('$')
                    && self.variable(name).as_deref() == Some("")
                {
                    return Ok(());
                }
                match self.evaluer_expr(texte, position)? {
                    ValeurXPath::Noeuds(nodes) => nodes
                        .into_iter()
                        .map(|node| {
                            let local = ContexteXPath::nouveau(self.contexte.donnees, &self.noeud);
                            ValeurXPath::Noeuds(vec![node])
                                .en_chaine(&local)
                                .map_err(|e| self.convert_xpath(e, position))
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    value => vec![self.xpath_string(&value, pos)?],
                }
            } else if let Some(segments) = text {
                match self.evaluer_valeur(segments, pos)? {
                    Some(v) => vec![v],
                    None => Vec::new(),
                }
            } else {
                vec![String::new()]
            };
            for value in values {
                let typed = Valeur::depuis_lexical(target, &value).map_err(|_| {
                    ErreurTemplate::ValeurInvalide {
                        position: pos.clone(),
                        chemin: path.clone(),
                        raison: "valeur incompatible avec le type YANG".into(),
                    }
                })?;
                let entry = append_step(
                    &self.cible,
                    Etape::nouvelle(Some(module), nom, Predicat::Valeur(typed.canonique())),
                );
                let exists = self.existe_config(&device, &entry);
                if op == OperationTemplate::Creation && exists {
                    return Err(ErreurTemplate::CreationExistante {
                        position: pos.clone(),
                        chemin: entry,
                    });
                }
                if op == OperationTemplate::SansCreation && !exists {
                    continue;
                }
                let insertion = self.insertion(attrs, target, &entry, pos)?;
                self.push_effect(device.clone(), entry, op, Some(typed), insertion, pos)?;
            }
            return Ok(());
        }
        let keys = target.cles();
        let mut values = vec![(Vec::<(String, String)>::new(), None::<CheminDonnees>)];
        let mut multiple_key_seen = false;
        for key in keys {
            let Some(child) = enfants
                .iter()
                .find(|n| matches!(n, NoeudTemplate::Element { nom, .. } if nom == key.nom()))
            else {
                return Err(ErreurTemplate::ValeurInvalide {
                    position: pos.clone(),
                    chemin: self.noeud.clone(),
                    raison: "clé de liste manquante".into(),
                });
            };
            let NoeudTemplate::Element {
                enfants: kchildren, ..
            } = child
            else {
                continue;
            };
            let segments = kchildren.iter().find_map(|n| match n {
                NoeudTemplate::Texte { segments, .. } => Some(segments.as_slice()),
                _ => None,
            });
            let choices: Vec<(String, Option<CheminDonnees>)> =
                if let Some([SegmentValeur::Expression { texte, position }]) = segments {
                    if let Some(name) = texte.strip_prefix('$')
                        && self.variable(name).as_deref() == Some("")
                    {
                        return Ok(());
                    }
                    match self.evaluer_expr(texte, position)? {
                        ValeurXPath::Noeuds(nodes) => nodes
                            .into_iter()
                            .map(|node| {
                                let value = self.xpath_string(
                                    &ValeurXPath::Noeuds(vec![node.clone()]),
                                    position,
                                )?;
                                let parent = parent_path(&node);
                                Ok((value, Some(parent)))
                            })
                            .collect::<Result<Vec<_>, ErreurTemplate>>()?,
                        value => vec![(self.xpath_string(&value, position)?, None)],
                    }
                } else if let Some(segments) = segments {
                    match self.evaluer_valeur(segments, pos)? {
                        Some(value) => vec![(value, None)],
                        None => return Ok(()),
                    }
                } else {
                    vec![(String::new(), None)]
                };
            if choices.len() > 1 && multiple_key_seen {
                return Err(ErreurTemplate::ValeurInvalide {
                    position: pos.clone(),
                    chemin: self.cible.clone(),
                    raison: "plusieurs clés de liste produisent chacune plusieurs nœuds".into(),
                });
            }
            if choices.len() > 1 {
                multiple_key_seen = true;
            }
            let mut expanded = Vec::new();
            for (old, context) in values {
                for (value, node_context) in &choices {
                    let mut row = old.clone();
                    row.push((key.nom().to_owned(), value.clone()));
                    let selected_context = if choices.len() > 1 {
                        node_context.clone()
                    } else {
                        context.clone().or(node_context.clone())
                    };
                    expanded.push((row, selected_context));
                }
            }
            values = expanded;
        }
        for (values, context) in values {
            let pred = Predicat::Cles(values.clone());
            let step = Etape::nouvelle(Some(module), nom, pred);
            let path = append_step(&self.cible, step);
            if op == OperationTemplate::Creation && self.existe_config(&device, &path) {
                return Err(ErreurTemplate::CreationExistante {
                    position: pos.clone(),
                    chemin: path,
                });
            }
            if op == OperationTemplate::SansCreation && !self.existe_config(&device, &path) {
                continue;
            }
            let insertion = self.insertion(attrs, target, &path, pos)?;
            self.push_effect(device.clone(), path.clone(), op, None, insertion, pos)?;
            if op == OperationTemplate::Suppression {
                continue;
            }
            let old_target = self.cible.clone();
            let old_context = self.noeud.clone();
            self.cible = path;
            if let Some(context) = context {
                self.noeud = context;
            }
            let key_names: Vec<&str> = target.cles().iter().map(|key| key.nom()).collect();
            let children_without_keys: Vec<NoeudTemplate> = enfants
                .iter()
                .filter(|child| {
                    !matches!(child, NoeudTemplate::Element { nom, .. } if key_names.contains(&nom.as_str()))
                })
                .cloned()
                .collect();
            self.evaluer_sequence(&children_without_keys, Portee::Config, profondeur + 1)?;
            self.cible = old_target;
            self.noeud = old_context;
        }
        Ok(())
    }

    fn insertion(
        &mut self,
        attrs: &super::AttributsTemplate,
        target: nos_yang::schema::NoeudSchema<'_>,
        candidate_path: &CheminDonnees,
        pos: &PositionTemplate,
    ) -> Result<Option<PositionInsertion>, ErreurTemplate> {
        let module = target.module();
        let name = target.nom();
        let keys = candidate_path
            .etapes()
            .last()
            .and_then(|step| match &step.predicat {
                Predicat::Cles(keys) => Some(keys.as_slice()),
                _ => None,
            })
            .unwrap_or_default();
        let Some(spec) = &attrs.insertion else {
            return Ok(None);
        };
        if !target.ordonne_par_utilisateur() {
            return Err(ErreurTemplate::AttributInvalide {
                position: pos.clone(),
                nom: "insert".into(),
                valeur: "liste non ordonnée".into(),
            });
        }
        let requested = match spec {
            super::InsertionTemplate::Premier => PositionInsertion::Premier,
            super::InsertionTemplate::Dernier => PositionInsertion::Dernier,
            super::InsertionTemplate::Avant(segments)
            | super::InsertionTemplate::Apres(segments) => {
                let value = self.evaluer_valeur(segments, pos)?.unwrap_or_default();
                let step = if target.genre() == GenreNoeud::ListeFeuilles {
                    Etape::nouvelle(Some(module), name, Predicat::Valeur(value))
                } else {
                    let key_name = target
                        .cles()
                        .first()
                        .map(|k| k.nom().to_owned())
                        .unwrap_or_default();
                    let mut key_values = keys.to_vec();
                    if let Some((_, v)) = key_values.iter_mut().find(|(k, _)| *k == key_name) {
                        *v = value;
                    }
                    Etape::nouvelle(Some(module), name, Predicat::Cles(key_values))
                };
                if matches!(spec, super::InsertionTemplate::Avant(_)) {
                    PositionInsertion::Avant(step)
                } else {
                    PositionInsertion::Apres(step)
                }
            }
        };
        let Some(guard) = &attrs.garde else {
            return Ok(Some(requested));
        };
        let guard_value = self.evaluer_valeur(guard, pos)?.unwrap_or_default();
        let guard_step = if target.genre() == GenreNoeud::ListeFeuilles {
            Etape::nouvelle(Some(module), name, Predicat::Valeur(guard_value))
        } else {
            let key_name = target
                .cles()
                .first()
                .map(|k| k.nom().to_owned())
                .unwrap_or_default();
            let mut guard_keys = keys.to_vec();
            if let Some((_, value)) = guard_keys.iter_mut().find(|(key, _)| *key == key_name) {
                *value = guard_value;
            }
            Etape::nouvelle(Some(module), name, Predicat::Cles(guard_keys))
        };
        let candidate_step =
            candidate_path.etapes().last().cloned().unwrap_or_else(|| {
                Etape::nouvelle(Some(module), name, Predicat::Cles(keys.to_vec()))
            });
        let mut children: Vec<Etape> = self
            .contexte
            .configs
            .and_then(|configs| configs.get(self.appareil.as_deref().unwrap_or_default()))
            .map(|tree| {
                let nodes = if self.cible.est_racine() {
                    tree.racines()
                } else {
                    tree.obtenir(&self.cible)
                        .map(|node| node.enfants())
                        .unwrap_or_default()
                };
                nodes.iter().map(|node| node.etape().clone()).collect()
            })
            .unwrap_or_default();
        for effect in &self.effets {
            if effect.equipement != self.appareil.as_deref().unwrap_or_default()
                || parent_path(&effect.chemin) != self.cible
            {
                continue;
            }
            let step = effect.chemin.etapes().last();
            let Some(step) = step else {
                continue;
            };
            if effect.operation == OperationTemplate::Suppression {
                children.retain(|child| child != step);
            } else if !children.iter().any(|child| child == step) {
                children.push(step.clone());
            }
        }
        let indices = {
            let candidate = children.iter().position(|child| child == &candidate_step);
            let guard = children.iter().position(|child| child == &guard_step);
            let value_step = match &requested {
                PositionInsertion::Avant(step) | PositionInsertion::Apres(step) => Some(step),
                _ => None,
            };
            let value =
                value_step.and_then(|wanted| children.iter().position(|child| child == wanted));
            (candidate, guard, value)
        };
        if let (Some(candidate), Some(guard_index), value) = indices {
            let place = match requested {
                PositionInsertion::Premier => candidate < guard_index,
                PositionInsertion::Dernier => candidate > guard_index,
                PositionInsertion::Apres(_) => value
                    .is_some_and(|value_index| candidate > value_index && candidate < guard_index),
                PositionInsertion::Avant(_) => value
                    .is_some_and(|value_index| candidate > guard_index && candidate < value_index),
            };
            if place {
                return Ok(None);
            }
        }
        Ok(Some(requested))
    }

    fn evaluer_instruction(
        &mut self,
        i: &InstructionTemplate,
        portee: Portee,
        profondeur: usize,
    ) -> Result<(), ErreurTemplate> {
        match i {
            InstructionTemplate::Set {
                nom,
                valeur,
                position,
            } => {
                self.verifier_variable(nom, position)?;
                if let Some(v) = self.evaluer_affectation(valeur, position)? {
                    self.variables.insert(nom.clone(), v);
                }
                Ok(())
            }
            InstructionTemplate::Si {
                branches, sinon, ..
            } => {
                for (cond, body) in branches {
                    let v = self.evaluer_segments(cond)?;
                    if v.en_booleen() {
                        return self.evaluer_sequence(body, portee, profondeur + 1);
                    }
                }
                if let Some(body) = sinon {
                    self.evaluer_sequence(body, portee, profondeur + 1)?;
                }
                Ok(())
            }
            InstructionTemplate::PourChaque {
                expression,
                corps,
                position,
            } => {
                let v = self.evaluer_expr(&expression.texte, &expression.position)?;
                let ValeurXPath::Noeuds(nodes) = v else {
                    return Err(self.xpath_type(&expression.position));
                };
                for node in nodes {
                    self.incrementer(position)?;
                    let previous = self.noeud.clone();
                    self.noeud = node;
                    self.evaluer_sequence(corps, portee, profondeur + 1)?;
                    self.noeud = previous;
                }
                Ok(())
            }
            InstructionTemplate::Pour {
                initialisation,
                condition,
                pas,
                corps,
                position,
            } => {
                let saved_variables = self.variables.clone();
                if let Some(a) = initialisation {
                    self.evaluer_set(a, position)?;
                }
                let result = (|| {
                    for _ in 0..self.contexte.limites.iterations.saturating_add(1) {
                        let cond = self.evaluer_expr(&condition.texte, &condition.position)?;
                        if !cond.en_booleen() {
                            return Ok(());
                        }
                        self.incrementer(position)?;
                        self.evaluer_sequence(corps, portee, profondeur + 1)?;
                        if let Some(a) = pas {
                            self.evaluer_set(a, position)?;
                        }
                    }
                    Err(self.limite(LimiteTemplate::Iterations, position))
                })();
                self.variables = saved_variables;
                result
            }
            InstructionTemplate::ChangerContexte {
                expression,
                position,
            }
            | InstructionTemplate::ChangerRacine {
                expression,
                position,
            } => {
                let root = matches!(i, InstructionTemplate::ChangerRacine { .. });
                let expression_node = self.noeud.clone();
                let expression_root = if root {
                    CheminDonnees::racine()
                } else {
                    self.racine.clone()
                };
                let v = self.evaluer_expr_ctx(
                    &expression.texte,
                    &expression.position,
                    &expression_node,
                    &expression_root,
                )?;
                let ValeurXPath::Noeuds(nodes) = v else {
                    return Err(self.xpath_type(position));
                };
                if nodes.len() != 1 {
                    return Err(ErreurTemplate::EnsembleNonUnique {
                        position: position.clone(),
                        instruction: if root {
                            "set-root-node"
                        } else {
                            "set-context-node"
                        }
                        .into(),
                        trouves: nodes.len(),
                    });
                }
                if root {
                    self.racine = nodes[0].clone();
                } else {
                    self.noeud = nodes[0].clone();
                }
                Ok(())
            }
            InstructionTemplate::SauverContexte { nom, .. } => {
                self.sauv
                    .insert(nom.clone(), (self.noeud.clone(), self.racine.clone()));
                Ok(())
            }
            InstructionTemplate::BasculerContexte { nom, position } => {
                if let Some((n, r)) = self.sauv.get(nom).cloned() {
                    self.noeud = n;
                    self.racine = r;
                    Ok(())
                } else {
                    Err(ErreurTemplate::ContexteInconnu {
                        position: position.clone(),
                        nom: nom.clone(),
                    })
                }
            }
            InstructionTemplate::CopieArbre {
                expression,
                position,
            } => {
                if !matches!(portee, Portee::Config) {
                    return Err(ErreurTemplate::NoeudInconnu {
                        position: position.clone(),
                        chemin: "copy-tree hors de config".into(),
                    });
                }
                let copy_context = self.noeud.clone();
                let copy_root = self.racine.clone();
                let prefixe_cible = expression
                    .texte
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-' && c != ':')
                    .find_map(|part| {
                        part.split_once(':').and_then(|(prefix, _)| {
                            self.prefixes_compiles
                                .module(prefix)
                                .map(|_| prefix.to_owned())
                        })
                    });
                let expression_source = prefixe_cible.as_deref().map_or_else(
                    || expression.texte.clone(),
                    |prefixe| qualifier_predicats_non_qualifies(&expression.texte, prefixe),
                );
                let v = self.evaluer_expr_ctx_module(
                    &expression_source,
                    &expression.position,
                    &copy_context,
                    &copy_root,
                    None,
                )?;
                if self.contexte.trace
                    && let Some(trace) = self.trace.last_mut()
                {
                    trace.expression = expression.texte.clone();
                }
                let ValeurXPath::Noeuds(nodes) = v else {
                    return Err(self.xpath_type(position));
                };
                if nodes.len() != 1 {
                    return Err(ErreurTemplate::EnsembleNonUnique {
                        position: position.clone(),
                        instruction: "copy-tree".into(),
                        trouves: nodes.len(),
                    });
                }
                let Some(source) = self.contexte.donnees.obtenir(&nodes[0]) else {
                    return Err(ErreurTemplate::NoeudInconnu {
                        position: position.clone(),
                        chemin: nodes[0].to_string(),
                    });
                };
                let Some(device) = self.appareil.clone() else {
                    return Err(ErreurTemplate::NoeudInconnu {
                        position: position.clone(),
                        chemin: nodes[0].to_string(),
                    });
                };
                let Some(schema) = self.contexte.schemas.schema(&device) else {
                    return Err(ErreurTemplate::EquipementInconnu {
                        position: position.clone(),
                        equipement: device,
                    });
                };
                self.copier_noeud(source, &self.cible.clone(), &device, &schema, position)
            }
            InstructionTemplate::SiNedId { position, .. } => {
                Err(ErreurTemplate::InstructionNonSupportee {
                    position: position.clone(),
                    nom: "if-ned-id".into(),
                })
            }
        }
    }

    fn evaluer_set(
        &mut self,
        a: &super::AffectationTemplate,
        pos: &PositionTemplate,
    ) -> Result<(), ErreurTemplate> {
        self.verifier_variable(&a.nom, pos)?;
        if let Some(v) = self.evaluer_affectation(&a.valeur, pos)? {
            self.variables.insert(a.nom.clone(), v);
        }
        Ok(())
    }

    fn evaluer_affectation(
        &mut self,
        segments: &[SegmentValeur],
        pos: &PositionTemplate,
    ) -> Result<Option<String>, ErreurTemplate> {
        if let [SegmentValeur::Expression { texte, position }] = segments {
            let value = self.evaluer_expr(texte, position)?;
            if let ValeurXPath::Noeuds(nodes) = value {
                let mut output = String::new();
                for node in nodes {
                    let local = ContexteXPath::nouveau(self.contexte.donnees, &self.noeud);
                    output.push_str(
                        &ValeurXPath::Noeuds(vec![node])
                            .en_chaine(&local)
                            .map_err(|e| self.convert_xpath(e, position))?,
                    );
                }
                return Ok(Some(output));
            }
            return Ok(Some(self.xpath_string(&value, position)?));
        }
        self.evaluer_valeur(segments, pos)
    }
    fn verifier_variable(
        &self,
        nom: &str,
        position: &PositionTemplate,
    ) -> Result<(), ErreurTemplate> {
        if nom == "DEVICE" || nom == "TEMPLATE_NAME" {
            Err(ErreurTemplate::VariableReservee {
                position: position.clone(),
                nom: nom.into(),
            })
        } else {
            Ok(())
        }
    }
    fn evaluer_valeur(
        &mut self,
        segs: &[SegmentValeur],
        pos: &PositionTemplate,
    ) -> Result<Option<String>, ErreurTemplate> {
        if let [SegmentValeur::Expression { texte, position }] = segs {
            let value = self.evaluer_expr(texte, position)?;
            if let ValeurXPath::Noeuds(nodes) = &value
                && nodes.is_empty()
            {
                return Ok(None);
            }
            if let Some(name) = texte.strip_prefix('$')
                && !name.contains(char::is_whitespace)
                && self.variable(name).as_deref() == Some("")
            {
                return Ok(None);
            }
            return Ok(Some(self.xpath_string(&value, position)?));
        }
        let mut out = String::new();
        for s in segs {
            match s {
                SegmentValeur::Statique(t) => out.push_str(t),
                SegmentValeur::Expression { texte, position } => {
                    let v = self.evaluer_expr(texte, position)?;
                    out.push_str(&self.xpath_string(&v, position)?);
                }
            }
        }
        let _ = pos;
        Ok(Some(out))
    }
    fn evaluer_segments(&mut self, segs: &[SegmentValeur]) -> Result<ValeurXPath, ErreurTemplate> {
        if let [SegmentValeur::Expression { texte, position }] = segs {
            self.evaluer_expr(texte, position)
        } else {
            let position = PositionTemplate::nouvelle(self.template.nom(), 1, 1);
            Ok(ValeurXPath::Chaine(
                self.evaluer_valeur(segs, &position)?.unwrap_or_default(),
            ))
        }
    }
    fn evaluer_expr(
        &mut self,
        text: &str,
        pos: &PositionTemplate,
    ) -> Result<ValeurXPath, ErreurTemplate> {
        let node = self.noeud.clone();
        let root = self.racine.clone();
        self.evaluer_expr_ctx(text, pos, &node, &root)
    }
    fn evaluer_expr_ctx(
        &mut self,
        text: &str,
        pos: &PositionTemplate,
        node: &CheminDonnees,
        root: &CheminDonnees,
    ) -> Result<ValeurXPath, ErreurTemplate> {
        self.evaluer_expr_ctx_module(text, pos, node, root, None)
    }
    fn evaluer_expr_ctx_module(
        &mut self,
        text: &str,
        pos: &PositionTemplate,
        node: &CheminDonnees,
        root: &CheminDonnees,
        module_courant: Option<&str>,
    ) -> Result<ValeurXPath, ErreurTemplate> {
        let rewritten = reecrire_chemins_absolus(text, root);
        if text.trim() != "/" && text.trim_end().ends_with('/') && !text.trim_end().ends_with("//")
        {
            return Err(self.convert_xpath(
                nos_data::erreurs::ErreurXPath::Syntaxe {
                    position: text.len(),
                    raison: "chemin XPath terminé par un séparateur".into(),
                },
                pos,
            ));
        }
        let cache_key = module_courant.map_or_else(
            || rewritten.clone(),
            |module| format!("{rewritten}\0{module}"),
        );
        if !self.expressions.contains_key(&cache_key) {
            let prefixes = module_courant.map_or_else(
                || self.prefixes_compiles.clone(),
                |module| self.prefixes_compiles.clone().avec_module_courant(module),
            );
            let expression = Expression::analyser(&rewritten, &prefixes)
                .map_err(|e| self.convert_xpath(e, pos))?;
            self.expressions.insert(cache_key.clone(), expression);
        }
        let Some(expr) = self.expressions.get(&cache_key) else {
            return Err(self.xpath_type(pos));
        };
        let mut ctx = ContexteXPath::nouveau(self.contexte.donnees, node);
        for (name, value) in &self.contexte.variables {
            ctx = ctx.avec_variable(name, ValeurXPath::Chaine(value.clone()));
        }
        for (name, value) in &self.variables {
            ctx = ctx.avec_variable(name, ValeurXPath::Chaine(value.clone()));
        }
        ctx = ctx.avec_variable(
            "TEMPLATE_NAME",
            ValeurXPath::Chaine(self.template.nom.clone()),
        );
        if let Some(device) = &self.appareil {
            ctx = ctx.avec_variable("DEVICE", ValeurXPath::Chaine(device.clone()));
        }
        for (name, f) in &self.fonctions_compilees {
            ctx = ctx.avec_fonction(name, Arc::clone(f));
        }
        let v = expr.evaluer(&ctx).map_err(|e| self.convert_xpath(e, pos))?;
        if let ValeurXPath::Noeuds(paths) = &v
            && paths.iter().any(|p| !is_descendant(p, root))
        {
            return Err(self.convert_xpath(
                nos_data::erreurs::ErreurXPath::NoeudInconnu {
                    chemin: paths
                        .iter()
                        .find(|p| !is_descendant(p, root))
                        .cloned()
                        .unwrap_or_default(),
                },
                pos,
            ));
        }
        if self.contexte.trace {
            let result = match &v {
                ValeurXPath::Noeuds(p) => p
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
                _ => v.en_chaine(&ctx).unwrap_or_default(),
            };
            self.trace.push(LigneTrace {
                position: pos.clone(),
                expression: text.into(),
                resultat: result,
                noeud_contexte: node.clone(),
                operation: self.operation_courante,
            });
        }
        Ok(v)
    }
    fn convert_xpath(
        &self,
        e: nos_data::erreurs::ErreurXPath,
        p: &PositionTemplate,
    ) -> ErreurTemplate {
        if let nos_data::erreurs::ErreurXPath::VariableAbsente { nom, .. } = &e {
            return ErreurTemplate::VariableAbsente {
                position: p.clone(),
                nom: nom.clone(),
            };
        }
        ErreurTemplate::ExpressionXPath {
            position: p.clone(),
            erreur: Box::new(e),
        }
    }
    fn xpath_string(
        &self,
        v: &ValeurXPath,
        p: &PositionTemplate,
    ) -> Result<String, ErreurTemplate> {
        let c = ContexteXPath::nouveau(self.contexte.donnees, &self.noeud);
        v.en_chaine(&c).map_err(|e| self.convert_xpath(e, p))
    }
    fn variable(&self, n: &str) -> Option<String> {
        if n == "DEVICE" {
            self.appareil
                .clone()
                .or_else(|| self.contexte.variables.get(n).cloned())
        } else if n == "TEMPLATE_NAME" {
            Some(self.template.nom.clone())
        } else {
            self.variables
                .get(n)
                .cloned()
                .or_else(|| self.contexte.variables.get(n).cloned())
        }
    }
    fn copier_noeud(
        &mut self,
        source: VueNoeud<'_>,
        parent: &CheminDonnees,
        device: &str,
        schema: &ContexteYang,
        pos: &PositionTemplate,
    ) -> Result<(), ErreurTemplate> {
        let path = append_step(parent, source.etape());
        let schema_path = retirer_predicats(&path.to_string());
        let target = schema
            .noeud(&schema_path)
            .map_err(|_| ErreurTemplate::NoeudInconnu {
                position: pos.clone(),
                chemin: path.to_string(),
            })?;
        let op = OperationTemplate::Fusion;
        let value = if let Some(v) = source.valeur() {
            Some(Valeur::depuis_lexical(target, &v.canonique()).map_err(|_| {
                ErreurTemplate::ValeurInvalide {
                    position: pos.clone(),
                    chemin: path.clone(),
                    raison: "valeur incompatible avec le type YANG".into(),
                }
            })?)
        } else {
            None
        };
        let emit = match target.genre() {
            GenreNoeud::Feuille | GenreNoeud::ListeFeuilles | GenreNoeud::Liste => true,
            GenreNoeud::Conteneur { presence } => presence,
            _ => false,
        };
        let insertion = if target.ordonne_par_utilisateur() {
            Some(PositionInsertion::Dernier)
        } else {
            None
        };
        if emit {
            self.push_effect(device.to_owned(), path.clone(), op, value, insertion, pos)?;
        }
        for child in source.enfants() {
            self.copier_noeud(child, &path, device, schema, pos)?;
        }
        Ok(())
    }
    fn existe_config(&self, dev: &str, path: &CheminDonnees) -> bool {
        let exact = self.index_effets.get(&(dev.to_owned(), path.clone()));
        let mut reset: Option<usize> = None;
        for depth in 0..path.etapes().len() {
            let ancestor = CheminDonnees::depuis_etapes(path.etapes()[..=depth].to_vec());
            if let Some((serial, operation)) = self.index_effets.get(&(dev.to_owned(), ancestor))
                && *operation == OperationTemplate::Suppression
            {
                reset = Some(reset.map_or(*serial, |previous| previous.max(*serial)));
            }
        }
        if let Some((serial, operation)) = exact
            && reset.is_none_or(|reset_serial| *serial > reset_serial)
        {
            return *operation != OperationTemplate::Suppression;
        }
        if reset.is_some() {
            return false;
        }
        self.contexte
            .configs
            .and_then(|c| c.get(dev))
            .and_then(|a| a.obtenir(path))
            .is_some()
    }
    fn push_effect(
        &mut self,
        dev: String,
        path: CheminDonnees,
        op: OperationTemplate,
        value: Option<Valeur>,
        insertion: Option<PositionInsertion>,
        pos: &PositionTemplate,
    ) -> Result<(), ErreurTemplate> {
        if self.effets.len() >= self.contexte.limites.effets {
            return Err(self.limite(LimiteTemplate::Effets, pos));
        }
        let serial = self.effets.len();
        self.index_effets
            .insert((dev.clone(), path.clone()), (serial, op));
        self.effets.push(EffetEquipement {
            equipement: dev,
            chemin: path,
            operation: op,
            valeur: value,
            insertion,
        });
        Ok(())
    }
    fn incrementer(&mut self, pos: &PositionTemplate) -> Result<(), ErreurTemplate> {
        self.iterations = self.iterations.saturating_add(1);
        if self.iterations > self.contexte.limites.iterations {
            Err(self.limite(LimiteTemplate::Iterations, pos))
        } else {
            Ok(())
        }
    }
    fn limite(&self, l: LimiteTemplate, p: &PositionTemplate) -> ErreurTemplate {
        ErreurTemplate::LimiteDepassee {
            position: p.clone(),
            limite: l,
        }
    }
    fn xpath_type(&self, p: &PositionTemplate) -> ErreurTemplate {
        self.convert_xpath(
            nos_data::erreurs::ErreurXPath::Type {
                raison: "type XPath incompatible".into(),
            },
            p,
        )
    }
}

fn append_step(path: &CheminDonnees, step: Etape) -> CheminDonnees {
    let mut steps = path.etapes().to_vec();
    steps.push(step);
    CheminDonnees::depuis_etapes(steps)
}

fn position_noeud(node: &NoeudTemplate) -> PositionTemplate {
    match node {
        NoeudTemplate::Element { position, .. } | NoeudTemplate::Texte { position, .. } => {
            position.clone()
        }
        NoeudTemplate::Instruction(instruction) => match instruction {
            InstructionTemplate::Set { position, .. }
            | InstructionTemplate::Si { position, .. }
            | InstructionTemplate::PourChaque { position, .. }
            | InstructionTemplate::Pour { position, .. }
            | InstructionTemplate::CopieArbre { position, .. }
            | InstructionTemplate::ChangerRacine { position, .. }
            | InstructionTemplate::ChangerContexte { position, .. }
            | InstructionTemplate::SauverContexte { position, .. }
            | InstructionTemplate::BasculerContexte { position, .. }
            | InstructionTemplate::SiNedId { position, .. } => position.clone(),
        },
    }
}

fn prefixes_template(template: &Template, contexte: &ContexteTemplate<'_>) -> Prefixes {
    let courant = contexte
        .instance
        .etapes()
        .first()
        .and_then(|e| e.module.as_deref())
        .unwrap_or("");
    let mut prefixes = contexte.prefixes.clone().avec_module_courant(courant);
    for module in contexte.donnees.schema().modules() {
        prefixes = prefixes.avec(&module.nom, &module.nom);
    }
    for (prefixe, espace) in &template.prefixes {
        if let Some(module) = contexte.donnees.schema().module_par_espace_de_noms(espace) {
            prefixes = prefixes.avec(prefixe, &module.nom);
        }
    }
    prefixes
}
fn parent_path(path: &CheminDonnees) -> CheminDonnees {
    CheminDonnees::depuis_etapes(
        path.etapes()
            .get(..path.etapes().len().saturating_sub(1))
            .unwrap_or_default()
            .to_vec(),
    )
}
fn reecrire_chemins_absolus(text: &str, root: &CheminDonnees) -> String {
    if root.est_racine() && text.trim() == "/" {
        return "/".into();
    }
    let prefix = if root.est_racine() {
        String::new()
    } else {
        root.to_string()
    };
    let mut output = String::with_capacity(text.len().saturating_add(prefix.len()));
    let mut quote = None;
    let mut previous = None;
    for c in text.chars() {
        if let Some(q) = quote {
            output.push(c);
            if c == q {
                quote = None;
            }
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            output.push(c);
            continue;
        }
        if c == '/'
            && matches!(
                previous,
                None | Some('(')
                    | Some('[')
                    | Some(',')
                    | Some('|')
                    | Some('=')
                    | Some('<')
                    | Some('>')
                    | Some('!')
            )
        {
            if root.est_racine() {
                if text.trim() != "/" {
                    output.push('/');
                }
            } else {
                output.push_str(&prefix);
            }
        }
        output.push(c);
        if !c.is_whitespace() {
            previous = Some(c);
        }
    }
    output
}
fn is_descendant(path: &CheminDonnees, root: &CheminDonnees) -> bool {
    path.etapes().starts_with(root.etapes())
}

fn qualifier_predicats_non_qualifies(expression: &str, prefixe: &str) -> String {
    let mut output = String::with_capacity(expression.len());
    let mut predicate_depth = 0usize;
    let mut quote = None;
    let mut chars = expression.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if let Some(delimiter) = quote {
            output.push(ch);
            if ch == delimiter {
                quote = None;
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            output.push(ch);
            continue;
        }
        if ch == '[' {
            predicate_depth = predicate_depth.saturating_add(1);
            output.push(ch);
            continue;
        }
        if ch == ']' {
            predicate_depth = predicate_depth.saturating_sub(1);
            output.push(ch);
            continue;
        }
        if predicate_depth > 0 && (ch.is_ascii_alphabetic() || ch == '_') {
            let mut token = String::from(ch);
            while let Some((_, next)) = chars.peek().copied()
                && (next.is_ascii_alphanumeric() || next == '_' || next == '-' || next == ':')
            {
                token.push(next);
                chars.next();
            }
            let is_operator = matches!(token.as_str(), "and" | "or" | "mod" | "div");
            let is_qualified =
                token.contains(':') || chars.peek().is_some_and(|(_, next)| *next == '(');
            if !is_operator && !is_qualified {
                output.push_str(prefixe);
                output.push(':');
            }
            output.push_str(&token);
        } else {
            output.push(ch);
        }
    }
    output
}

fn retirer_predicats(path: &str) -> String {
    let mut output = String::with_capacity(path.len());
    let mut profondeur = 0usize;
    for c in path.chars() {
        match c {
            '[' => profondeur = profondeur.saturating_add(1),
            ']' => profondeur = profondeur.saturating_sub(1),
            _ if profondeur == 0 => output.push(c),
            _ => {}
        }
    }
    output
}

/// Garde de compilation : `Send + Sync`.
const fn verifier_send_sync<T: Send + Sync>() {}
const _: () = {
    verifier_send_sync::<ContexteTemplate<'static>>();
    verifier_send_sync::<Effets>();
    verifier_send_sync::<EffetEquipement>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    struct SchemaEquipements(Arc<ContexteYang>, Vec<String>);

    impl FournisseurSchemas for SchemaEquipements {
        fn schema(&self, _equipement: &str) -> Option<Arc<ContexteYang>> {
            Some(Arc::clone(&self.0))
        }

        fn profil(&self, _equipement: &str) -> Option<String> {
            None
        }

        fn equipements(&self) -> Vec<String> {
            self.1.clone()
        }
    }

    struct Fixture {
        arbre: ArbreDonnees,
        instance: CheminDonnees,
        schemas: Arc<dyn FournisseurSchemas>,
    }

    fn fixture() -> Fixture {
        let schema = compiler(&[
            r#"module svc { yang-version 1.1; namespace "urn:test:service"; prefix s;
                list service { key name; leaf name { type string; }
                    list ep { key id; leaf id { type string; } } } }"#,
            r#"module dev { yang-version 1.1; namespace "urn:test:device"; prefix d;
                list item { key name; leaf name { type string; } leaf value { type string; } }
                leaf-list label { type string; } leaf value { type string; } }"#,
        ]);
        let mut arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        let instance = CheminDonnees::analyser("/svc:service[name='s1']");
        assert!(instance.is_ok());
        let Ok(instance) = instance else {
            return Fixture {
                arbre,
                instance: CheminDonnees::racine(),
                schemas: Arc::new(SchemaEquipements(schema, vec!["r1".into()])),
            };
        };
        assert!(
            arbre
                .definir_texte(
                    &CheminDonnees::analyser("/svc:service[name='s1']/name").unwrap_or_default(),
                    "s1"
                )
                .is_ok()
        );
        Fixture {
            arbre,
            instance,
            schemas: Arc::new(SchemaEquipements(schema, vec!["r1".into()])),
        }
    }

    fn template(body: &str) -> Template {
        let source = format!(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="urn:test:ncs" xmlns:d="urn:test:device"><devices xmlns="urn:test:ncs"><device><name>r1</name><config>{body}</config></device></devices></config-template>"#
        );
        match Template::analyser("test.xml", &source) {
            Ok(template) => template,
            Err(error) => panic!("template de test invalide: {error}"),
        }
    }

    fn template_nom_equipement(value: &str) -> Template {
        let source = format!(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"><devices><device><name>{value}</name><config/></device></devices></config-template>"#
        );
        match Template::analyser("test.xml", &source) {
            Ok(template) => template,
            Err(error) => panic!("template de test invalide: {error}"),
        }
    }

    fn appliquer(
        f: &Fixture,
        template: &Template,
        configs: Option<&EtatEquipements>,
    ) -> Result<Effets, ErreurTemplate> {
        let mut contexte =
            ContexteTemplate::nouveau(&f.arbre, f.instance.clone(), Arc::clone(&f.schemas));
        if let Some(configs) = configs {
            contexte = contexte.avec_configs(configs);
        }
        template.appliquer(&contexte)
    }

    fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
        let constructeur = modules
            .iter()
            .try_fold(ConstructeurContexte::nouveau(), |constructeur, module| {
                constructeur.ajouter_module_texte(module, FormatSource::Yang)
            });
        match constructeur.and_then(ConstructeurContexte::compiler) {
            Ok(schema) => Arc::new(schema),
            Err(erreur) => panic!("le schéma YANG de test doit compiler: {erreur}"),
        }
    }

    #[test]
    fn evaluation_pour_cinq_cents_equipements() {
        let modules = [
            r#"module ex-ncs {
                yang-version 1.1;
                namespace "http://tail-f.com/ns/ncs";
                prefix n;
                container devices {
                    list device {
                        key name;
                        leaf name { type string; }
                    }
                }
            }"#,
            r#"module ex-dev {
                yang-version 1.1;
                namespace "urn:ex314:dev";
                prefix d;
                leaf hostname { type string; }
            }"#,
        ];
        let service = r#"module ex-svc {
            yang-version 1.1;
            namespace "urn:test:service";
            prefix s;
            list serv {
                key name;
                leaf name { type string; }
                list ep {
                    key id;
                    leaf id { type string; }
                    leaf equipement { type string; }
                }
            }
        }"#;
        let vue_schema = compiler(&[modules[0], modules[1], service]);
        let equipement_schema = Arc::clone(&vue_schema);
        let mut donnees = ArbreDonnees::nouveau(vue_schema);
        let service_instance = CheminDonnees::analyser("/ex-svc:serv[name='s1']/name");
        assert!(service_instance.is_ok());
        if let Ok(chemin) = service_instance {
            assert!(donnees.definir_texte(&chemin, "s1").is_ok());
        }
        for index in 0..500 {
            let chemin =
                CheminDonnees::analyser(&format!("/ex-ncs:devices/device[name='r{index:03}']"));
            assert!(chemin.is_ok());
            if let Ok(chemin) = chemin {
                assert!(donnees.creer(&chemin).is_ok());
            }
        }
        let mut source = String::from(
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="http://tail-f.com/ns/ncs" xmlns:d="urn:ex314:dev"><devices xmlns="http://tail-f.com/ns/ncs">"#,
        );
        for index in 0..500 {
            source.push_str(&format!(
                "<device><name>r{index:03}</name><config><hostname xmlns=\"urn:ex314:dev\">configured</hostname></config></device>"
            ));
        }
        source.push_str("</devices></config-template>");
        let template = Template::analyser("test.xml", &source);
        assert!(template.is_ok(), "le template de test doit être lisible");
        let instance = CheminDonnees::analyser("/ex-svc:serv[name='s1']");
        assert!(instance.is_ok(), "le chemin d'instance doit être lisible");
        if let (Ok(template), Ok(instance)) = (template, instance) {
            let noms = (0..500).map(|index| format!("r{index:03}")).collect();
            let schemas: Arc<dyn FournisseurSchemas> =
                Arc::new(SchemaEquipements(equipement_schema, noms));
            let contexte = ContexteTemplate::nouveau(&donnees, instance, schemas);
            let effets = template.appliquer(&contexte);
            assert!(
                effets.is_ok(),
                "l'évaluation de 500 équipements doit réussir: {effets:?}"
            );
            if let Ok(effets) = effets {
                assert_eq!(effets.effets().len(), 500);
                assert_eq!(effets.effets()[0].equipement, "r000");
                assert_eq!(effets.effets()[499].equipement, "r499");
            }
        }
    }

    #[test]
    fn cle_de_liste_ne_produit_pas_deffet_unitaire() {
        let f = fixture();
        let t = template(r#"<item xmlns="urn:test:device"><name>x</name><value>v</value></item>"#);
        let result = appliquer(&f, &t, None);
        assert!(result.is_ok());
        let effects = result.map(|e| e.effets().to_vec()).unwrap_or_default();
        assert_eq!(effects.len(), 2);
        assert!(
            effects
                .iter()
                .all(|e| !e.chemin.to_string().ends_with("/name"))
        );
    }

    #[test]
    fn namespace_inconnu_sans_prefixe_urn_est_refuse() {
        let f = fixture();
        let t = template(r#"<unknown xmlns="http://other.example/schema"/>"#);
        let result = appliquer(&f, &t, None);
        assert!(matches!(
            result,
            Err(ErreurTemplate::EspaceDeNomsInconnu { .. })
        ));
    }

    #[test]
    fn feuille_liste_nocreate_absente_nemet_rien_et_create_existant_echoue() {
        let f = fixture();
        let nocreate = template(r#"<label xmlns="urn:test:device" tags="nocreate">x</label>"#);
        let result = appliquer(&f, &nocreate, None);
        assert!(result.is_ok());
        assert!(result.is_ok_and(|e| e.est_vide()));

        let mut config = ArbreDonnees::nouveau(Arc::clone(&compiler(&[
            r#"module dev { yang-version 1.1; namespace "urn:test:device"; prefix d; leaf-list label { type string; } }"#,
        ])));
        let path = CheminDonnees::analyser("/dev:label[.='x']");
        assert!(path.is_ok());
        if let Ok(path) = path {
            assert!(config.definir_texte(&path, "x").is_ok());
        }
        let configs = BTreeMap::from([("r1".to_owned(), config)]);
        let create = template(r#"<label xmlns="urn:test:device" tags="create">x</label>"#);
        let result = appliquer(&f, &create, Some(&configs));
        assert!(matches!(
            result,
            Err(ErreurTemplate::CreationExistante { .. })
        ));
    }

    #[test]
    fn copy_tree_apres_set_root_garde_le_contexte_de_linstance() {
        let mut f = fixture();
        let path = CheminDonnees::analyser("/dev:value");
        assert!(path.is_ok());
        if let Ok(path) = path {
            assert!(f.arbre.definir_texte(&path, "source").is_ok());
        }
        let t = template("<?set-root-node {/}?><?copy-tree {/d:value}?>");
        let result = appliquer(&f, &t, None);
        assert!(result.is_ok());
        assert_eq!(result.map(|e| e.effets().len()).unwrap_or_default(), 1);
    }

    #[test]
    fn erreur_de_variable_du_nom_equipement_est_propagee() {
        let f = fixture();
        let t = template_nom_equipement("{$absente}");
        let result = appliquer(&f, &t, None);
        assert!(
            matches!(result, Err(ErreurTemplate::VariableAbsente { nom, .. }) if nom == "absente")
        );
    }
}
