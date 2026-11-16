//! Migration en ligne des configurations entre deux empreintes de schéma.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use nos_data::{
    arbre::ArbreDonnees, chemin::CheminDonnees, defauts::forme_complete, diff::diff, valeur::Valeur,
};
use nos_yang::contexte::{ContexteYang, EmpreinteSchema};
use nos_yang::schema::{GenreNoeud, GenreType, NoeudSchema};

use crate::{
    erreurs::ErreurStockage,
    moteur::{
        ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
        OperationAux,
    },
};

const ESPACE: &str = "migration";
const CLE: &str = "etat";
const AUTEUR: &str = "migration";
const PLAFOND_EQUIPEMENTS: usize = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Persistance {
    version: u8,
    ancien: String,
    nouveau: String,
    ids: Vec<String>,
    curseur: usize,
    lots_faits: u64,
    lots_total: u64,
    equipements_migres: u64,
    statut: String,
    taille_lot: usize,
}

fn erreur(message: impl Into<String>) -> ErreurStockage {
    ErreurStockage::Moteur {
        message: message.into(),
    }
}

fn chemin(texte: &str) -> Result<CheminDonnees, ErreurStockage> {
    CheminDonnees::analyser(texte).map_err(ErreurStockage::Donnees)
}

fn libelle_type(ctx: &ContexteYang, chemin: &CheminDonnees) -> String {
    ctx.noeud(&chemin.to_string())
        .ok()
        .and_then(|n| n.type_feuille())
        .map(|t| match t.genre() {
            GenreType::Int8 => "int8",
            GenreType::Int16 => "int16",
            GenreType::Int32 => "int32",
            GenreType::Int64 => "int64",
            GenreType::Uint8 => "uint8",
            GenreType::Uint16 => "uint16",
            GenreType::Uint32 => "uint32",
            GenreType::Uint64 => "uint64",
            GenreType::Chaine => "string",
            GenreType::Booleen => "boolean",
            GenreType::Enumeration => "enumeration",
            GenreType::Decimal64 { .. } => "decimal64",
            GenreType::Bits => "bits",
            GenreType::Binaire => "binary",
            GenreType::Leafref => "leafref",
            GenreType::Identityref => "identityref",
            GenreType::Vide => "empty",
            GenreType::Union => "union",
            GenreType::InstanceIdentifier => "instance-identifier",
        })
        .unwrap_or("nœud")
        .to_owned()
}

fn renommer_chemin(
    texte: &str,
    renommages: &[Renommage],
) -> Result<Option<CheminDonnees>, ErreurStockage> {
    if renommages.is_empty() {
        return Ok(None);
    }
    let segments = segments_instance(texte);
    let schema_segments = segments
        .iter()
        .map(|segment| segment_schema(segment).to_owned())
        .collect::<Vec<_>>();
    for r in renommages {
        let de = segments_instance(&r.de.to_string());
        let vers = segments_instance(&r.vers.to_string());
        if schema_segments.len() < de.len()
            || !schema_segments
                .iter()
                .zip(&de)
                .all(|(instance, schema)| *instance == segment_schema(schema))
        {
            continue;
        }
        let mut sortie = vers
            .iter()
            .enumerate()
            .map(|(index, segment)| {
                let selecteurs = segments
                    .get(index)
                    .map(|source| &source[segment_schema(source).len()..])
                    .unwrap_or("");
                format!("{}{selecteurs}", segment_schema(segment))
            })
            .collect::<Vec<_>>();
        sortie.extend(segments.iter().skip(de.len()).cloned());
        return Ok(Some(chemin(&format!("/{}", sortie.join("/")))?));
    }
    Ok(None)
}

fn segments_instance(texte: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut debut = usize::from(texte.starts_with('/'));
    let mut crochets = 0_u32;
    for (index, caractere) in texte.char_indices().skip(debut) {
        match caractere {
            '[' => crochets += 1,
            ']' => crochets = crochets.saturating_sub(1),
            '/' if crochets == 0 => {
                if debut < index {
                    segments.push(texte[debut..index].to_owned());
                }
                debut = index + 1;
            }
            _ => {}
        }
    }
    if debut < texte.len() {
        segments.push(texte[debut..].to_owned());
    }
    segments
}

fn segment_schema(segment: &str) -> &str {
    segment.split_once('[').map_or(segment, |(nom, _)| nom)
}

#[derive(Default)]
struct CacheSchema<'a> {
    cible: HashMap<String, Option<NoeudSchema<'a>>>,
}

fn noeud_cache<'a>(
    cache: &mut HashMap<String, Option<NoeudSchema<'a>>>,
    contexte: &'a ContexteYang,
    chemin: &str,
) -> Option<NoeudSchema<'a>> {
    *cache
        .entry(chemin.to_owned())
        .or_insert_with(|| contexte.noeud(chemin).ok())
}

fn chemin_schema_instance(texte: &str) -> String {
    let mut sortie = String::new();
    let mut crochets = 0_u32;
    for c in texte.chars() {
        match c {
            '[' => {
                crochets += 1;
            }
            ']' => {
                crochets = crochets.saturating_sub(1);
            }
            _ if crochets > 0 => {}
            _ => sortie.push(c),
        }
    }
    sortie
}

fn convertir<'a>(
    arbre: &ArbreDonnees,
    cible: &'a Arc<ContexteYang>,
    renommages: &[Renommage],
    equipement: &IdEquipement,
    cache: &mut CacheSchema<'a>,
) -> Result<(ArbreDonnees, u64, Vec<ProblemeMigration>), ErreurStockage> {
    let complete = forme_complete(arbre);
    let valeurs_explicites = arbre
        .parcourir()
        .map(|(p, _)| p.to_string())
        .collect::<HashSet<_>>();
    let mut sortie = ArbreDonnees::nouveau(Arc::clone(cible));
    let mut problemes = Vec::new();
    let mut retires = 0_u64;
    for (original, vue) in complete.parcourir() {
        let texte = original.to_string();
        let valeur = vue.valeur().map(Valeur::canonique);
        let cible_path = renommer_chemin(&texte, renommages)?.or_else(|| Some(original.clone()));
        let Some(cible_path) = cible_path else {
            continue;
        };
        let chemin_schema_cible = chemin_schema_instance(&cible_path.to_string());
        let Some(noeud_cible) = noeud_cache(&mut cache.cible, cible, &chemin_schema_cible) else {
            retires = retires.saturating_add(1);
            continue;
        };
        if noeud_cible.genre() != GenreNoeud::Feuille {
            continue;
        }
        let Some(valeur) = valeur else { continue };
        let noeud_source = vue.schema();
        let defaut_source = noeud_source.defauts().first().cloned();
        let defaut_cible = noeud_cible.defauts().first().cloned();
        let est_explicite = valeurs_explicites.contains(&texte);
        let texte_valeur = if !est_explicite
            && defaut_source.as_deref() == Some(valeur.as_str())
            && defaut_cible.is_some()
        {
            defaut_cible.unwrap_or(valeur)
        } else {
            valeur
        };
        match Valeur::depuis_lexical(noeud_cible, &texte_valeur) {
            Ok(valeur) => {
                if noeud_cible.type_feuille().is_some_and(|type_feuille| {
                    type_feuille.genre() == GenreType::InstanceIdentifier
                }) {
                    sortie.definir_texte(&cible_path, &texte_valeur)?;
                } else {
                    sortie.definir_feuille(&cible_path, valeur)?;
                }
            }
            Err(_) => {
                problemes.push(ProblemeMigration {
                    equipement: equipement.clone(),
                    chemin: cible_path,
                    genre: GenreProbleme::ValeurHorsType {
                        valeur: texte_valeur,
                    },
                });
            }
        }
    }
    // Toute feuille obligatoire absente et sans défaut bloque la migration.
    for racine in cible.racines() {
        let mut pile = vec![racine];
        while let Some(n) = pile.pop() {
            if n.genre() == GenreNoeud::Feuille && n.obligatoire() && n.defauts().is_empty() {
                let p = n.chemin_schema();
                if !complete
                    .parcourir()
                    .any(|(x, _)| x.to_string().ends_with(&p[p.rfind('/').unwrap_or(0)..]))
                {
                    problemes.push(ProblemeMigration {
                        equipement: equipement.clone(),
                        chemin: chemin(&p)?,
                        genre: GenreProbleme::ObligatoireSansDefaut,
                    });
                }
            }
            pile.extend(n.enfants_donnees());
        }
    }
    let listes: Vec<String> = sortie
        .parcourir()
        .filter_map(|(p, vue)| (vue.schema().genre() == GenreNoeud::Liste).then(|| p.to_string()))
        .collect();
    for racine in cible.racines() {
        let mut pile = vec![racine];
        while let Some(n) = pile.pop() {
            if n.genre() == GenreNoeud::Feuille
                && let Some(defaut) = n.defauts().first()
            {
                let schema_path = n.chemin_schema();
                if let Some((parent_schema, nom)) = schema_path.rsplit_once('/') {
                    for instance in &listes {
                        if chemin_schema_instance(instance) == parent_schema {
                            let destination = chemin(&format!("{instance}/{nom}"))?;
                            if sortie.obtenir(&destination).is_none() {
                                sortie.definir_texte(&destination, defaut)?;
                                sortie.retirer_marque(&destination);
                            }
                        }
                    }
                }
            }
            pile.extend(n.enfants_donnees());
        }
    }
    Ok((sortie, retires, problemes))
}

fn charger(magasin: &Magasin) -> Result<Persistance, ErreurStockage> {
    let aux = magasin
        .lire_aux(ESPACE, CLE)?
        .ok_or(ErreurStockage::MigrationInconnue)?;
    if aux.octets.len() > 16 * 1024 * 1024 {
        return Err(ErreurStockage::Corrompu {
            table: "annexes".into(),
            cle: "migration/etat".into(),
            raison: "état de migration trop volumineux".into(),
        });
    }
    let etat: Persistance =
        serde_json::from_slice(&aux.octets).map_err(|_| ErreurStockage::Corrompu {
            table: "annexes".into(),
            cle: "migration/etat".into(),
            raison: "état de migration invalide".into(),
        })?;
    if etat.version != 1
        || etat.ids.len() > PLAFOND_EQUIPEMENTS
        || etat.curseur > etat.ids.len()
        || etat.taille_lot == 0
        || etat.taille_lot > 1000
    {
        return Err(ErreurStockage::Corrompu {
            table: "annexes".into(),
            cle: "migration/etat".into(),
            raison: "bornes de l'état de migration invalides".into(),
        });
    }
    Ok(etat)
}

fn persister(
    magasin: &Magasin,
    changements: Vec<ChangementEquipement>,
    etat: &Persistance,
    attendu: Option<u64>,
) -> Result<NumeroCommit, ErreurStockage> {
    let octets = serde_json::to_vec(etat)
        .map_err(|_| erreur("encodage de l'état de migration impossible"))?;
    let horodatage = etat.lots_faits.saturating_add(etat.curseur as u64);
    magasin.valider_commit_avec_aux(
        NouveauCommit {
            auteur: AUTEUR.into(),
            message: "lot de migration de schéma".into(),
            horodatage: Horodatage(horodatage),
            changements,
        },
        vec![OperationAux {
            espace: ESPACE.into(),
            cle: CLE.into(),
            valeur: Some(octets),
            version_attendue: attendu,
        }],
    )
}

/// Périmètre des équipements convertis par un plan.
#[derive(Debug, Clone)]
pub enum PorteeMigration {
    /// Tous les équipements qui possèdent une configuration.
    Tout,
    /// La liste exacte des équipements concernés.
    Equipements(Vec<IdEquipement>),
}

/// Renommage explicite d'un chemin YANG vers un autre.
#[derive(Debug, Clone)]
pub struct Renommage {
    /// Chemin présent dans l'ancien schéma.
    pub de: CheminDonnees,
    /// Chemin présent dans le nouveau schéma.
    pub vers: CheminDonnees,
}

/// Description immuable de la conversion à préparer.
#[derive(Debug, Clone)]
pub struct PlanMigration {
    /// Empreinte du schéma source.
    pub ancien: EmpreinteSchema,
    /// Empreinte du schéma cible.
    pub nouveau: EmpreinteSchema,
    /// Équipements inclus dans la migration.
    pub portee: PorteeMigration,
    /// Renommages fournis par l'administrateur.
    pub renommages: Vec<Renommage>,
}

impl PlanMigration {
    /// Crée un plan; un renommage vers un chemin absent du schéma cible est incompatible.
    pub fn nouveau(
        ancien: EmpreinteSchema,
        nouveau: EmpreinteSchema,
        portee: PorteeMigration,
        renommages: Vec<Renommage>,
    ) -> Result<Self, ErreurStockage> {
        Ok(Self {
            ancien,
            nouveau,
            portee,
            renommages,
        })
    }
}

/// Nature d'un changement entre les deux modèles.
#[derive(Debug, Clone)]
pub enum GenreChangement {
    /// Une nouvelle feuille reçoit sa valeur par défaut.
    AjoutAvecDefaut {
        /// Valeur inscrite pour satisfaire le nouveau modèle.
        valeur: String,
    },
    /// Un chemin a disparu du schéma cible.
    Suppression,
    /// La représentation typée du chemin a changé.
    ConversionType {
        /// Type source.
        de: String,
        /// Type cible.
        vers: String,
    },
    /// Le chemin a été déplacé selon le plan.
    Renommage {
        /// Chemin cible du renommage explicite.
        vers: CheminDonnees,
    },
}

/// Changement de modèle que le rapport présente à l'administrateur.
#[derive(Debug, Clone)]
pub struct ChangementModele {
    /// Chemin concerné.
    pub chemin: CheminDonnees,
    /// Conversion proposée.
    pub genre: GenreChangement,
}

/// Cause qui empêche la conversion d'une configuration.
#[derive(Debug, Clone)]
pub enum GenreProbleme {
    /// Une feuille obligatoire n'a pas de valeur par défaut.
    ObligatoireSansDefaut,
    /// La valeur enregistrée ne respecte pas le nouveau type.
    ValeurHorsType {
        /// Valeur textuelle qui ne passe pas la validation cible.
        valeur: String,
    },
    /// Le nouveau type n'accepte pas la forme textuelle de l'ancienne valeur.
    TypeNonConvertible,
    /// Une clé de liste a changé et ne permet plus d'identifier la même entrée.
    CleChangee,
}

/// Problème de compatibilité identifié pour un équipement et un chemin.
#[derive(Debug, Clone)]
pub struct ProblemeMigration {
    /// Équipement dont la configuration est concernée.
    pub equipement: IdEquipement,
    /// Chemin qui ne peut pas être converti.
    pub chemin: CheminDonnees,
    /// Cause de l'incompatibilité.
    pub genre: GenreProbleme,
}

/// Résultat sans écriture de l'analyse de compatibilité.
#[derive(Debug, Clone)]
pub struct RapportCompatibilite {
    /// Vrai si toutes les configurations visées sont convertibles.
    pub compatible: bool,
    /// Modifications de schéma relevées.
    pub changements: Vec<ChangementModele>,
    /// Problèmes qui bloquent le lancement.
    pub problemes: Vec<ProblemeMigration>,
    /// Nombre d'équipements dans le périmètre.
    pub equipements_concernes: u64,
    /// Nombre de nœuds retirés.
    pub noeuds_retires: u64,
}

/// Limites appliquées avant chaque lot de conversion.
#[derive(Debug, Clone)]
pub struct OptionsMigration {
    /// Nombre maximal d'équipements dans un lot (défaut 50, maximum 1000).
    pub equipements_par_lot: usize,
    /// Pause entre les lots pour réduire la pression sur les écritures nord.
    pub pause_entre_lots: Duration,
    /// Durée maximale d'un lot, par défaut une seconde.
    pub duree_max_lot: Duration,
}

impl Default for OptionsMigration {
    /// Rend les limites par défaut du contrat J8.
    fn default() -> Self {
        Self {
            equipements_par_lot: 50,
            pause_entre_lots: Duration::ZERO,
            duree_max_lot: Duration::from_secs(1),
        }
    }
}

impl OptionsMigration {
    /// Refuse des bornes hors contrat et toute échéance qui déborde avant de commencer un lot.
    pub fn verifier(&self) -> Result<(), ErreurStockage> {
        if self.equipements_par_lot == 0
            || self.equipements_par_lot > 1000
            || self.duree_max_lot.is_zero()
            || self.pause_entre_lots > Duration::from_secs(86_400)
        {
            return Err(erreur(
                "options de migration invalides : lot entre 1 et 1000, durée positive et pause au plus 24 heures",
            ));
        }
        Instant::now()
            .checked_add(self.duree_max_lot)
            .ok_or_else(|| erreur("échéance du lot de migration hors limites"))?;
        Instant::now()
            .checked_add(self.pause_entre_lots)
            .ok_or_else(|| erreur("échéance de pause de migration hors limites"))?;
        Ok(())
    }
}

/// État durable ou transitoire de la migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatMigration {
    /// Le contrôle de compatibilité est terminé, aucun lot n'est écrit.
    Preparee,
    /// La migration a commencé et son curseur est persisté.
    EnCours {
        /// Nombre de lots déjà appliqués.
        lots_faits: u64,
        /// Nombre total de lots planifiés.
        lots_total: u64,
        /// Nombre d'équipements convertis.
        equipements_migres: u64,
    },
    /// Tous les équipements du périmètre utilisent le nouveau schéma.
    Terminee,
    /// Les équipements déjà migrés ont été reconvertis.
    Annulee,
    /// Une interruption a empêché de poursuivre; compteurs durables du dernier lot réussi.
    Interrompue {
        /// Lots convertis et validés avant interruption.
        lots_faits: u64,
        /// Nombre total de lots prévus.
        lots_total: u64,
        /// Équipements convertis et validés avant interruption.
        equipements_migres: u64,
    },
    /// Annulation en cours; le curseur désigne les lots inversés durablement.
    AnnulationEnCours {
        /// Lots inversés et validés.
        lots_annules: u64,
        /// Nombre total de lots à inverser.
        lots_total: u64,
        /// Équipements reconvertis et validés.
        equipements_annules: u64,
    },
}

/// Contrôle et exécution d'une migration de schéma.
#[derive(Debug)]
pub struct Migration {
    rapport: RapportCompatibilite,
    magasin: Arc<Magasin>,
    ancien: Arc<ContexteYang>,
    nouveau: Arc<ContexteYang>,
    plan: PlanMigration,
    ids: Vec<IdEquipement>,
    options: OptionsMigration,
    reprise: bool,
}

impl Migration {
    /// Analyse la portée et prépare un rapport sans écrire dans le magasin.
    pub fn preparer(
        magasin: Arc<Magasin>,
        ancien: Arc<ContexteYang>,
        nouveau: Arc<ContexteYang>,
        plan: PlanMigration,
    ) -> Result<Self, ErreurStockage> {
        if plan.ancien != ancien.empreinte() || plan.nouveau != nouveau.empreinte() {
            return Err(erreur(
                "empreintes de schéma du plan différentes des contextes fournis",
            ));
        }
        for r in &plan.renommages {
            if nouveau.noeud(&r.vers.to_string()).is_err() {
                return Err(erreur(format!(
                    "renommage vers un chemin absent du nouveau schéma : {}",
                    r.vers
                )));
            }
        }
        let ids = match &plan.portee {
            PorteeMigration::Tout => magasin.fiches()?.into_iter().map(|(id, _)| id).collect(),
            PorteeMigration::Equipements(ids) => ids.clone(),
        };
        if ids.len() > PLAFOND_EQUIPEMENTS {
            return Err(erreur(
                "périmètre de migration supérieur à un million d'équipements",
            ));
        }
        let mut changements = Vec::new();
        let mut problemes = Vec::new();
        let mut retraits = 0_u64;
        let mut presents = 0_u64;
        let mut cache = CacheSchema::default();
        for id in &ids {
            match magasin.lire_config(id, &ancien) {
                Ok(Some(c)) => {
                    presents += 1;
                    let (_, nb, ps) =
                        convertir(&c.arbre, &nouveau, &plan.renommages, id, &mut cache)?;
                    retraits = retraits.saturating_add(nb);
                    problemes.extend(ps);
                }
                Ok(None) => {}
                Err(ErreurStockage::SchemaIncompatible { .. }) => {
                    if magasin.lire_config(id, &nouveau).is_err() {
                        problemes.push(ProblemeMigration {
                            equipement: id.clone(),
                            chemin: chemin("/")?,
                            genre: GenreProbleme::TypeNonConvertible,
                        });
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // Les changements de modèle sont présentés à partir des feuilles déclarées dans le schéma source.
        for racine in ancien.racines() {
            let mut pile = vec![racine];
            while let Some(n) = pile.pop() {
                if n.genre() == GenreNoeud::Feuille {
                    let p = chemin(&n.chemin_schema())?;
                    if plan.renommages.iter().any(|r| r.de == p) {
                        if let Some(r) = plan.renommages.iter().find(|r| r.de == p) {
                            changements.push(ChangementModele {
                                chemin: p,
                                genre: GenreChangement::Renommage {
                                    vers: r.vers.clone(),
                                },
                            });
                        }
                    } else if nouveau.noeud(&p.to_string()).is_ok() {
                        let de = libelle_type(&ancien, &p);
                        let vers = libelle_type(&nouveau, &p);
                        if de != vers {
                            changements.push(ChangementModele {
                                chemin: p,
                                genre: GenreChangement::ConversionType { de, vers },
                            });
                        }
                    } else {
                        changements.push(ChangementModele {
                            chemin: p,
                            genre: GenreChangement::Suppression,
                        });
                    }
                }
                pile.extend(n.enfants_donnees());
            }
        }
        let rapport = RapportCompatibilite {
            compatible: problemes.is_empty(),
            changements,
            problemes,
            equipements_concernes: presents,
            noeuds_retires: retraits,
        };
        Ok(Self {
            rapport,
            magasin,
            ancien,
            nouveau,
            plan,
            ids,
            options: OptionsMigration::default(),
            reprise: false,
        })
    }

    /// Rend le rapport calculé par [`Migration::preparer`].
    pub fn rapport(&self) -> &RapportCompatibilite {
        let _ = (&self.ancien, &self.nouveau, &self.plan);
        &self.rapport
    }

    /// Lance la migration si le rapport est compatible et persiste son état initial.
    pub fn lancer(&self, options: OptionsMigration) -> Result<(), ErreurStockage> {
        options.verifier()?;
        if !self.rapport.compatible {
            return Err(ErreurStockage::MigrationIncompatible {
                problemes: self.rapport.problemes.clone(),
            });
        }
        if self.magasin.lire_aux(ESPACE, CLE)?.is_some_and(|a| {
            serde_json::from_slice::<Persistance>(&a.octets)
                .is_ok_and(|p| p.statut == "cours" || p.statut == "annulation")
        }) && !self.reprise
        {
            return Err(ErreurStockage::MigrationEnCours);
        }
        if self.reprise {
            return Ok(());
        }
        let n = self.ids.len();
        let total = n.div_ceil(options.equipements_par_lot) as u64;
        let p = Persistance {
            version: 1,
            ancien: self.ancien.empreinte().to_string(),
            nouveau: self.nouveau.empreinte().to_string(),
            ids: self.ids.iter().map(ToString::to_string).collect(),
            curseur: 0,
            lots_faits: 0,
            lots_total: total,
            equipements_migres: 0,
            statut: if n == 0 { "terminee" } else { "cours" }.into(),
            taille_lot: options.equipements_par_lot,
        };
        if n != 0 {
            persister(&self.magasin, Vec::new(), &p, None)?;
        }
        Ok(())
    }

    fn changements_equipement<'a>(
        &'a self,
        id: &IdEquipement,
        cache: &mut CacheSchema<'a>,
    ) -> Result<Vec<ChangementEquipement>, ErreurStockage> {
        let config = self.magasin.lire_config(id, &self.ancien).or_else(|e| {
            if matches!(e, ErreurStockage::SchemaIncompatible { .. }) {
                self.magasin.lire_config(id, &self.nouveau)
            } else {
                Err(e)
            }
        })?;
        let Some(config) = config else {
            return Ok(Vec::new());
        };
        let arbre = if config.empreinte_schema == self.nouveau.empreinte() {
            config.arbre
        } else {
            convertir(
                &config.arbre,
                &self.nouveau,
                &self.plan.renommages,
                id,
                cache,
            )?
            .0
        };
        let fiche = self.magasin.lire_fiche(id)?;
        let vide = ArbreDonnees::nouveau(Arc::clone(&self.nouveau));
        Ok(vec![
            ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche: None,
            },
            ChangementEquipement::Fiche {
                equipement: id.clone(),
                fiche,
            },
            ChangementEquipement::Config {
                equipement: id.clone(),
                base: None,
                difference: diff(&vide, &arbre)?,
            },
        ])
    }

    /// Convertit et valide le prochain lot comme un commit atomique.
    pub fn executer_lot(&self) -> Result<EtatMigration, ErreurStockage> {
        if self.ids.is_empty() {
            return Ok(EtatMigration::Terminee);
        }
        let mut p = charger(&self.magasin)?;
        if p.statut == "terminee" {
            return Ok(EtatMigration::Terminee);
        }
        if p.statut != "cours" {
            return Err(ErreurStockage::MigrationInterrompue);
        }
        let aux = self.magasin.lire_aux(ESPACE, CLE)?;
        let Some(aux) = aux else {
            return Err(ErreurStockage::MigrationInconnue);
        };
        let debut = p.curseur;
        let fin = debut.saturating_add(p.taille_lot).min(p.ids.len());
        let echeance = Instant::now()
            .checked_add(self.options.duree_max_lot)
            .ok_or_else(|| erreur("échéance de lot hors limites"))?;
        let mut changements = Vec::new();
        let mut traite = debut;
        let mut cache = CacheSchema::default();
        while traite < fin && (traite == debut || Instant::now() < echeance) {
            let id = IdEquipement::nouveau(&p.ids[traite])?;
            changements.extend(self.changements_equipement(&id, &mut cache)?);
            traite += 1;
        }
        p.curseur = traite;
        p.equipements_migres = p.equipements_migres.saturating_add((traite - debut) as u64);
        p.lots_faits = p.lots_faits.saturating_add(1);
        p.statut = if traite == p.ids.len() {
            "terminee"
        } else {
            "cours"
        }
        .into();
        match persister(&self.magasin, changements, &p, Some(aux.version)) {
            Err(ErreurStockage::BaseObsolete { .. }) => {
                let mut rejoues = Vec::new();
                let mut cache = CacheSchema::default();
                for texte_id in &p.ids[debut..traite] {
                    let id = IdEquipement::nouveau(texte_id)?;
                    rejoues.extend(self.changements_equipement(&id, &mut cache)?);
                }
                if persister(&self.magasin, rejoues, &p, Some(aux.version)).is_err() {
                    return Err(ErreurStockage::MigrationInterrompue);
                }
            }
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        if p.statut == "terminee" {
            Ok(EtatMigration::Terminee)
        } else {
            Ok(EtatMigration::EnCours {
                lots_faits: p.lots_faits,
                lots_total: p.lots_total,
                equipements_migres: p.equipements_migres,
            })
        }
    }

    /// Rend l'état courant de la migration.
    pub fn etat(&self) -> Result<EtatMigration, ErreurStockage> {
        if self.ids.is_empty() {
            return Ok(EtatMigration::Terminee);
        }
        let p = match charger(&self.magasin) {
            Ok(p) => p,
            Err(ErreurStockage::MigrationInconnue) if !self.rapport.compatible => {
                return Ok(EtatMigration::Preparee);
            }
            Err(e) => return Err(e),
        };
        match p.statut.as_str() {
            "cours" => Ok(EtatMigration::EnCours {
                lots_faits: p.lots_faits,
                lots_total: p.lots_total,
                equipements_migres: p.equipements_migres,
            }),
            "terminee" => Ok(EtatMigration::Terminee),
            "annulee" => Ok(EtatMigration::Annulee),
            "annulation" => Ok(EtatMigration::AnnulationEnCours {
                lots_annules: p.lots_faits,
                lots_total: p.lots_total,
                equipements_annules: p.equipements_migres,
            }),
            _ => Ok(EtatMigration::Preparee),
        }
    }

    /// Recharge l'état durable et prépare la reprise de la migration.
    pub fn reprendre(
        magasin: Arc<Magasin>,
        ancien: Arc<ContexteYang>,
        nouveau: Arc<ContexteYang>,
    ) -> Result<Self, ErreurStockage> {
        let p = charger(&magasin)?;
        let ids = p
            .ids
            .iter()
            .map(|s| IdEquipement::nouveau(s))
            .collect::<Result<Vec<_>, _>>()?;
        let plan = PlanMigration::nouveau(
            ancien.empreinte(),
            nouveau.empreinte(),
            PorteeMigration::Equipements(ids.clone()),
            Vec::new(),
        )?;
        let mut migration = Self::preparer(Arc::clone(&magasin), ancien, nouveau, plan)?;
        migration.ids = ids;
        migration.options.equipements_par_lot = p.taille_lot;
        migration.reprise = true;
        Ok(migration)
    }

    /// Reconduit les lots déjà écrits vers l'ancien schéma, lot par lot.
    pub fn annuler(&self) -> Result<(), ErreurStockage> {
        loop {
            let mut p = charger(&self.magasin)?;
            if p.statut == "annulee" {
                return Ok(());
            }
            if p.statut != "cours" && p.statut != "terminee" && p.statut != "annulation" {
                return Err(ErreurStockage::MigrationInterrompue);
            }
            let aux = self
                .magasin
                .lire_aux(ESPACE, CLE)?
                .ok_or(ErreurStockage::MigrationInconnue)?;
            if p.statut != "annulation" {
                p.statut = "annulation".into();
                p.lots_faits = 0;
                p.lots_total = p.curseur.div_ceil(p.taille_lot) as u64;
                p.equipements_migres = 0;
            }
            if p.curseur == 0 {
                p.statut = "annulee".into();
                persister(&self.magasin, Vec::new(), &p, Some(aux.version))?;
                return Ok(());
            }

            let debut = p.curseur.saturating_sub(p.taille_lot);
            let mut changements = Vec::new();
            let mut cache = CacheSchema::default();
            let mut equipements_inverses = 0_u64;
            for idtxt in p.ids[debut..p.curseur].iter().rev() {
                let id = IdEquipement::nouveau(idtxt)?;
                let Some(c) = self.magasin.lire_config(&id, &self.nouveau)? else {
                    continue;
                };
                let (arbre, _, problemes) =
                    convertir(&c.arbre, &self.ancien, &[], &id, &mut cache)?;
                if !problemes.is_empty() {
                    return Err(ErreurStockage::MigrationIncompatible { problemes });
                }
                let vide = ArbreDonnees::nouveau(Arc::clone(&self.ancien));
                let fiche = self.magasin.lire_fiche(&id)?;
                changements.push(ChangementEquipement::Fiche {
                    equipement: id.clone(),
                    fiche: None,
                });
                changements.push(ChangementEquipement::Fiche {
                    equipement: id.clone(),
                    fiche,
                });
                changements.push(ChangementEquipement::Config {
                    equipement: id,
                    base: None,
                    difference: diff(&vide, &arbre)?,
                });
                equipements_inverses = equipements_inverses.saturating_add(1);
            }
            p.curseur = debut;
            p.lots_faits = p.lots_faits.saturating_add(1);
            p.equipements_migres = p.equipements_migres.saturating_add(equipements_inverses);
            if p.curseur == 0 {
                p.statut = "annulee".into();
            }
            persister(&self.magasin, changements, &p, Some(aux.version))?;
            if p.curseur == 0 {
                return Ok(());
            }
        }
    }

    /// Lit une configuration convertie en mémoire dans le schéma cible.
    pub fn lire_config_pendant(
        &self,
        id: &IdEquipement,
    ) -> Result<Option<ArbreDonnees>, ErreurStockage> {
        if let Some(c) = self.magasin.lire_config(id, &self.nouveau).or_else(|e| {
            if matches!(e, ErreurStockage::SchemaIncompatible { .. }) {
                self.magasin.lire_config(id, &self.ancien)
            } else {
                Err(e)
            }
        })? {
            if c.empreinte_schema == self.nouveau.empreinte() {
                Ok(Some(c.arbre))
            } else {
                let mut cache = CacheSchema::default();
                Ok(Some(
                    convertir(
                        &c.arbre,
                        &self.nouveau,
                        &self.plan.renommages,
                        id,
                        &mut cache,
                    )?
                    .0,
                ))
            }
        } else {
            Ok(None)
        }
    }

    /// Rend l'empreinte à utiliser pour écrire la configuration de cet équipement.
    pub fn schema_de(&self, id: &IdEquipement) -> Result<EmpreinteSchema, ErreurStockage> {
        if matches!(self.magasin.lire_config(id, &self.nouveau), Ok(Some(_))) {
            Ok(self.nouveau.empreinte())
        } else {
            Ok(self.ancien.empreinte())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::OptionsMigration;

    #[test]
    fn options_migration_refuse_lot_hors_limites() {
        let options = OptionsMigration {
            equipements_par_lot: 1001,
            ..OptionsMigration::default()
        };
        assert!(options.verifier().is_err());
    }
}
